"""
SecureSphere SOC - Complete Server with Live Monitoring
Run: python app.py
"""
import json,re,math,random,os,time,threading,queue,platform
from datetime import datetime,timedelta
from collections import defaultdict,deque
from flask import Flask,request,jsonify,send_from_directory,Response,stream_with_context
from flask_cors import CORS
from Crypto.Hash import SHA256
from Crypto.Util.number import getPrime,inverse,GCD
import numpy as np

app=Flask(__name__,static_folder="static")
CORS(app)

STATE={"authority_keys":None,"credentials":{},"fingerprints":{},"auth_events":[],"anomaly_reports":[]}
MONITOR={"active":False,"log_path":None,"events_seen":0,"alerts":0,"started_at":None,"last_ts":None}
LIVE_EVENTS=deque(maxlen=300)
SSE_CLIENTS=[]
SSE_LOCK=threading.Lock()

# RSA
def gen_keys(bits=1024):
    p=getPrime(bits//2); q=getPrime(bits//2)
    while q==p: q=getPrime(bits//2)
    n=p*q; phi=(p-1)*(q-1); e=65537; d=int(inverse(e,phi))
    return {"n":int(n),"e":int(e),"d":int(d),"bits":bits,"p_hint":str(p)[:14]+"...","q_hint":str(q)[:14]+"..."}

def hmsg(msg,n): return int(SHA256.new(msg.encode()).hexdigest(),16)%n

def blind_msg(msg,n,e):
    h=hmsg(msg,n)
    while True:
        r=random.randint(2,n-2)
        if GCD(r,n)==1: break
    return (h*pow(r,e,n))%n,r,h

def gov_sign(mb,d,n): return pow(mb,d,n)
def unblind(sb,r,n): return (sb*int(inverse(r,n)))%n
def verify(msg,sig,n,e): return pow(sig,e,n)==hmsg(msg,n)

# Parser
LOG_RE=re.compile(r'(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+\S+\s+sshd\[.*?\]:\s+(?P<status>Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[\d.a-fA-F.:]+)(?:\s+port\s+(?P<port>\d+))?')
MONTHS={m:i+1 for i,m in enumerate(["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"])}

def parse_line(line,year=None):
    year=year or datetime.now().year
    m=LOG_RE.search(line)
    if not m: 
        gm = re.search(r'(?:(?P<time>\d+:\d+:\d+)|(?P<iso>\d{4}-\d{2}-\d{2}T\d+:\d+:\d+)).*?(?P<status>error|fail|success|accept|login|warn).*?(?:\buser\s+|\bfor\s+|^|\[)(?P<user>[a-zA-Z0-9_.-]+).*?(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line, re.IGNORECASE)
        if gm:
            d = gm.groupdict()
            st = d["status"].lower()
            status = "accepted" if st in ('success', 'accept', 'login') else "failed"
            ts_str = d["time"] or d["iso"]
            if 'T' in ts_str: h = int(ts_str.split('T')[1].split(':')[0])
            else: h = int(ts_str.split(':')[0])
            return {"ts":datetime.now().isoformat(),"timestamp":datetime.now(),"user":d["user"],"ip":d["ip"],"status":status,"port":None,"hour":h,"raw":line.strip()}
        
        # Super fallback
        ip_m = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
        if ip_m:
            status = "accepted" if any(x in line.lower() for x in ('success','accept','login')) else "failed"
            return {"ts":datetime.now().isoformat(),"timestamp":datetime.now(),"user":"unknown","ip":ip_m.group(1),"status":status,"port":None,"hour":12,"raw":line.strip()}
        return None
        
    d=m.groupdict()
    try:
        mo=MONTHS.get(d["month"],1); h,mi,s=map(int,d["time"].split(":"))
        ts=datetime(year,mo,int(d["day"]),h,mi,s)
    except: return None
    return {"ts":ts.isoformat(),"timestamp":ts,"user":d["user"],"ip":d["ip"],"status":d["status"].lower(),"port":int(d["port"]) if d["port"] else None,"hour":h,"raw":line.strip()}

def parse_text(text): return [e for e in (parse_line(l) for l in text.strip().splitlines()) if e]

# Fingerprint
def entropy(vals):
    if not vals: return 0.0
    cnt=defaultdict(int)
    for v in vals: cnt[v]+=1
    n=len(vals)
    return -sum((c/n)*math.log2(c/n) for c in cnt.values())

def build_fp(username,events):
    if not events: return {}
    se=sorted(events,key=lambda e:e["timestamp"])
    hours=[e["hour"] for e in events]; ips=[e["ip"] for e in events]
    fails=sum(1 for e in events if e["status"]=="failed")
    gaps=[(se[i]["timestamp"]-se[i-1]["timestamp"]).total_seconds() for i in range(1,len(se))]
    return {"username":username,"hour_mean":float(np.mean(hours)),"hour_std":max(float(np.std(hours)),0.5),
            "gap_mean_s":float(np.mean(gaps)) if gaps else 86400.0,"gap_std_s":max(float(np.std(gaps)),1.0) if gaps else 43200.0,
            "fail_rate":fails/len(events),"ip_entropy":entropy(ips),"unique_ips":len(set(ips)),
            "sample_count":len(events),"usual_hours":f"{int(min(hours)):02d}:00-{int(max(hours)):02d}:59"}

# Scorer
BANDS=[(0,2,"normal","ALLOW"),(2,3.5,"low","FLAG"),(3.5,6,"medium","CHALLENGE"),(6,12,"high","BLOCK"),(12,1e9,"critical","BLOCK+ALERT")]
SEV_COL={"normal":"#00ff9d","low":"#00e5ff","medium":"#ffc400","high":"#ff7700","critical":"#ff3355"}

def atype(events,z,gap_s,fp):
    fr=sum(1 for e in events if e["status"]=="failed")/max(len(events),1)
    ips=set(e["ip"] for e in events); n=len(events)
    if n>30 and gap_s<5: return "BRUTE_FORCE"
    if n>5 and len(ips)>4 and fr>0.85: return "CREDENTIAL_STUFFING"
    if fp.get("gap_mean_s",86400)>300 and gap_s<fp.get("gap_mean_s",86400)*0.3 and fr>0.7: return "SLOW_SCAN"
    if z>4 and any(e["hour"]<5 or e["hour"]>23 for e in events): return "OFF_HOURS"
    if z>3: return "BEHAVIORAL_ANOMALY"
    return "NORMAL"

def score_events(username,events,fps):
    fp=fps.get(username)
    if not fp or not events: return {"z_score":0.0,"severity":"normal","action":"ALLOW","attack_type":"NORMAL","features":{},"detail":"No baseline","colour":"#00ff9d"}
    se=sorted(events,key=lambda e:e["timestamp"])
    hrs=[e["hour"] for e in events]
    gaps=[(se[i]["timestamp"]-se[i-1]["timestamp"]).total_seconds() for i in range(1,len(se))]
    cur_gap=gaps[-1] if gaps else fp["gap_mean_s"]
    fr=sum(1 for e in events if e["status"]=="failed")/len(events)
    hour_z=abs(np.mean(hrs)-fp["hour_mean"])/fp["hour_std"]
    gap_z=abs(cur_gap-fp["gap_mean_s"])/fp["gap_std_s"]
    fstd=max((fp["fail_rate"]*(1-fp["fail_rate"]))**0.5,0.01)
    fail_z=abs(fr-fp["fail_rate"])/fstd
    vel_z=max(0,(len(events)-5)/3.0)
    z=0.25*hour_z+0.35*gap_z+0.20*fail_z+0.20*vel_z
    sev,act="normal","ALLOW"
    for lo,hi,s,a in BANDS:
        if lo<=z<hi: sev,act=s,a; break
    at=atype(events,z,cur_gap,fp)
    return {"username":username,"z_score":round(z,2),"severity":sev,"action":act,"attack_type":at,
            "colour":SEV_COL.get(sev,"#00ff9d"),
            "features":{"hour_z":round(hour_z,2),"gap_z":round(gap_z,2),"fail_z":round(fail_z,2),"vel_z":round(vel_z,2),"event_count":len(events),"fail_rate":round(fr,3),"cur_gap_min":round(cur_gap/60,1)},
            "detail":f"{len(events)} events | gap_z={gap_z:.1f}s | z={z:.1f}s | {at}"}

# SSE
def broadcast(etype,data):
    msg=f"event: {etype}\ndata: {json.dumps(data)}\n\n"
    dead=[]
    with SSE_LOCK:
        for q in SSE_CLIENTS:
            try: q.put_nowait(msg)
            except: dead.append(q)
        for q in dead: SSE_CLIENTS.remove(q)

# Watcher thread
def _watch():
    path=MONITOR["log_path"]
    print(f"[WATCHER] Watching: {path}")
    try:
        fh=open(path,"r",errors="replace")
        fh.seek(0,2)
    except Exception as ex:
        print(f"[WATCHER] Error: {ex}"); MONITOR["active"]=False; return
    while MONITOR["active"]:
        line=fh.readline()
        if not line: time.sleep(0.4); continue
        ev=parse_line(line)
        if not ev: continue
        MONITOR["events_seen"]+=1; MONITOR["last_ts"]=ev["ts"]
        LIVE_EVENTS.append(ev)
        user=ev["user"]
        window=[e for e in LIVE_EVENTS if e.get("user")==user][-50:]
        report=score_events(user,window,STATE["fingerprints"]) if STATE["fingerprints"].get(user) else None
        payload={"ts":ev["ts"],"user":ev["user"],"ip":ev["ip"],"status":ev["status"],"hour":ev["hour"],"raw":ev["raw"],"score":report,"colour":SEV_COL.get(report["severity"] if report else "normal","#00ff9d")}
        if report and report["severity"] in ("high","critical"):
            MONITOR["alerts"]+=1; broadcast("alert",payload)
        elif report and report["severity"]=="medium": broadcast("warning",payload)
        else: broadcast("event",payload)
    fh.close(); print("[WATCHER] Stopped.")

def start_monitor(path):
    if MONITOR["active"]: return False,"Already watching. Stop first."
    path=path.strip()
    if not os.path.isfile(path):
        try: open(path,"a").close()
        except Exception as ex: return False,f"Cannot create: {ex}"
    MONITOR.update(active=True,log_path=path,events_seen=0,alerts=0,started_at=datetime.now().isoformat(),last_ts=None)
    threading.Thread(target=_watch,daemon=True).start()
    return True,f"Watching: {path}"

def stop_monitor():
    MONITOR["active"]=False; return True,"Watcher stopped."

# Injector
def _inject(atype,path):
    ts=datetime.now().strftime("%b %d %H:%M:%S")
    lines={
        "brute":[f'{ts} server sshd[{9000+i}]: Failed password for root from 185.220.101.{i+1} port {22000+i} ssh2' for i in range(12)],
        "slow":[f'{ts} server sshd[8001]: Failed password for alice from 91.22.33.44 port 54321 ssh2'],
        "stuffing":[f'{ts} server sshd[{7000+i}]: Failed password for admin from 10.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)} port 22 ssh2' for i in range(8)],
        "normal":[f'{ts} server sshd[100{i}]: {"Failed" if i<2 else "Accepted"} password for bob from 192.168.1.5 port 5200{i} ssh2' for i in range(3)],
        "accepted":[f'{ts} server sshd[1234]: Accepted password for alice from 192.168.1.5 port 52841 ssh2'],
        "offtime":[f'{ts} server sshd[2001]: Accepted password for carol from 203.0.113.5 port 33000 ssh2'],
    }
    chosen=lines.get(atype,lines["normal"]); delay=0.3 if atype=="brute" else 0.7
    with open(path,"a") as f:
        for line in chosen: f.write(line+"\n"); f.flush(); time.sleep(delay)

# Routes
@app.route("/")
def index(): return send_from_directory("static","index.html")

@app.route("/api/keygen",methods=["POST"])
def api_keygen():
    bits=min(max(int(request.json.get("bits",1024)),512),2048)
    keys=gen_keys(bits); STATE["authority_keys"]=keys; STATE["credentials"]={}
    return jsonify({"ok":True,"n":str(keys["n"]),"e":keys["e"],"bits":bits,"n_hex":hex(keys["n"])[:28]+"...","p_hint":keys["p_hint"],"q_hint":keys["q_hint"]})

@app.route("/api/blind-sign",methods=["POST"])
def api_blind_sign():
    if not STATE["authority_keys"]: return jsonify({"ok":False,"error":"Generate keys first"}),400
    data=request.json; msg=data.get("message","").strip()
    if not msg: return jsonify({"ok":False,"error":"Message empty"}),400
    k=STATE["authority_keys"]; n,e,d=k["n"],k["e"],k["d"]
    mb,r,h=blind_msg(msg,n,e); sb=gov_sign(mb,d,n); sig=unblind(sb,r,n); valid=verify(msg,sig,n,e)
    username=data.get("username","user")
    STATE["credentials"][username]={"username":username,"message":msg,"sig":str(sig),"n":str(n),"e":e,"issued_at":datetime.now().isoformat(),"valid":valid}
    return jsonify({"ok":True,"valid":valid,"steps":{"hash":hex(h)[:34]+"...","r":hex(r)[:34]+"... [SECRET]","blinded":hex(mb)[:34]+"... [Gov sees only this]","blind_sig":hex(sb)[:34]+"...","final_sig":hex(sig)[:34]+"..."},"credential":STATE["credentials"][username]})

@app.route("/api/verify",methods=["POST"])
def api_verify():
    try:
        d=request.json; valid=verify(d["message"],int(d["sig"]),int(d["n"]),int(d["e"]))
        return jsonify({"ok":True,"valid":valid,"hash":hex(hmsg(d["message"],int(d["n"])))[:28]+"...","recovered":hex(pow(int(d["sig"]),int(d["e"]),int(d["n"])))[:28]+"..."})
    except Exception as ex: return jsonify({"ok":False,"error":str(ex)}),400

@app.route("/api/parse-logs",methods=["POST"])
def api_parse_logs():
    events=parse_text(request.json.get("logs",""))
    if not events: return jsonify({"ok":False,"error":"No valid SSH log lines"}),400
    STATE["auth_events"]=events
    by_user=defaultdict(list)
    for ev in events: by_user[ev["user"]].append(ev)
    fps={u:build_fp(u,evs) for u,evs in by_user.items()}; STATE["fingerprints"]=fps
    return jsonify({"ok":True,"event_count":len(events),"events":[{k:v for k,v in e.items() if k!="timestamp"} for e in events],"fingerprints":fps,"users":list(fps.keys())})

@app.route("/api/detect",methods=["POST"])
def api_detect():
    if not STATE["auth_events"]: return jsonify({"ok":False,"error":"Load logs first"}),400
    by_user=defaultdict(list)
    for ev in STATE["auth_events"]: by_user[ev["user"]].append(ev)
    reports=sorted([score_events(u,evs,STATE["fingerprints"]) for u,evs in by_user.items()],key=lambda r:-r["z_score"])
    STATE["anomaly_reports"]=reports
    return jsonify({"ok":True,"reports":reports,"fingerprints":STATE["fingerprints"]})

@app.route("/api/simulate",methods=["POST"])
def api_simulate():
    sc=request.json.get("scenario","brute"); base=datetime(2024,6,15,11,0,0)
    bl=[{"timestamp":base-timedelta(days=i,hours=random.randint(0,2)),"user":"alice","ip":"192.168.1.5","status":"accepted","hour":10} for i in range(14)]
    fps={"alice":build_fp("alice",bl)}
    SCS={"brute":[{"timestamp":base+timedelta(seconds=i*.4),"user":"alice","ip":f"185.220.101.{i%10}","status":"failed","hour":11} for i in range(120)],
         "slow":[{"timestamp":base+timedelta(minutes=i*8),"user":"alice","ip":"91.22.33.44","status":"failed","hour":11} for i in range(10)],
         "stuffing":[{"timestamp":base+timedelta(seconds=i*2),"user":"alice","ip":f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}","status":"failed","hour":11} for i in range(50)],
         "offtime":[{"timestamp":base.replace(hour=3),"user":"alice","ip":"45.33.22.1","status":"accepted","hour":3}],
         "normal":[{"timestamp":base+timedelta(minutes=i*2),"user":"alice","ip":"192.168.1.5","status":"failed" if i<2 else "accepted","hour":10} for i in range(3)]}
    evs=SCS.get(sc,SCS["brute"]); report=score_events("alice",evs,fps)
    report.update(scenario_label=sc,fingerprint=fps.get("alice",{}))
    return jsonify({"ok":True,"report":report})

@app.route("/api/authenticate",methods=["POST"])
def api_authenticate():
    username=request.json.get("username",""); cred=STATE["credentials"].get(username)
    if not cred: return jsonify({"ok":False,"error":f"No credential for '{username}'"}),400
    k=STATE["authority_keys"]; sig_ok=verify(cred["message"],int(cred["sig"]),k["n"],k["e"])
    user_evs=[e for e in STATE["auth_events"] if e.get("user")==username]
    rep=score_events(username,user_evs,STATE["fingerprints"]) if user_evs else None
    if not sig_ok: dec,reason="REJECT","Invalid blind signature"
    elif rep and rep["severity"] in ("high","critical"): dec,reason="BLOCK",f"Attack: {rep['attack_type']} z={rep['z_score']}s"
    elif rep and rep["severity"]=="medium": dec,reason="CHALLENGE","Unusual behaviour - MFA required"
    else: dec,reason="ALLOW","Signature valid + behaviour normal"
    return jsonify({"ok":True,"decision":dec,"reason":reason,"sig_valid":sig_ok,"anomaly":rep})

@app.route("/api/stats")
def api_stats():
    anom=[r for r in STATE["anomaly_reports"] if r["severity"]!="normal"]
    return jsonify({"credentials_issued":len(STATE["credentials"]),"auth_events_parsed":len(STATE["auth_events"]),"fingerprints_built":len(STATE["fingerprints"]),"anomalies_detected":len(anom),"high_severity":len([r for r in anom if r["severity"] in ("high","critical")]),"keys_ready":STATE["authority_keys"] is not None,"monitor_active":MONITOR["active"],"monitor_events_seen":MONITOR["events_seen"],"monitor_alerts":MONITOR["alerts"],"live_buffer":len(LIVE_EVENTS),"sse_clients":len(SSE_CLIENTS)})

@app.route("/api/monitor/start",methods=["POST"])
def api_monitor_start():
    data=request.json or {}; path=data.get("path","").strip() or "demo_auth.log"
    ok,msg=start_monitor(path)
    return jsonify({"ok":ok,"message":msg,"path":path})

@app.route("/api/monitor/stop",methods=["POST"])
def api_monitor_stop():
    ok,msg=stop_monitor(); return jsonify({"ok":ok,"message":msg})

@app.route("/api/monitor/status")
def api_monitor_status():
    return jsonify({k:MONITOR[k] for k in ["active","log_path","events_seen","alerts","started_at","last_ts"]})

@app.route("/api/live-events")
def api_live_events():
    n=int(request.args.get("n",100)); evs=list(LIVE_EVENTS)[-n:]
    return jsonify({"ok":True,"events":[{k:v for k,v in e.items() if k!="timestamp"} for e in evs],"total":len(LIVE_EVENTS)})

@app.route("/api/inject",methods=["POST"])
def api_inject():
    if not MONITOR["active"]: return jsonify({"ok":False,"error":"Start monitoring first"}),400
    atype=request.json.get("type","normal"); path=MONITOR["log_path"]
    threading.Thread(target=_inject,args=(atype,path),daemon=True).start()
    msgs={"brute":"Injecting 12 brute-force lines...","slow":"Injecting 1 slow-scan line...","stuffing":"Injecting 8 credential-stuffing lines...","normal":"Injecting 3 normal lines...","accepted":"Injecting 1 accepted login...","offtime":"Injecting 1 off-hours login..."}
    return jsonify({"ok":True,"message":msgs.get(atype,"Injecting..."),"type":atype})

@app.route("/api/stream")
def api_stream():
    q=queue.Queue(maxsize=300)
    with SSE_LOCK: SSE_CLIENTS.append(q)
    def generate():
        yield f"event: ping\ndata: {json.dumps({'ts':datetime.now().isoformat(),'clients':len(SSE_CLIENTS)})}\n\n"
        try:
            while True:
                try: yield q.get(timeout=20)
                except queue.Empty: yield ": keepalive\n\n"
        except GeneratorExit: pass
        finally:
            with SSE_LOCK:
                if q in SSE_CLIENTS: SSE_CLIENTS.remove(q)
    return Response(stream_with_context(generate()),mimetype="text/event-stream",
                    headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no","Access-Control-Allow-Origin":"*","Connection":"keep-alive"})

if __name__=="__main__":
    print("\n"+"="*58)
    print("  SecureSphere SOC - Auth Server")
    print("  http://127.0.0.1:5000")
    print("="*58+"\n")
    app.run(host="0.0.0.0",port=5000,debug=False,threaded=True)
