import shutil
import os

source_dir = r"c:\Users\Administrator\Desktop\securesphere"
output_filename = r"c:\Users\Administrator\Desktop\securesphere" # shutil.make_archive adds .zip

print("Creating securesphere.zip on your Desktop...")
try:
    shutil.make_archive(output_filename, 'zip', source_dir)
    print("Success! securesphere.zip has been created on your Desktop.")
except Exception as e:
    print(f"Error creating zip file: {e}")
