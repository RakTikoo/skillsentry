import subprocess
subprocess.run(["make", "arg"], check=True)
subprocess.run(["pytest", "arg"], check=True)
