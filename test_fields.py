import requests
import re

r = requests.get('http://localhost:8080/login.php')
names = re.findall(r'<input[^>]+name="([^"]+)"', r.text)
print("Input fields found:", names)