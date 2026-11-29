import requests
from bs4 import BeautifulSoup
import json

# 1. Log in
s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# 2. Get the first payload
payloads = json.load(open("payloads/xss.json"))
payload = payloads[0]["payload"]
print(f"Testing payload: {payload}")

# 3. Send it
url = "http://localhost:8080/vulnerabilities/xss_r/"
params = {"name": payload, "Submit": "Submit"}
resp = s.get(url, params=params)

print(f"Status Code: {resp.status_code}")
print(f"Payload length: {len(payload)}")
print(f"Response length: {len(resp.text)}")

# 4. Check if payload is in response
if payload in resp.text:
    print("SUCCESS: Payload is literally in the response.")
    idx = resp.text.find(payload)
    print("Snippet:", resp.text[max(0, idx-50):idx+len(payload)+50])
else:
    print("FAILED: Payload not found literally.")
    # Maybe it's HTML encoded?
    import html
    encoded_payload = html.escape(payload)
    if encoded_payload in resp.text:
        print("FOUND: Payload was HTML-encoded by the server.")
        idx = resp.text.find(encoded_payload)
        print("Snippet:", resp.text[max(0, idx-50):idx+len(encoded_payload)+50])
    else:
        print("FAILED: Payload not found even when encoded.")
        # Look for 'alert' in the response
        idx = resp.text.find("alert")
        if idx != -1:
            print("Found 'alert' at:", idx)
            print("Snippet:", resp.text[max(0, idx-50):idx+50])