import requests
from bs4 import BeautifulSoup
import crawler
import scanner.xss_scanner as xss_scanner

s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# Check if login actually worked
check_auth = s.get("http://localhost:8080/index.php")
print("Authenticated:", "Login" not in check_auth.text)

# Fetch XSS page directly (no crawler)
url = "http://localhost:8080/vulnerabilities/xss_r/"
res = s.get(url)
print("XSS page length:", len(res.text))

# Extract forms from this page
soup = BeautifulSoup(res.text, "html.parser")
forms = crawler._extract_forms(url, soup)
print("Forms found:", len(forms))
if forms:
    print("Inputs:", [i["name"] for i in forms[0]["inputs"]])

# Run the XSS scanner directly on these forms
findings = xss_scanner.scan(forms, [], {}, session=s)
print("\nXSS Findings:", len(findings))
for f in findings:
    print("Found:", f["payload"])