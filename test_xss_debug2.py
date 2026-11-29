import requests
from bs4 import BeautifulSoup
import crawler
import scanner.xss_scanner as xss_scanner

s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token_input = soup.find("input", {"name": "user_token"})
if not token_input:
    print("Failed to find user_token on login page. Is DVWA running?")
    exit()

token = token_input["value"]
print("Found token:", token)

login_resp = s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

print("Login POST status:", login_resp.status_code)
print("Login POST URL:", login_resp.url)
print("Cookies:", s.cookies.get_dict())

# Fetch XSS page directly
url = "http://localhost:8080/vulnerabilities/xss_r/"
res = s.get(url)
print("XSS page URL:", res.url)
print("XSS page length:", len(res.text))

if "login.php" in res.url:
    print("Login FAILED. Session dropped.")
    exit()

soup = BeautifulSoup(res.text, "html.parser")
forms = crawler._extract_forms(url, soup)
print("Forms found:", len(forms))
if forms:
    print("Inputs:", [i["name"] for i in forms[0]["inputs"]])

findings = xss_scanner.scan(forms, [], {}, session=s)
print("\nXSS Findings:", len(findings))
for f in findings:
    print("Found:", f["payload"])