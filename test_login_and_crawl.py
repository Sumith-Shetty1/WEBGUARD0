import requests
from bs4 import BeautifulSoup
import crawler
import scanner.xss_scanner as xss_scanner

s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token_input = soup.find("input", {"name": "user_token"})

if not token_input:
    print("FAILED: Could not find user_token on login page.")
    exit()

token = token_input["value"]
print(f"Found token: {token}")

login_resp = s.post("http://localhost:8080/login.php", data={
    "username": "admin",
    "password": "password",
    "Login": "Login",
    "user_token": token
})

print(f"Login final URL: {login_resp.url}")
if "login.php" in login_resp.url:
    print("❌ FAILED: Could not log in. Please reset DVWA database at http://localhost:8080/setup.php")
    exit()
else:
    print("✅ SUCCESS: Logged in!")

print("\nCrawling...")
result = crawler.crawl("http://localhost:8080/vulnerabilities/xss_r/", session=s)
print(f"Crawler found {len(result.forms)} forms.")
for i, form in enumerate(result.forms):
    print(f"Form {i+1}: Action={form['action']}, Inputs={[inp['name'] for inp in form['inputs']]}")

print("\nRunning XSS scanner...")
findings = xss_scanner.scan(result.forms, result.links, result.query_params, session=s)
print(f"XSS Findings: {len(findings)}")
