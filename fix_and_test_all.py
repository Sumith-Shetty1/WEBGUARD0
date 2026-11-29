import requests
from bs4 import BeautifulSoup
import crawler
import scanner.xss_scanner as xss_scanner
import scanner.sqli_scanner as sqli_scanner

s = requests.Session()

# 1. Reset the database via code
print("1. Resetting DVWA database...")
r = s.get("http://localhost:8080/setup.php")
soup = BeautifulSoup(r.text, "html.parser")
token_input = soup.find("input", {"name": "user_token"})
if token_input:
    s.post("http://localhost:8080/setup.php", data={"create_db": "Create / Reset Database", "user_token": token_input["value"]})
    print("   -> DB Reset complete.")

# 2. Login
print("2. Logging in...")
login_url = "http://localhost:8080/login.php"
resp = s.get(login_url)
soup = BeautifulSoup(resp.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
login_resp = s.post(login_url, data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

print(f"   -> Login final URL: {login_resp.url}")
if "login.php" in login_resp.url:
    print("❌ Login failed. Check your DVWA container.")
    exit()
else:
    print("✅ Login successful!")

# 3. Crawl
print("3. Crawling...")
result = crawler.crawl("http://localhost:8080/vulnerabilities/xss_r/", session=s)
print(f"   -> Crawler found {len(result.forms)} forms.")

# 4. Run Scanners
print("4. Running XSS Scanner...")
xss_findings = xss_scanner.scan(result.forms, result.links, result.query_params, session=s)
print(f"   -> XSS Findings: {len(xss_findings)}")

print("5. Running SQLi Scanner...")
sqli_findings = sqli_scanner.scan(result.forms, result.links, result.query_params, session=s)
print(f"   -> SQLi Findings: {len(sqli_findings)}")