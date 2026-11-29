import requests
from bs4 import BeautifulSoup
import crawler
import scanner.xss_scanner as xss_scanner

s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# 1. Crawl exactly like app.py does
print("Crawling...")
result = crawler.crawl("http://localhost:8080/vulnerabilities/xss_r/", session=s)
print(f"Crawler found {len(result.forms)} forms.")

# Print the forms found
for i, form in enumerate(result.forms):
    print(f"Form {i+1}: Action={form['action']}, Inputs={[inp['name'] for inp in form['inputs']]}")

# 2. Re-login (like app.py)
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# 3. Run the XSS scanner
print("\nRunning XSS scanner...")
findings = xss_scanner.scan(result.forms, result.links, result.query_params, session=s)

print(f"\nXSS Findings: {len(findings)}")
for f in findings:
    print("Found:", f["endpoint"], f["parameter"])