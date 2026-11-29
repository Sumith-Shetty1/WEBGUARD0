import requests
from bs4 import BeautifulSoup
import crawler
import scanner.xss_scanner as xss_scanner

# 1. Log in
s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# 2. Crawl ONLY the XSS page
print("Crawling XSS page...")
result = crawler.crawl("http://localhost:8080/vulnerabilities/xss_r/", session=s)
print(f"Crawler found {len(result.forms)} forms.")

# 3. Run the XSS scanner directly
print("\n--- Running xss_scanner.scan ---")
findings = xss_scanner.scan(result.forms, result.links, result.query_params, session=s)

print(f"\nTotal findings from scanner: {len(findings)}")
for f in findings:
    print(f"Found: {f['vulnerability_type']} on {f['endpoint']} (Parameter: {f['parameter']})")