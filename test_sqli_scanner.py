import requests
from bs4 import BeautifulSoup
import crawler
import scanner.sqli_scanner as sqli_scanner
import logging

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("test_scanner")

# 1. Log in
s = requests.Session()
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# 2. Crawl
print("Crawling...")
result = crawler.crawl("http://localhost:8080/vulnerabilities/sqli/", session=s)
print(f"Crawler found {len(result.forms)} forms.")

# 3. Run the scanner directly
print("\n--- Running sqli_scanner.scan ---")
findings = sqli_scanner.scan(result.forms, result.links, result.query_params, session=s)

print(f"\nTotal findings from scanner: {len(findings)}")
for f in findings:
    print(f"Found: {f['vulnerability_type']} on {f['endpoint']} (Parameter: {f['parameter']})")