import requests
from bs4 import BeautifulSoup
import crawler
import scanner.sqli_scanner as sqli_scanner
import scanner.xss_scanner as xss_scanner

target_url = "http://localhost:8080/vulnerabilities/xss_r/"
session = requests.Session()

# 1. Login
print("1. Logging in...")
login_url = "http://localhost:8080/login.php"
resp = session.get(login_url)
soup = BeautifulSoup(resp.text, "html.parser")
token_input = soup.find("input", {"name": "user_token"})
if token_input:
    session.post(login_url, data={"username": "admin", "password": "password", "Login": "Login", "user_token": token_input["value"]})
    print("   -> Login sent.")

# 2. Crawl
print("\n2. Crawling...")
crawl_result = crawler.crawl(target_url, session=session)
print(f"   -> Crawler found {len(crawl_result.visited_urls)} URLs and {len(crawl_result.forms)} forms.")

# 3. Re-login
print("\n3. Re-logging in...")
resp = session.get(login_url)
soup = BeautifulSoup(resp.text, "html.parser")
token_input = soup.find("input", {"name": "user_token"})
if token_input:
    session.post(login_url, data={"username": "admin", "password": "password", "Login": "Login", "user_token": token_input["value"]})
    print("   -> Re-login sent.")

# 4. Run XSS Scanner
print("\n4. Running XSS scanner...")
if len(crawl_result.forms) == 0:
    print("   -> ERROR: Crawler found 0 forms! The scanner has nothing to test.")
else:
    xss_findings = xss_scanner.scan(crawl_result.forms, crawl_result.links, crawl_result.query_params, session=session)
    print(f"   -> XSS Findings: {len(xss_findings)}")
    for f in xss_findings:
        print(f"      Found: {f['endpoint']} (Parameter: {f['parameter']})")