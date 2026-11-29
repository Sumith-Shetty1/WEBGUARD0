import requests
from bs4 import BeautifulSoup
import crawler

s = requests.Session()

# 1. Log into DVWA
print("Logging in...")
login_page = s.get("http://localhost:8080/login.php")
soup = BeautifulSoup(login_page.text, "html.parser")
token = soup.find("input", {"name": "user_token"})["value"]
s.post("http://localhost:8080/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})

# 2. Crawl the SQLi page
print("\n--- Crawling SQLi Page ---")
result = crawler.crawl("http://localhost:8080/vulnerabilities/sqli/", session=s)
print(f"Found {len(result.forms)} forms.")
for i, form in enumerate(result.forms):
    print(f"\nForm {i+1}:")
    print(f"  Action: {form.get('action')}")
    print(f"  Method: {form.get('method')}")
    print(f"  Inputs: {[inp['name'] for inp in form.get('inputs', [])]}")

# 3. Crawl the XSS page
print("\n--- Crawling XSS Page ---")
result_xss = crawler.crawl("http://localhost:8080/vulnerabilities/xss_r/", session=s)
print(f"Found {len(result_xss.forms)} forms.")
for i, form in enumerate(result_xss.forms):
    print(f"\nForm {i+1}:")
    print(f"  Action: {form.get('action')}")
    print(f"  Method: {form.get('method')}")
    print(f"  Inputs: {[inp['name'] for inp in form.get('inputs', [])]}")