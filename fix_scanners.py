import os

# 1. Fix sqli_scanner.py
sqli_path = 'scanner/sqli_scanner.py'
with open(sqli_path, 'r', encoding='utf-8') as f:
    sqli_code = f.read()
if 'action.split(\'#\')[0]' not in sqli_code:
    sqli_code = sqli_code.replace(
        'action = form["action"]',
        'action = form["action"].split(\'#\')[0]'
    )
    with open(sqli_path, 'w', encoding='utf-8') as f:
        f.write(sqli_code)
    print("Patched sqli_scanner.py successfully.")
else:
    print("sqli_scanner.py is already patched.")

# 2. Fix xss_scanner.py
xss_path = 'scanner/xss_scanner.py'
with open(xss_path, 'r', encoding='utf-8') as f:
    xss_code = f.read()
if 'action.split(\'#\')[0]' not in xss_code:
    xss_code = xss_code.replace(
        'action = form["action"]',
        'action = form["action"].split(\'#\')[0]'
    )
    with open(xss_path, 'w', encoding='utf-8') as f:
        f.write(xss_code)
    print("Patched xss_scanner.py successfully.")
else:
    print("xss_scanner.py is already patched.")