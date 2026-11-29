import os

# Patch sqli_scanner.py
sqli_path = 'scanner/sqli_scanner.py'
code = open(sqli_path, 'r', encoding='utf-8').read()
if 'setup.php' not in code:
    code = code.replace(
        'action = form["action"].split(\'#\')[0]\n        method = form["method"]',
        'action = form["action"].split(\'#\')[0]\n        if any(x in action for x in ("setup.php", "login.php", "logout.php", "security.php")):\n            continue\n        method = form["method"]'
    )
    open(sqli_path, 'w', encoding='utf-8').write(code)
    print("✅ Patched sqli_scanner.py to skip dangerous forms.")

# Patch xss_scanner.py
xss_path = 'scanner/xss_scanner.py'
code = open(xss_path, 'r', encoding='utf-8').read()
if 'setup.php' not in code:
    code = code.replace(
        'action = form["action"].split(\'#\')[0]\n        method = form["method"]',
        'action = form["action"].split(\'#\')[0]\n        if any(x in action for x in ("setup.php", "login.php", "logout.php", "security.php")):\n            continue\n        method = form["method"]'
    )
    open(xss_path, 'w', encoding='utf-8').write(code)
    print("✅ Patched xss_scanner.py to skip dangerous forms.")