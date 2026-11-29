import os

# 1. Lock down crawler.py
crawler_path = 'crawler.py'
code = open(crawler_path, 'r', encoding='utf-8').read()

# Update the skip list in the crawler
old_skip = 'if any(x in current_url.lower() for x in ("logout", "login.php")):'
new_skip = 'if any(x in current_url.lower() for x in ("logout", "login.php", "setup.php", "security.php")):'

if old_skip in code:
    code = code.replace(old_skip, new_skip)
    open(crawler_path, 'w', encoding='utf-8').write(code)
    print("✅ Locked down crawler.py to skip setup.php and security.php")

# 2. Lock down app.py
app_path = 'app.py'
code = open(app_path, 'r', encoding='utf-8').read()

# Find the crawl block and add a form filter (if not already there)
if 'safe_forms = []' not in code:
    old_code = 'crawl_result = crawler.crawl(target_url, session=session)'
    new_code = '''crawl_result = crawler.crawl(target_url, session=session)
        
        # --- NEW: Filter out dangerous forms that reset the DB ---
        safe_forms = []
        for f in crawl_result.forms:
            action = f["action"].lower()
            if any(x in action for x in ("setup.php", "login.php", "logout.php", "security.php")):
                continue
            safe_forms.append(f)
        crawl_result.forms = safe_forms
        # ---------------------------------------------------------'''

    if old_code in code:
        code = code.replace(old_code, new_code)
        open(app_path, 'w', encoding='utf-8').write(code)
        print("✅ Added safe_forms filter to app.py")
    else:
        print("⚠️ Could not find crawl block in app.py.")
else:
    print("✅ app.py already has the safe_forms filter.")