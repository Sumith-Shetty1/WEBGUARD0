import os

app_path = 'app.py'
code = open(app_path, 'r', encoding='utf-8').read()

# Find the crawl block and add a form filter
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
    print("✅ Successfully added form filter to app.py!")
else:
    print("⚠️ Could not find crawl block in app.py.")
