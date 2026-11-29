import os

# 1. Patch app.py to re-login after crawl
app_path = 'app.py'
with open(app_path, 'r', encoding='utf-8') as f:
    app_code = f.read()

# Find the crawl block and insert a re-login block after it
old_crawl_block = '''        crawl_result = crawler.crawl(target_url, session=session)
        _emit(scan_id, "progress", f"Crawl complete: {len(crawl_result.visited_urls)} URLs, {len(crawl_result.forms)} forms.")'''
new_crawl_block = '''        crawl_result = crawler.crawl(target_url, session=session)
        _emit(scan_id, "progress", f"Crawl complete: {len(crawl_result.visited_urls)} URLs, {len(crawl_result.forms)} forms.")
        
        # --- RE-LOGIN (in case the crawler hit /logout.php) ---
        if "localhost:8080" in target_url:
            login_page = session.get("http://localhost:8080/login.php")
            soup = BeautifulSoup(login_page.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            user_token = token_input["value"] if token_input else ""
            session.post("http://localhost:8080/login.php", data={
                "username": "admin",
                "password": "password",
                "Login": "Login",
                "user_token": user_token,
            })
            _emit(scan_id, "progress", "Re-authenticated with DVWA after crawl.")'''

if old_crawl_block in app_code:
    app_code = app_code.replace(old_crawl_block, new_crawl_block)
    with open(app_path, 'w', encoding='utf-8') as f:
        f.write(app_code)
    print("Patched app.py to re-login after crawl.")
else:
    print("Could not find crawl block in app.py to patch. (Check if it was already patched).")

# 2. Patch crawler.py to ignore logout links
crawler_path = 'crawler.py'
with open(crawler_path, 'r', encoding='utf-8') as f:
    crawler_code = f.read()

# Find the loop that processes URLs and add a logout skip
# Usually it looks like: for link in links: or queue.get()
# Let's do a safe string replace on the queue processing
if 'if "logout" in url:' not in crawler_code:
    # We don't know the exact variable name for the URL in the loop, so let's try a generic skip
    # If the crawler has `if url in visited`, we can inject before it.
    target_str = 'if url in visited:'
    if target_str in crawler_code:
        crawler_code = crawler_code.replace(target_str, 'if "logout" in url.lower():\n            continue\n        ' + target_str)
        with open(crawler_path, 'w', encoding='utf-8') as f:
            f.write(crawler_code)
        print("Patched crawler.py to ignore logout links.")
    else:
        print("Could not automatically patch crawler.py. You may need to manually add `if 'logout' in url: continue` to the crawl loop.")
else:
    print("crawler.py already ignores logout links.")