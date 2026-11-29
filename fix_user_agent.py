import os
crawler_path = 'crawler.py'
code = open(crawler_path, 'r', encoding='utf-8').read()

# Replace the User-Agent update with a pass statement
code = code.replace(
    'sess.headers.update({"User-Agent": "WebGuard-Crawler/1.0 (academic lab)"})', 
    'pass  # User-Agent override removed to preserve session'
)

open(crawler_path, 'w', encoding='utf-8').write(code)
print("✅ Removed User-Agent override from crawler.py")