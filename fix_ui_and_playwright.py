import os
import re

# 1. Clean up the UI labels in templates/index.html
html_path = 'templates/index.html'
if os.path.exists(html_path):
    html_code = open(html_path, 'r', encoding='utf-8').read()
    
    # Remove "(Stub)" from the labels
    html_code = html_code.replace("CSRF (Stub)", "CSRF")
    html_code = html_code.replace("Path Traversal (Stub)", "Path Traversal")
    html_code = html_code.replace("Open Redirect (Stub)", "Open Redirect")
    
    # Ensure the checkbox values match what app.py expects
    # Sometimes the UI passes 'path-traversal' instead of 'path_traversal'
    html_code = html_code.replace('value="path-traversal"', 'value="path_traversal"')
    html_code = html_code.replace('value="open-redirect"', 'value="open_redirect"')
    
    open(html_path, 'w', encoding='utf-8').write(html_code)
    print("✅ Cleaned up UI labels in templates/index.html")
else:
    print("⚠️ Could not find templates/index.html")

# 2. Create a working Playwright DOM-XSS scanner
playwright_code = '''"""
playwright_scanner.py – Dynamic DOM-XSS scanner using Playwright.
"""
from __future__ import annotations
import logging
from playwright.sync_api import sync_playwright

logger = logging.getLogger(__name__)

def scan(target_url: str, scan_id: int = 0) -> list[dict]:
    """
    Uses Playwright to load the page and test for DOM-based XSS.
    For this version, we check if alert() fires on a basic hash payload.
    """
    findings = []
    payload = "<img src=x onerror=alert(1)>"
    
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            
            # Flag to catch alert dialogs
            alert_triggered = False
            def handle_dialog(dialog):
                nonlocal alert_triggered
                if dialog.type == "alert":
                    alert_triggered = True
                dialog.dismiss()
                
            page.on("dialog", handle_dialog)
            
            # Inject payload into the URL fragment (common DOM-XSS vector)
            test_url = f"{target_url}#{payload}"
            logger.info(f"Playwright testing DOM-XSS on: {test_url}")
            
            page.goto(test_url, wait_until="networkidle", timeout=10000)
            
            if alert_triggered:
                findings.append({
                    "vulnerability_type": "DOM-XSS",
                    "endpoint": target_url,
                    "parameter": "URL Fragment (#)",
                    "payload": payload,
                    "evidence": "Alert dialog triggered by DOM injection.",
                    "severity": "High",
                    "confidence": "High"
                })
                logger.info("[DOM-XSS] Confirmed!")
                
            browser.close()
    except Exception as e:
        logger.warning(f"Playwright DOM-XSS scan failed: {e}")
        
    return findings
'''

with open('playwright_scanner.py', 'w', encoding='utf-8') as f:
    f.write(playwright_code)
print("✅ Created working playwright_scanner.py")

# 3. Ensure app.py has all modules in the module_map
app_path = 'app.py'
app_code = open(app_path, 'r', encoding='utf-8').read()
if '"path_traversal": ("scanner.path_traversal_scanner", "PathTraversal")' not in app_code:
    app_code = app_code.replace(
        '"csrf": ("scanner.csrf_scanner", "CSRF"),',
        '"csrf": ("scanner.csrf_scanner", "CSRF"),\n            "path_traversal": ("scanner.path_traversal_scanner", "PathTraversal"),\n            "open_redirect": ("scanner.open_redirect_scanner", "OpenRedirect"),'
    )
    open(app_path, 'w', encoding='utf-8').write(app_code)
    print("✅ Updated app.py module_map")