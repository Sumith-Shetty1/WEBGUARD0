"""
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
