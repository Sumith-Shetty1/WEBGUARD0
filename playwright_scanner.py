"""
playwright_scanner.py – DOM-based XSS scanner using Playwright.

Loads the target page in a headless Chromium browser, injects XSS payloads
from payloads/xss.json into URL parameters, and captures a screenshot as
evidence when a payload appears in the DOM.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

from config import PAYLOADS_DIR, SCREENSHOTS_DIR, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "xss.json")

# DOM sinks to probe via page.evaluate()
_DOM_CHECK_SCRIPT = """
(payload) => {
    return document.documentElement.innerHTML.includes(payload);
}
"""


def scan(
    target_url: str,
    *,
    scan_id: int = 0,
    timeout_ms: int = REQUEST_TIMEOUT * 1000,
) -> list[dict[str, Any]]:
    """
    Run DOM-based XSS checks using Playwright Chromium.

    Parameters
    ----------
    target_url: Validated target URL to test.
    scan_id:    Associated scan ID (used for screenshot filenames).
    timeout_ms: Per-page navigation timeout in milliseconds.

    Returns a list of raw finding dicts.
    """
    try:
        from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
    except ImportError:
        logger.error("Playwright is not installed. Run: pip install playwright && playwright install")
        return []

    os.makedirs(SCREENSHOTS_DIR, exist_ok=True)

    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh:
        payloads = json.load(fh)

    findings: list[dict[str, Any]] = []
    parsed   = urlparse(target_url)
    base_qs  = parse_qs(parsed.query, keep_blank_values=True)

    # Build a list of test URLs: inject each payload into every query param
    # or as a standalone ?xss= param if no query string exists.
    test_cases: list[tuple[str, str, str]] = []  # (url, param_name, payload)

    param_names = list(base_qs.keys()) or ["xss"]
    for entry in payloads:
        payload = entry["payload"]
        for param in param_names:
            test_qs  = {**base_qs, param: [payload]}
            test_url = urlunparse(parsed._replace(query=urlencode(test_qs, doseq=True)))
            test_cases.append((test_url, param, payload))

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        context = browser.new_context(ignore_https_errors=True)

        for test_url, param_name, payload in test_cases:
            page = context.new_page()
            try:
                page.goto(test_url, wait_until="domcontentloaded", timeout=timeout_ms)

                # Check whether the payload surfaced in the rendered DOM
                reflected = page.evaluate(_DOM_CHECK_SCRIPT, payload)

                if reflected:
                    # Capture screenshot as evidence
                    ts       = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
                    ss_name  = f"dom_xss_scan{scan_id}_{ts}.png"
                    ss_path  = os.path.join(SCREENSHOTS_DIR, ss_name)
                    page.screenshot(path=ss_path, full_page=True)

                    findings.append(
                        {
                            "vulnerability_type": "DOM-XSS",
                            "endpoint":           test_url,
                            "parameter":          param_name,
                            "payload":            payload,
                            "evidence":           f"Payload reflected in DOM. Screenshot: {ss_path}",
                            "severity":           "Medium",
                            "confidence":         "High",
                        }
                    )
                    logger.info(
                        "[DOM-XSS] Confirmed. URL=%s param=%s screenshot=%s",
                        test_url, param_name, ss_path,
                    )
                    # One confirmed payload per param is sufficient
                    break

            except PWTimeout:
                logger.debug("Timeout loading %s", test_url)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Playwright error on %s: %s", test_url, exc)
            finally:
                page.close()

        context.close()
        browser.close()

    return findings
