code = r'''
"""
scanner/xss_scanner.py – Cross-Site Scripting (Reflected XSS) scanner module.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

import requests

from analyzer import analyze, AnalysisResult
from config import PAYLOADS_DIR, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "xss.json")

def _load_payloads() -> list[dict[str, str]]:
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)

def scan(
    forms: list[dict[str, Any]],
    links: list[str],
    query_params: dict[str, list[str]],
    session: requests.Session | None = None,
    timeout: int = REQUEST_TIMEOUT,
) -> list[dict[str, Any]]:
    sess = session or requests.Session()
    payloads = _load_payloads()
    findings: list[dict[str, Any]] = []

    # --- Form-based injection -----------------------------------------------
    for form in forms:
        action = form["action"]
        method = form["method"]
        base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}

        # Add Submit button if missing
        if "Submit" not in base_data:
            base_data["Submit"] = "Submit"
        elif "submit" not in base_data:
            base_data["submit"] = "Submit"

        for param_info in form["inputs"]:
            param_name = param_info["name"]
            
            # Skip scanning the Submit button itself
            if param_name.lower() in ("submit", "login"):
                continue

            for entry in payloads:
                payload = entry["payload"]
                data = {**base_data, param_name: payload}

                try:
                    if method == "POST":
                        resp = sess.post(action, data=data, timeout=timeout, allow_redirects=True)
                    else:
                        resp = sess.get(action, params=data, timeout=timeout, allow_redirects=True)
                except requests.RequestException as exc:
                    logger.debug("XSS form probe failed %s: %s", action, exc)
                    continue

                result: AnalysisResult = analyze(
                    "XSS", payload, resp.text, resp.status_code, dict(resp.headers)
                )
                if result.confirmed:
                    findings.append(
                        _make_finding(action, param_name, payload, result)
                    )
                    logger.info("[XSS] Confirmed on %s param=%s", action, param_name)
                    break

    # --- Query-parameter injection ------------------------------------------
    for url, params in query_params.items():
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)

        for param_name in params:
            for entry in payloads:
                payload = entry["payload"]
                test_qs = {**qs, param_name: [payload]}
                test_url = urlunparse(
                    parsed._replace(query=urlencode(test_qs, doseq=True))
                )

                try:
                    resp = sess.get(test_url, timeout=timeout, allow_redirects=True)
                except requests.RequestException as exc:
                    logger.debug("XSS URL probe failed %s: %s", test_url, exc)
                    continue

                result = analyze(
                    "XSS", payload, resp.text, resp.status_code, dict(resp.headers)
                )
                if result.confirmed:
                    findings.append(
                        _make_finding(test_url, param_name, payload, result)
                    )
                    logger.info("[XSS] Confirmed on %s param=%s", test_url, param_name)
                    break

    return findings

def _make_finding(
    endpoint: str,
    parameter: str,
    payload: str,
    result: AnalysisResult,
) -> dict[str, Any]:
    return {
        "vulnerability_type": "XSS",
        "endpoint": endpoint,
        "parameter": parameter,
        "payload": payload,
        "evidence": result.evidence_snippet[:500],
        "severity": result.severity,
        "confidence": result.confidence,
    }
'''

with open("scanner/xss_scanner.py", "w", encoding="utf-8") as f:
    f.write(code)
print("xss_scanner.py updated successfully with Submit fix!")