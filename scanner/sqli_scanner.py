"""
scanner/sqli_scanner.py
"""
from __future__ import annotations
import json, logging, os
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
import requests
from analyzer import analyze, AnalysisResult
from config import PAYLOADS_DIR, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)
_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "sqli.json")

def _load_payloads() -> list[dict[str, str]]:
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh: return json.load(fh)

def scan(forms, links, query_params, session=None, timeout=REQUEST_TIMEOUT):
    sess = session or requests.Session()
    payloads = _load_payloads()
    findings = []

    for form in forms:
        action = form["action"].split('#')[0]
        if any(x in action for x in ("setup.php", "login.php", "logout.php", "security.php")):
            continue
        method = form["method"]
        base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}
        
        if "Submit" not in base_data: base_data["Submit"] = "Submit"
        elif "submit" not in base_data: base_data["submit"] = "Submit"

        try:
            if method == "POST": baseline_resp = sess.post(action, data=base_data, timeout=timeout, allow_redirects=True)
            else: baseline_resp = sess.get(action, params=base_data, timeout=timeout, allow_redirects=True)
            baseline_text = baseline_resp.text
        except requests.RequestException: baseline_text = ""

        for param_info in form["inputs"]:
            param_name = param_info["name"]
            if param_name.lower() in ("submit", "login"): continue

            for entry in payloads:
                payload = entry["payload"]
                data = {**base_data, param_name: payload}
                try:
                    if method == "POST": resp = sess.post(action, data=data, timeout=timeout, allow_redirects=True)
                    else: resp = sess.get(action, params=data, timeout=timeout, allow_redirects=True)
                except requests.RequestException: continue

                result = analyze("SQLi", payload, resp.text, resp.status_code, dict(resp.headers), baseline_text=baseline_text)
                if result.confirmed:
                    findings.append(_make_finding(action, param_name, payload, result))
                    break

    for url, params in query_params.items():
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        for param_name in params:
            for entry in payloads:
                payload = entry["payload"]
                test_url = urlunparse(parsed._replace(query=urlencode({**qs, param_name: [payload]}, doseq=True)))
                try: resp = sess.get(test_url, timeout=timeout, allow_redirects=True)
                except requests.RequestException: continue
                result = analyze("SQLi", payload, resp.text, resp.status_code, dict(resp.headers))
                if result.confirmed:
                    findings.append(_make_finding(test_url, param_name, payload, result))
                    break
    return findings

def _make_finding(endpoint, parameter, payload, result):
    return {
        "vulnerability_type": "SQLi", "endpoint": endpoint, "parameter": parameter, "payload": payload,
        "evidence": result.evidence_snippet[:500], "severity": result.severity, "confidence": result.confidence,
    }
