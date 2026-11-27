"""
scanner/sqli_scanner.py – SQL Injection scanner module.

Reads payloads from payloads/sqli.json.
Tests discovered forms (POST/GET) and URL query parameters.
Uses analyzer.py to confirm findings.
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

_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "sqli.json")


def _load_payloads() -> list[dict[str, str]]:
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------

def scan(
    forms: list[dict[str, Any]],
    links: list[str],
    query_params: dict[str, list[str]],
    session: requests.Session | None = None,
    timeout: int = REQUEST_TIMEOUT,
) -> list[dict[str, Any]]:
    """
    Run SQL Injection checks.

    Returns a list of raw finding dicts (not yet persisted).
    """
    sess = session or requests.Session()
    payloads = _load_payloads()
    findings: list[dict[str, Any]] = []

    # --- Form-based injection -----------------------------------------------
    for form in forms:
        action = form["action"]
        method = form["method"]
        base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}

        for param_info in form["inputs"]:
            param_name = param_info["name"]
            for entry in payloads:
                payload = entry["payload"]
                data = {**base_data, param_name: payload}

                try:
                    if method == "POST":
                        resp = sess.post(action, data=data, timeout=timeout, allow_redirects=True)
                    else:
                        resp = sess.get(action, params=data, timeout=timeout, allow_redirects=True)
                except requests.RequestException as exc:
                    logger.debug("SQLi form probe failed %s: %s", action, exc)
                    continue

                result: AnalysisResult = analyze(
                    "SQLi", payload, resp.text, resp.status_code, dict(resp.headers)
                )
                if result.confirmed:
                    findings.append(
                        _make_finding(action, param_name, payload, result)
                    )
                    logger.info("[SQLi] Confirmed on %s param=%s", action, param_name)
                    break  # one confirmed payload per param is enough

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
                    logger.debug("SQLi URL probe failed %s: %s", test_url, exc)
                    continue

                result = analyze(
                    "SQLi", payload, resp.text, resp.status_code, dict(resp.headers)
                )
                if result.confirmed:
                    findings.append(
                        _make_finding(test_url, param_name, payload, result)
                    )
                    logger.info("[SQLi] Confirmed on %s param=%s", test_url, param_name)
                    break

    return findings


def _make_finding(
    endpoint: str,
    parameter: str,
    payload: str,
    result: AnalysisResult,
) -> dict[str, Any]:
    return {
        "vulnerability_type": "SQLi",
        "endpoint": endpoint,
        "parameter": parameter,
        "payload": payload,
        "evidence": result.evidence_snippet[:500],
        "severity": result.severity,
        "confidence": result.confidence,
    }
