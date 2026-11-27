"""
scanner/open_redirect_scanner.py – Open Redirect detection stub.

STUB: Injects external URLs into redirect-related query parameters and
      checks whether the server follows them.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

import requests

from analyzer import analyze
from config import PAYLOADS_DIR, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "open_redirect.json")

# Common parameter names that often control redirect targets
_REDIRECT_PARAM_HINTS = {
    "redirect", "redirect_to", "redirecturl", "return", "returnto",
    "return_url", "next", "url", "goto", "destination", "forward",
}


def scan(
    forms: list[dict[str, Any]],
    links: list[str],
    query_params: dict[str, list[str]],
    session=None,
    timeout: int = REQUEST_TIMEOUT,
) -> list[dict[str, Any]]:
    """STUB – Open Redirect scanner."""
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh:
        payloads = json.load(fh)

    sess = session or requests.Session()
    findings: list[dict[str, Any]] = []

    for url, params in query_params.items():
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)

        # Only probe params that look like redirect targets
        candidate_params = [p for p in params if p.lower() in _REDIRECT_PARAM_HINTS]

        for param_name in candidate_params:
            for entry in payloads:
                payload = entry["payload"]
                test_qs = {**qs, param_name: [payload]}
                test_url = urlunparse(parsed._replace(query=urlencode(test_qs, doseq=True)))

                try:
                    resp = sess.get(test_url, timeout=timeout, allow_redirects=False)
                except requests.RequestException:
                    continue

                result = analyze(
                    "OpenRedirect", payload, resp.text, resp.status_code, dict(resp.headers)
                )
                if result.confirmed:
                    findings.append(
                        {
                            "vulnerability_type": "OpenRedirect",
                            "endpoint": test_url,
                            "parameter": param_name,
                            "payload": payload,
                            "evidence": result.evidence_snippet[:500],
                            "severity": result.severity,
                            "confidence": result.confidence,
                        }
                    )
                    logger.info("[OpenRedirect-stub] Confirmed on %s param=%s", test_url, param_name)
                    break

    return findings
