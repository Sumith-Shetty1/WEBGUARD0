"""
scanner/path_traversal_scanner.py – Path Traversal detection stub.

STUB: Injects traversal sequences into URL parameters and checks for
      known file content signatures in the response.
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

_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "path_traversal.json")

# Signatures that indicate successful traversal
_SUCCESS_SIGNATURES = ["root:x:", "[boot loader]", "for 16-bit app support"]


def scan(
    forms: list[dict[str, Any]],
    links: list[str],
    query_params: dict[str, list[str]],
    session=None,
    timeout: int = REQUEST_TIMEOUT,
) -> list[dict[str, Any]]:
    """STUB – Path Traversal scanner."""
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh:
        payloads = json.load(fh)

    sess = session or requests.Session()
    findings: list[dict[str, Any]] = []

    for url, params in query_params.items():
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)

        for param_name in params:
            for entry in payloads:
                payload = entry["payload"]
                test_qs = {**qs, param_name: [payload]}
                test_url = urlunparse(parsed._replace(query=urlencode(test_qs, doseq=True)))

                try:
                    resp = sess.get(test_url, timeout=timeout, allow_redirects=False)
                except requests.RequestException:
                    continue

                body_lower = resp.text.lower()
                for sig in _SUCCESS_SIGNATURES:
                    if sig.lower() in body_lower:
                        findings.append(
                            {
                                "vulnerability_type": "PathTraversal",
                                "endpoint": test_url,
                                "parameter": param_name,
                                "payload": payload,
                                "evidence": f"Signature '{sig}' found in response.",
                                "severity": "High",
                                "confidence": "Medium",
                            }
                        )
                        logger.info("[PathTraversal-stub] Hit on %s param=%s", test_url, param_name)
                        break

    return findings
