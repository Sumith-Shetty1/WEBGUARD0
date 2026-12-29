"""
scanner/csrf_scanner.py – CSRF detection stub.

STUB: Checks whether discovered forms are missing an anti-CSRF token field.
Full exploitation (submitting forged requests) is intentionally omitted.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any

from config import PAYLOADS_DIR

logger = logging.getLogger(__name__)

_CSRF_TOKEN_NAMES = {
    "csrf_token", "csrftoken", "_token", "authenticity_token",
    "__requestverificationtoken", "csrf", "xsrf_token", "_csrf",
}


def scan(
    forms: list[dict[str, Any]],
    links: list[str],
    query_params: dict[str, list[str]],
    session=None,
    timeout: int = 10,
) -> list[dict[str, Any]]:
    """
    STUB – Identify forms that appear to lack a CSRF protection token.
    Returns a list of informational (Low confidence) findings.
    """
    findings: list[dict[str, Any]] = []

    for form in forms:
        method = form.get("method", "GET").upper()
        if method != "POST":
            continue  # CSRF is relevant only for state-changing POST forms

        action = form.get("action", "")
        inputs = form.get("inputs", [])
        input_names = {(inp.get("name", "") or "").lower() for inp in inputs}
        has_token = bool(input_names & _CSRF_TOKEN_NAMES)

        if not has_token:
            findings.append(
                {
                    "vulnerability_type": "CSRF",
                    "endpoint": action,
                    "parameter": "(form)",
                    "payload": "csrf_probe",
                    "evidence": f"POST form at {action} has no detectable CSRF token field.",
                    "severity": "Medium",
                    "confidence": "Low",
                }
            )
            logger.info("[CSRF-stub] Potential missing token on %s", action)

    return findings
