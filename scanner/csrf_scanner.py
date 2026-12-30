"""
scanner/csrf_scanner.py – Safe, read-only CSRF detection module.

Checks whether discovered POST forms are missing an anti-CSRF token field.
Never submits forged requests or mutates the target site.
"""
from __future__ import annotations

import logging
from typing import Any

from config import REQUEST_TIMEOUT
from target_validator import UnauthorisedTargetError, validate_target

logger = logging.getLogger(__name__)

_CSRF_TOKEN_NAMES = {
    "csrf_token", "csrftoken", "_token", "authenticity_token",
    "__requestverificationtoken", "csrf", "xsrf_token", "_csrf",
}


def scan(
    forms: list[dict[str, Any]] | None,
    links: list[str] | None = None,
    query_params: dict[str, list[str]] | None = None,
    session=None,
    timeout: int = REQUEST_TIMEOUT,
) -> list[dict[str, Any]]:
    """
    Identify POST forms that appear to lack a CSRF protection token.
    Read-only inspection; never raises an unhandled exception.
    """
    findings: list[dict[str, Any]] = []

    try:
        if not forms or not isinstance(forms, (list, tuple)):
            return findings

        for form in forms:
            try:
                if not isinstance(form, dict):
                    continue

                method = str(form.get("method") or "GET").strip().upper()
                if method != "POST":
                    continue  # CSRF is relevant only for state-changing POST forms

                action = str(form.get("action") or "")
                action_lower = action.lower()

                # Never flag/touch destructive or auth/admin endpoints
                if any(skip in action_lower for skip in ("logout", "setup", "security", "delete")):
                    continue

                # Respect AUTHORIZED_TARGETS allow-list for absolute URLs
                if action_lower.startswith(("http://", "https://")):
                    try:
                        validate_target(action)
                    except UnauthorisedTargetError:
                        logger.warning("[CSRF] Skipping unauthorised form action: %s", action)
                        continue

                raw_inputs = form.get("inputs") or []
                if not isinstance(raw_inputs, (list, tuple)):
                    raw_inputs = []

                input_names = {
                    str(inp.get("name") or "").strip().lower()
                    for inp in raw_inputs
                    if isinstance(inp, dict)
                }
                has_token = bool(input_names & _CSRF_TOKEN_NAMES)

                if not has_token:
                    findings.append(
                        {
                            "vulnerability_type": "CSRF",
                            "endpoint": action,
                            "parameter": "(form)",
                            "payload": "csrf_probe",
                            "evidence": f"POST form at {action or '(current page)'} has no detectable CSRF token field.",
                            "severity": "Medium",
                            "confidence": "Low",
                        }
                    )
                    logger.info("[CSRF] Potential missing token on %s", action)
            except Exception as exc:
                logger.warning("[CSRF] Skipping malformed form entry: %s", exc)
                continue
    except Exception as exc:
        logger.exception("[CSRF] Unexpected error during CSRF scan: %s", exc)
        return findings

    return findings
