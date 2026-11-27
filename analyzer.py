"""
analyzer.py – Correlates scanner findings with HTTP responses.

Rules table
-----------
Each entry maps (vulnerability_type, evidence_type) to (severity, confidence).

Evidence types checked:
  - "reflected"   : payload string is found verbatim in the response body.
  - "db_error"    : known database error keywords appear in the response body.
  - "redirect"    : HTTP 3xx with Location header containing the payload.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# DB error signatures
# ---------------------------------------------------------------------------
_DB_ERROR_PATTERNS: list[str] = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"sqlite3\.operationalerror",
    r"pg::syntaxerror",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
    r"syntax error.*near",
    r"unterminated string literal",
]
_DB_ERROR_RE = re.compile("|".join(_DB_ERROR_PATTERNS), re.IGNORECASE)

# ---------------------------------------------------------------------------
# Severity / Confidence rules
# (vuln_type, evidence_key) -> (severity, confidence)
# ---------------------------------------------------------------------------
_RULES: dict[tuple[str, str], tuple[str, str]] = {
    # SQLi
    ("SQLi", "db_error"):    ("High",   "High"),
    ("SQLi", "reflected"):   ("High",   "Medium"),
    # XSS
    ("XSS",  "reflected"):   ("Medium", "High"),
    # DOM-XSS
    ("DOM-XSS", "reflected"):("Medium", "High"),
    # CSRF
    ("CSRF", "no_token"):    ("Medium", "Medium"),
    # Path Traversal
    ("PathTraversal", "reflected"): ("High", "Medium"),
    # Open Redirect
    ("OpenRedirect", "redirect"):   ("Medium", "High"),
}

_DEFAULT_RULE: tuple[str, str] = ("Low", "Low")


# ---------------------------------------------------------------------------
# Public dataclass
# ---------------------------------------------------------------------------
@dataclass
class AnalysisResult:
    confirmed: bool = False
    evidence_key: str = ""
    evidence_snippet: str = ""
    severity: str = "Low"
    confidence: str = "Low"
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def analyze(
    vuln_type: str,
    payload: str,
    response_text: str,
    response_status: int = 200,
    response_headers: dict | None = None,
) -> AnalysisResult:
    """
    Determine whether a finding is confirmed and assign severity/confidence.

    Parameters
    ----------
    vuln_type:        One of SQLi, XSS, DOM-XSS, CSRF, PathTraversal, OpenRedirect.
    payload:          The string that was injected.
    response_text:    Full HTTP response body.
    response_status:  HTTP status code.
    response_headers: Response headers dict (used for redirect checks).
    """
    headers = response_headers or {}
    result = AnalysisResult()

    body_lower = response_text.lower()
    payload_lower = payload.lower()

    # --- Open Redirect check ------------------------------------------------
    if vuln_type == "OpenRedirect":
        if response_status in (301, 302, 303, 307, 308):
            location = headers.get("Location", "")
            if payload in location or payload_lower in location.lower():
                result.confirmed = True
                result.evidence_key = "redirect"
                result.evidence_snippet = f"Location: {location}"

    # --- DB error check (SQLi) ----------------------------------------------
    elif vuln_type == "SQLi":
        db_match = _DB_ERROR_RE.search(response_text)
        if db_match:
            result.confirmed = True
            result.evidence_key = "db_error"
            start = max(0, db_match.start() - 40)
            result.evidence_snippet = response_text[start : db_match.end() + 40].strip()
        elif payload_lower in body_lower:
            result.confirmed = True
            result.evidence_key = "reflected"
            idx = body_lower.index(payload_lower)
            result.evidence_snippet = response_text[max(0, idx - 20) : idx + len(payload) + 20]

    # --- Reflection check (XSS, DOM-XSS, PathTraversal) --------------------
    elif vuln_type in ("XSS", "DOM-XSS", "PathTraversal"):
        if payload_lower in body_lower:
            result.confirmed = True
            result.evidence_key = "reflected"
            idx = body_lower.index(payload_lower)
            result.evidence_snippet = response_text[max(0, idx - 20) : idx + len(payload) + 20]

    # --- CSRF: check absence of anti-CSRF token in a form ------------------
    elif vuln_type == "CSRF":
        # evidence_key is passed pre-set by the CSRF scanner stub
        pass

    # --- Assign severity / confidence from rules table ----------------------
    if result.confirmed:
        key = (vuln_type, result.evidence_key)
        result.severity, result.confidence = _RULES.get(key, _DEFAULT_RULE)

    return result
