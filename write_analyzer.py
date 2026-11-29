code = r"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_DB_ERROR_PATTERNS = [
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

_RULES = {
    ("SQLi", "db_error"):    ("High",   "High"),
    ("SQLi", "reflected"):   ("High",   "Medium"),
    ("XSS",  "reflected"):   ("Medium", "High"),
    ("DOM-XSS", "reflected"):("Medium", "High"),
    ("CSRF", "no_token"):    ("Medium", "Medium"),
    ("PathTraversal", "reflected"): ("High", "Medium"),
    ("OpenRedirect", "redirect"):   ("Medium", "High"),
}

_DEFAULT_RULE = ("Low", "Low")

@dataclass
class AnalysisResult:
    confirmed: bool = False
    evidence_key: str = ""
    evidence_snippet: str = ""
    severity: str = "Low"
    confidence: str = "Low"
    extra: dict = field(default_factory=dict)

def analyze(
    vuln_type: str,
    payload: str,
    response_text: str,
    response_status: int = 200,
    response_headers: dict | None = None,
    baseline_text: str = "",
) -> AnalysisResult:
    headers = response_headers or {}
    result = AnalysisResult()
    body_lower = response_text.lower()
    payload_lower = payload.lower()

    if vuln_type == "OpenRedirect":
        if response_status in (301, 302, 303, 307, 308):
            location = headers.get("Location", "")
            if payload in location or payload_lower in location.lower():
                result.confirmed = True
                result.evidence_key = "redirect"
                result.evidence_snippet = f"Location: {location}"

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
        elif baseline_text and len(response_text) > (len(baseline_text) * 1.5):
            result.confirmed = True
            result.evidence_key = "db_error"
            result.evidence_snippet = f"Payload expanded response size from {len(baseline_text)} to {len(response_text)} bytes."

    elif vuln_type in ("XSS", "DOM-XSS", "PathTraversal"):
        if payload_lower in body_lower:
            result.confirmed = True
            result.evidence_key = "reflected"
            idx = body_lower.index(payload_lower)
            result.evidence_snippet = response_text[max(0, idx - 20) : idx + len(payload) + 20]

    elif vuln_type == "CSRF":
        pass

    if result.confirmed:
        key = (vuln_type, result.evidence_key)
        result.severity, result.confidence = _RULES.get(key, _DEFAULT_RULE)

    return result
"""

with open("analyzer.py", "w", encoding="utf-8") as f:
    f.write(code)
print("analyzer.py written successfully!")