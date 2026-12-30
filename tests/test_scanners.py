"""
tests/test_scanners.py – Unit tests for SQLi and XSS scanner modules.

All HTTP calls are mocked via unittest.mock.patch; the Docker lab is NOT required.
"""
import json
import os
import sys
import types
from unittest.mock import MagicMock, patch

import pytest

# Ensure project root is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ── Helpers ────────────────────────────────────────────────────────────────

def _mock_response(text: str, status_code: int = 200, headers: dict | None = None):
    resp = MagicMock()
    resp.text        = text
    resp.status_code = status_code
    resp.headers     = headers or {"Content-Type": "text/html"}
    return resp


SAMPLE_FORMS = [
    {
        "page_url": "http://localhost:8080/login",
        "action":   "http://localhost:8080/login",
        "method":   "POST",
        "inputs":   [
            {"name": "username", "type": "text",     "value": ""},
            {"name": "password", "type": "password", "value": ""},
        ],
    }
]

SAMPLE_QUERY_PARAMS = {
    "http://localhost:8080/search?q=test": ["q"]
}


# ── SQLi scanner ───────────────────────────────────────────────────────────
class TestSQLiScanner:
    def test_detects_db_error_in_form(self):
        from scanner import sqli_scanner

        db_error_body = "You have an error in your SQL syntax near '' OR 1=1'"

        with patch("scanner.sqli_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.post.return_value = _mock_response(db_error_body, 200)
            sess.get.return_value  = _mock_response("OK", 200)

            findings = sqli_scanner.scan(
                SAMPLE_FORMS, [], {}, session=sess
            )

        assert len(findings) >= 1
        assert findings[0]["vulnerability_type"] == "SQLi"
        assert findings[0]["severity"]           == "High"
        assert findings[0]["confidence"]         == "High"

    def test_no_finding_on_clean_response(self):
        from scanner import sqli_scanner

        with patch("scanner.sqli_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.post.return_value = _mock_response("Welcome, user!", 200)
            sess.get.return_value  = _mock_response("Welcome, user!", 200)

            findings = sqli_scanner.scan(SAMPLE_FORMS, [], {}, session=sess)

        assert findings == []

    def test_detects_reflected_in_query_param(self):
        from scanner import sqli_scanner

        payload = "1' OR '1'='1"
        reflected_body = f"Search results for: {payload}"

        with patch("scanner.sqli_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.get.return_value = _mock_response(reflected_body, 200)

            findings = sqli_scanner.scan([], [], SAMPLE_QUERY_PARAMS, session=sess)

        assert len(findings) >= 1
        assert findings[0]["parameter"] == "q"

    def test_finding_has_required_keys(self):
        from scanner import sqli_scanner

        db_error_body = "sqlite3.OperationalError: unrecognized token"
        with patch("scanner.sqli_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.post.return_value = _mock_response(db_error_body, 500)
            sess.get.return_value  = _mock_response("OK", 200)
            findings = sqli_scanner.scan(SAMPLE_FORMS, [], {}, session=sess)

        required = {"vulnerability_type", "endpoint", "parameter", "payload", "evidence", "severity", "confidence"}
        for f in findings:
            assert required.issubset(f.keys()), f"Missing keys in finding: {f}"


# ── XSS scanner ────────────────────────────────────────────────────────────
class TestXSSScanner:
    def test_detects_reflected_script_tag_in_form(self):
        from scanner import xss_scanner

        payload = "<script>alert('XSS')</script>"
        body    = f"<html><body><p>Hello {payload}</p></body></html>"

        with patch("scanner.xss_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.post.return_value = _mock_response(body, 200)
            sess.get.return_value  = _mock_response("OK", 200)

            findings = xss_scanner.scan(SAMPLE_FORMS, [], {}, session=sess)

        assert len(findings) >= 1
        assert findings[0]["vulnerability_type"] == "XSS"
        assert findings[0]["severity"]           == "Medium"
        assert findings[0]["confidence"]         == "High"

    def test_no_finding_on_encoded_output(self):
        from scanner import xss_scanner

        # Server properly HTML-encodes the output
        body = "&lt;script&gt;alert('XSS')&lt;/script&gt;"

        with patch("scanner.xss_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.post.return_value = _mock_response(body, 200)
            sess.get.return_value  = _mock_response(body, 200)
            findings = xss_scanner.scan(SAMPLE_FORMS, [], {}, session=sess)

        assert findings == []

    def test_detects_reflected_in_query_param(self):
        from scanner import xss_scanner

        payload = "<img src=x onerror=alert('XSS')>"
        body    = f"Search: {payload}"

        with patch("scanner.xss_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.get.return_value = _mock_response(body, 200)
            findings = xss_scanner.scan([], [], SAMPLE_QUERY_PARAMS, session=sess)

        assert len(findings) >= 1

    def test_network_error_does_not_crash(self):
        """A RequestException should be swallowed gracefully."""
        import requests as req_lib
        from scanner import xss_scanner

        with patch("scanner.xss_scanner.requests.Session") as MockSession:
            sess = MockSession.return_value
            sess.post.side_effect = req_lib.ConnectionError("refused")
            sess.get.side_effect  = req_lib.ConnectionError("refused")
            findings = xss_scanner.scan(SAMPLE_FORMS, [], SAMPLE_QUERY_PARAMS, session=sess)

        assert isinstance(findings, list)


# ── Target validator ───────────────────────────────────────────────────────
class TestTargetValidator:
    def test_authorised_target_accepted(self):
        from target_validator import validate_target
        url = validate_target("http://localhost:8080/dvwa")
        assert url == "http://localhost:8080/dvwa"

    def test_unauthorised_target_rejected(self):
        from target_validator import validate_target, UnauthorisedTargetError
        with pytest.raises(UnauthorisedTargetError):
            validate_target("http://example.com")

    def test_empty_url_rejected(self):
        from target_validator import validate_target, UnauthorisedTargetError
        with pytest.raises(UnauthorisedTargetError):
            validate_target("")

    def test_invalid_scheme_rejected(self):
        from target_validator import validate_target, UnauthorisedTargetError
        with pytest.raises(UnauthorisedTargetError):
            validate_target("ftp://localhost:8080")
