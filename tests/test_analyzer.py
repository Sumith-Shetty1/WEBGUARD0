"""
tests/test_analyzer.py – Unit tests for analyzer.py

All tests run offline (no network). They verify the correlation and
severity-assignment logic using fabricated response bodies and headers.
"""
import pytest
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analyzer import analyze


# ── SQLi – database error ──────────────────────────────────────────────────
class TestSQLiAnalyzer:
    def test_db_error_mysql_confirmed(self):
        result = analyze(
            "SQLi",
            "' OR 1=1 --",
            "You have an error in your SQL syntax near '' OR 1=1'",
            200,
        )
        assert result.confirmed
        assert result.evidence_key == "db_error"
        assert result.severity    == "High"
        assert result.confidence  == "High"

    def test_db_error_sqlite_confirmed(self):
        result = analyze(
            "SQLi",
            "admin'--",
            "sqlite3.OperationalError: unrecognized token",
            500,
        )
        assert result.confirmed
        assert result.evidence_key == "db_error"

    def test_reflected_payload_sqli(self):
        payload = "' OR '1'='1"
        result  = analyze("SQLi", payload, f"Search results for: {payload}", 200)
        assert result.confirmed
        assert result.evidence_key == "reflected"
        assert result.severity    == "High"
        assert result.confidence  == "Medium"

    def test_no_error_no_reflection(self):
        result = analyze("SQLi", "' OR 1=1 --", "Welcome to the homepage!", 200)
        assert not result.confirmed
        assert result.severity   == "Low"
        assert result.confidence == "Low"

    def test_ora_error(self):
        result = analyze("SQLi", "x", "ORA-00933: SQL command not properly ended", 500)
        assert result.confirmed
        assert result.evidence_key == "db_error"


# ── XSS – reflection ──────────────────────────────────────────────────────
class TestXSSAnalyzer:
    def test_script_tag_reflected(self):
        payload = "<script>alert('XSS')</script>"
        result  = analyze("XSS", payload, f"<p>Hello {payload}</p>", 200)
        assert result.confirmed
        assert result.evidence_key == "reflected"
        assert result.severity    == "Medium"
        assert result.confidence  == "High"

    def test_img_onerror_reflected(self):
        payload = "<img src=x onerror=alert('XSS')>"
        result  = analyze("XSS", payload, f"Output: {payload}", 200)
        assert result.confirmed

    def test_no_reflection(self):
        result = analyze("XSS", "<script>alert(1)</script>", "Safe encoded &lt;script&gt;", 200)
        assert not result.confirmed

    def test_svg_case_insensitive(self):
        payload = "<SVG onload=alert(1)>"
        result  = analyze("XSS", payload, f"<div>{payload.lower()}</div>", 200)
        assert result.confirmed


# ── Open Redirect ─────────────────────────────────────────────────────────
class TestOpenRedirectAnalyzer:
    def test_confirmed_302(self):
        result = analyze(
            "OpenRedirect",
            "http://evil.example.com",
            "",
            302,
            {"Location": "http://evil.example.com"},
        )
        assert result.confirmed
        assert result.evidence_key == "redirect"
        assert result.severity    == "Medium"

    def test_not_confirmed_200(self):
        result = analyze("OpenRedirect", "http://evil.example.com", "", 200, {})
        assert not result.confirmed

    def test_not_confirmed_no_matching_location(self):
        result = analyze(
            "OpenRedirect",
            "http://evil.example.com",
            "",
            302,
            {"Location": "http://safe.example.com"},
        )
        assert not result.confirmed


# ── DOM-XSS ───────────────────────────────────────────────────────────────
class TestDOMXSSAnalyzer:
    def test_dom_reflected(self):
        payload = "<img src=x onerror=alert(1)>"
        result  = analyze("DOM-XSS", payload, f"DOM content: {payload}", 200)
        assert result.confirmed
        assert result.severity == "Medium"

    def test_dom_not_reflected(self):
        result = analyze("DOM-XSS", "<script>alert(1)</script>", "Safe page", 200)
        assert not result.confirmed
