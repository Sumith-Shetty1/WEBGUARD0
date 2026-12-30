"""
tests/test_csrf_and_pdf.py – Regression tests for CSRF scanner and PDF export.
"""
from __future__ import annotations

import os
import sqlite3
import types
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest


def test_csrf_scanner_handles_missing_fields():
    """csrf_scanner.scan should not raise KeyError when form keys are missing."""
    from scanner import csrf_scanner

    forms = [
        {"method": "POST"},  # missing action and inputs
        {"method": "POST", "action": "/update", "inputs": [{"type": "text"}]},  # missing name
        {
            "method": "POST",
            "action": "/safe",
            "inputs": [{"name": "csrf_token", "type": "hidden"}],
        },
    ]

    findings = csrf_scanner.scan(forms, [], {})
    assert len(findings) == 2
    assert findings[0]["vulnerability_type"] == "CSRF"
    assert findings[0]["endpoint"] == ""
    assert findings[1]["endpoint"] == "/update"


def test_reporter_escapes_xml_special_chars(tmp_path, monkeypatch):
    """reporter.generate_pdf should escape &, <, > in endpoint, payload, and evidence."""
    import reporter

    monkeypatch.setattr(reporter, "REPORTS_DIR", str(tmp_path))

    scan = {
        "id": 42,
        "target_url": "http://localhost:8080/app",
        "status": "Completed",
        "start_time": "2026-01-01T00:00:00",
        "end_time": "2026-01-01T00:01:00",
    }
    findings = [
        {
            "id": 1,
            "vulnerability_type": "CSRF",
            "endpoint": "http://localhost:8080/form?a=1&b=<script>",
            "parameter": "(form)",
            "payload": "<img src=x & onerror=alert(1)>",
            "evidence": "POST form at http://localhost:8080/form?a=1&b=<script> has no token.",
            "severity": "Medium",
            "confidence": "Low",
            "remediation_advice": "Add <input name='csrf_token'> & validate server-side.",
        }
    ]

    pdf_path = reporter.generate_pdf(scan, findings)
    assert os.path.isfile(pdf_path)
    assert os.path.getsize(pdf_path) > 0


def test_csrf_scan_and_pdf_export_regression(tmp_path, monkeypatch):
    """
    Regression test: run a scan with CSRF enabled and assert that
    (a) the scan completes with findings, and (b) PDF generation succeeds.
    """
    import app as webguard_app
    import db
    import reporter
    from init_db import init_db

    test_db = str(tmp_path / "test_webguard.db")
    init_db(test_db)

    @contextmanager
    def _test_get_conn(db_path: str = test_db):
        conn = sqlite3.connect(test_db)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    monkeypatch.setattr(db, "get_conn", _test_get_conn)
    monkeypatch.setattr(reporter, "REPORTS_DIR", str(tmp_path / "reports"))

    fake_crawl = types.SimpleNamespace(
        visited_urls=["http://localhost:8080/profile"],
        links=[],
        forms=[
            {
                "page_url": "http://localhost:8080/profile",
                "action": "http://localhost:8080/profile?mode=edit&tag=<test>",
                "method": "POST",
                "inputs": [{"name": "email", "type": "text", "value": ""}],
            }
        ],
        query_params={},
    )

    mock_session = MagicMock()
    mock_session.get.return_value = MagicMock(text="<html></html>", status_code=200)

    scan_id = db.create_scan("http://localhost:8080/profile")

    with patch("requests.Session", return_value=mock_session), \
         patch("crawler.crawl", return_value=fake_crawl):
        webguard_app._run_scan(scan_id, "http://localhost:8080/profile", ["csrf"])

    scan = db.get_scan(scan_id)
    findings = db.get_findings(scan_id)

    assert scan is not None
    assert scan["status"] == "Completed"
    assert len(findings) >= 1
    assert any(f["vulnerability_type"] == "CSRF" for f in findings)

    pdf_path = reporter.generate_pdf(scan, findings)
    assert os.path.isfile(pdf_path)
    assert os.path.getsize(pdf_path) > 0


def test_csrf_scanner_edge_cases_never_raise():
    """csrf_scanner.scan handles empty/None forms, malformed items, and None values."""
    from scanner import csrf_scanner

    assert csrf_scanner.scan([]) == []
    assert csrf_scanner.scan(None) == []

    malformed_forms = [
        None,
        "not-a-dict",
        {"method": None, "action": None, "inputs": None},
        {"method": "POST"},  # missing action & inputs
        {"method": "POST", "action": None, "inputs": None},
        {"method": "POST", "action": "/submit", "inputs": [None, "bad", {"name": None}]},
        {"method": "POST", "action": "https://evil.example.com/steal", "inputs": []},  # out-of-scope
    ]

    findings = csrf_scanner.scan(malformed_forms, [], {})
    assert isinstance(findings, list)
    # 3 valid in-scope POST forms without CSRF tokens; evil.example.com skipped
    assert len(findings) == 3
    required_keys = {
        "vulnerability_type", "endpoint", "parameter",
        "payload", "evidence", "severity", "confidence",
    }
    for f in findings:
        assert required_keys.issubset(f.keys())
        for k in required_keys:
            assert isinstance(f[k], str)


def test_csrf_only_scan_completes_and_emits_done_event(tmp_path, monkeypatch):
    """A scan with modules=['csrf'] and zero forms completes and emits a 'done' SSE event."""
    import app as webguard_app
    import db
    from init_db import init_db

    test_db = str(tmp_path / "test_csrf_done.db")
    init_db(test_db)

    @contextmanager
    def _test_get_conn(db_path: str = test_db):
        conn = sqlite3.connect(test_db)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    monkeypatch.setattr(db, "get_conn", _test_get_conn)

    empty_crawl = types.SimpleNamespace(
        visited_urls=["http://localhost:8080/"],
        links=[],
        forms=[],
        query_params={},
    )
    mock_session = MagicMock()
    mock_session.get.return_value = MagicMock(text="<html></html>", status_code=200)

    scan_id = db.create_scan("http://localhost:8080")
    webguard_app._sse_queues.pop(scan_id, None)

    with patch("requests.Session", return_value=mock_session), \
         patch("crawler.crawl", return_value=empty_crawl):
        webguard_app._run_scan(scan_id, "http://localhost:8080", ["csrf"])

    scan = db.get_scan(scan_id)
    findings = db.get_findings(scan_id)
    assert scan is not None
    assert scan["status"] == "Completed"
    assert findings == []

    q = webguard_app._get_queue(scan_id)
    events = []
    while not q.empty():
        events.append(q.get_nowait())
    event_types = [e["type"] for e in events]
    assert "status" in event_types
    assert "done" in event_types


def test_mixed_scan_isolates_module_error_and_merges_findings(tmp_path, monkeypatch):
    """A mixed scan (sqli + xss + csrf) completes and merges findings even if one module raises."""
    import app as webguard_app
    import db
    from init_db import init_db
    from scanner import sqli_scanner, xss_scanner

    test_db = str(tmp_path / "test_mixed.db")
    init_db(test_db)

    @contextmanager
    def _test_get_conn(db_path: str = test_db):
        conn = sqlite3.connect(test_db)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    monkeypatch.setattr(db, "get_conn", _test_get_conn)

    fake_crawl = types.SimpleNamespace(
        visited_urls=["http://localhost:8080/search"],
        links=[],
        forms=[
            {
                "page_url": "http://localhost:8080/search",
                "action": "http://localhost:8080/search",
                "method": "POST",
                "inputs": [{"name": "q", "type": "text", "value": ""}],
            }
        ],
        query_params={},
    )
    mock_session = MagicMock()
    mock_session.get.return_value = MagicMock(text="<html></html>", status_code=200)

    sqli_finding = {
        "vulnerability_type": "SQLi",
        "endpoint": "http://localhost:8080/search",
        "parameter": "q",
        "payload": "' OR '1'='1",
        "evidence": "SQL syntax error",
        "severity": "High",
        "confidence": "High",
    }

    scan_id = db.create_scan("http://localhost:8080/search")
    webguard_app._sse_queues.pop(scan_id, None)

    with patch("requests.Session", return_value=mock_session), \
         patch("crawler.crawl", return_value=fake_crawl), \
         patch.object(sqli_scanner, "scan", return_value=[sqli_finding]), \
         patch.object(xss_scanner, "scan", side_effect=RuntimeError("simulated XSS crash")):
        webguard_app._run_scan(scan_id, "http://localhost:8080/search", ["sqli", "xss", "csrf"])

    scan = db.get_scan(scan_id)
    findings = db.get_findings(scan_id)
    assert scan is not None
    assert scan["status"] == "Completed"

    vuln_types = {f["vulnerability_type"] for f in findings}
    assert "SQLi" in vuln_types
    assert "CSRF" in vuln_types

    q = webguard_app._get_queue(scan_id)
    events = []
    while not q.empty():
        events.append(q.get_nowait())
    event_types = [e["type"] for e in events]
    assert "module_error" in event_types
    assert "done" in event_types


def test_csrf_scanner_makes_no_http_requests_and_skips_destructive_actions():
    """csrf_scanner.scan is strictly read-only and skips logout/setup/security/delete."""
    from scanner import csrf_scanner

    mock_session = MagicMock()
    forms = [
        {"method": "POST", "action": "http://localhost:8080/logout.php", "inputs": []},
        {"method": "POST", "action": "http://localhost:8080/setup.php", "inputs": []},
        {"method": "POST", "action": "http://localhost:8080/security.php", "inputs": []},
        {"method": "POST", "action": "http://localhost:8080/user/delete", "inputs": []},
        {"method": "POST", "action": "http://localhost:8080/vulnerabilities/csrf/", "inputs": [{"name": "password_new"}]},
    ]

    findings = csrf_scanner.scan(forms, [], {}, session=mock_session)
    mock_session.post.assert_not_called()
    mock_session.get.assert_not_called()
    mock_session.request.assert_not_called()

    assert len(findings) == 1
    assert findings[0]["endpoint"] == "http://localhost:8080/vulnerabilities/csrf/"


def test_authenticated_session_propagates_to_crawler_and_scanners(tmp_path, monkeypatch):
    """_run_scan passes the same authenticated session to crawler and all scanner modules."""
    import app as webguard_app
    import db
    from init_db import init_db
    from scanner import csrf_scanner, sqli_scanner, xss_scanner

    test_db = str(tmp_path / "test_session_prop.db")
    init_db(test_db)

    @contextmanager
    def _test_get_conn(db_path: str = test_db):
        conn = sqlite3.connect(test_db)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    monkeypatch.setattr(db, "get_conn", _test_get_conn)

    mock_session = MagicMock()
    fake_crawl = types.SimpleNamespace(
        visited_urls={"http://localhost:8080/"},
        links=["http://localhost:8080/"],
        forms=[],
        query_params={},
    )

    seen_sessions = {}

    def fake_crawl_fn(url, session=None, **kwargs):
        seen_sessions["crawler"] = session
        return fake_crawl

    def fake_sqli(forms, links, query_params, session=None, **kwargs):
        seen_sessions["sqli"] = session
        return []

    def fake_xss(forms, links, query_params, session=None, **kwargs):
        seen_sessions["xss"] = session
        return []

    def fake_csrf(forms, links, query_params, session=None, **kwargs):
        seen_sessions["csrf"] = session
        return []

    scan_id = db.create_scan("http://localhost:8080")
    webguard_app._sse_queues.pop(scan_id, None)

    with patch("requests.Session", return_value=mock_session), \
         patch.object(webguard_app, "_dvwa_login", return_value=(True, "OK")), \
         patch("crawler.crawl", side_effect=fake_crawl_fn), \
         patch.object(sqli_scanner, "scan", side_effect=fake_sqli), \
         patch.object(xss_scanner, "scan", side_effect=fake_xss), \
         patch.object(csrf_scanner, "scan", side_effect=fake_csrf):
        webguard_app._run_scan(scan_id, "http://localhost:8080", ["sqli", "xss", "csrf"])

    assert seen_sessions["crawler"] is mock_session
    assert seen_sessions["sqli"] is mock_session
    assert seen_sessions["xss"] is mock_session
    assert seen_sessions["csrf"] is mock_session


def test_dvwa_login_with_user_token_and_sqli_xss_findings():
    """Mocked DVWA login parses user_token, verifies session, and query-param pages yield SQLi/XSS findings."""
    import app as webguard_app
    from scanner import sqli_scanner, xss_scanner

    mock_session = MagicMock()

    def fake_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.url = url
        resp.headers = {"Content-Type": "text/html"}
        if "login.php" in url:
            resp.text = '<form><input type="hidden" name="user_token" value="tok123"></form>'
        elif "security.php" in url:
            resp.text = '<form><input type="hidden" name="user_token" value="sec456"></form>'
        elif "sqli" in url:
            resp.text = "You have an error in your SQL syntax; check the manual"
        elif "xss" in url:
            from urllib.parse import parse_qs, urlparse
            name_val = parse_qs(urlparse(url).query).get("name", [""])[0]
            resp.text = f"Hello {name_val}"
        else:
            resp.text = '<a href="logout.php">Logout</a>'
        return resp

    def fake_post(url, data=None, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.url = "http://localhost:8080/index.php"
        resp.text = '<a href="logout.php">Logout</a>'
        return resp

    mock_session.get.side_effect = fake_get
    mock_session.post.side_effect = fake_post

    ok, msg = webguard_app._dvwa_login(mock_session, "http://localhost:8080")
    assert ok is True
    assert "Authenticated" in msg

    sqli_findings = sqli_scanner.scan(
        [], [], {"http://localhost:8080/vulnerabilities/sqli/?id=1": ["id"]}, session=mock_session
    )
    xss_findings = xss_scanner.scan(
        [], [], {"http://localhost:8080/vulnerabilities/xss_r/?name=test": ["name"]}, session=mock_session
    )
    assert len(sqli_findings) >= 1
    assert sqli_findings[0]["vulnerability_type"] == "SQLi"
    assert len(xss_findings) >= 1
    assert xss_findings[0]["vulnerability_type"] == "XSS"
