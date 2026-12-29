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
