"""
app.py – WebGuard Flask application.
"""
from __future__ import annotations

import logging
import os
import queue
import sys
import threading
from datetime import datetime, timezone
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, send_file, abort

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import DB_PATH
from db import (
    create_scan, get_findings, get_scan, insert_finding,
    list_scans, update_finding_remediation, update_scan_status,
)
from init_db import init_db
from target_validator import UnauthorisedTargetError, validate_target

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s – %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates", static_folder="static")

_sse_queues: dict[int, queue.Queue] = {}
_sse_lock = threading.Lock()

def _get_queue(scan_id: int) -> queue.Queue:
    with _sse_lock:
        if scan_id not in _sse_queues:
            _sse_queues[scan_id] = queue.Queue(maxsize=200)
        return _sse_queues[scan_id]

def _emit(scan_id: int, event_type: str, data: str) -> None:
    q = _get_queue(scan_id)
    try:
        q.put_nowait({"type": event_type, "data": data})
    except queue.Full:
        pass

def _normalize_finding(raw: Any) -> dict[str, str] | None:
    """Coerce a raw scanner finding into a consistent dict of strings."""
    if not isinstance(raw, dict):
        return None
    return {
        "vulnerability_type": str(raw.get("vulnerability_type") or "Unknown"),
        "endpoint": str(raw.get("endpoint") or ""),
        "parameter": str(raw.get("parameter") or ""),
        "payload": str(raw.get("payload") or ""),
        "evidence": str(raw.get("evidence") or ""),
        "severity": str(raw.get("severity") or "Low"),
        "confidence": str(raw.get("confidence") or "Low"),
    }


def _dvwa_login(session: Any, target_url: str, timeout: int = 10) -> tuple[bool, str]:
    """
    Perform an authenticated login to DVWA using its CSRF user_token,
    verify the session is authenticated, and set security level to low.
    Returns (success, message).
    """
    from urllib.parse import urlparse
    from bs4 import BeautifulSoup

    parsed = urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    try:
        login_page = session.get(f"{base_url}/login.php", timeout=timeout, allow_redirects=True)
        soup = BeautifulSoup(login_page.text, "html.parser")
        token_input = soup.find("input", {"name": "user_token"})
        user_token = token_input["value"] if token_input and token_input.has_attr("value") else ""

        resp = session.post(
            f"{base_url}/login.php",
            data={
                "username": "admin",
                "password": "password",
                "Login": "Login",
                "user_token": user_token,
            },
            timeout=timeout,
            allow_redirects=True,
        )

        # Verify login succeeded: not still on login.php and logout.php link is present
        logged_in = ("login.php" not in (resp.url or "").lower()) and ("logout.php" in (resp.text or "").lower())
        if not logged_in:
            idx_resp = session.get(f"{base_url}/index.php", timeout=timeout, allow_redirects=True)
            logged_in = ("login.php" not in (idx_resp.url or "").lower()) and ("logout.php" in (idx_resp.text or "").lower())

        if not logged_in:
            return False, (
                f"DVWA login failed (status={resp.status_code}, final_url={resp.url}). "
                "If DVWA is freshly started, initialise its database at /setup.php."
            )

        # Set DVWA security level to low
        try:
            sec_page = session.get(f"{base_url}/security.php", timeout=timeout, allow_redirects=True)
            sec_soup = BeautifulSoup(sec_page.text, "html.parser")
            sec_tok_input = sec_soup.find("input", {"name": "user_token"})
            sec_token = sec_tok_input["value"] if sec_tok_input and sec_tok_input.has_attr("value") else ""
            session.post(
                f"{base_url}/security.php",
                data={
                    "security": "low",
                    "seclev_submit": "Submit",
                    "user_token": sec_token,
                },
                timeout=timeout,
                allow_redirects=True,
            )
            session.cookies.set("security", "low")
        except Exception as sec_exc:
            logger.warning("Could not set DVWA security level to low: %s", sec_exc)

        return True, "Authenticated with DVWA (CSRF token handled, security=low)."
    except Exception as exc:
        return False, f"DVWA login error: {exc}"


def _run_scan(scan_id: int, target_url: str, modules: list[str]) -> None:
    start_time = datetime.now(timezone.utc).isoformat()
    update_scan_status(scan_id, "In Progress", start_time=start_time)
    _emit(scan_id, "status", "In Progress")
    terminal_emitted = False

    try:
        import crawler
        import requests
        from ai_remediation import get_remediation

        # --- Setup Authenticated Session (with CSRF token) ---
        session = requests.Session()
        if "localhost:8080" in target_url:
            ok, msg = _dvwa_login(session, target_url)
            if ok:
                _emit(scan_id, "progress", msg)
            else:
                logger.warning("DVWA pre-login failed: %s", msg)
                _emit(scan_id, "module_error", msg)

        # 1. Crawl
        _emit(scan_id, "progress", "Crawling target…")
        crawl_result = crawler.crawl(target_url, session=session)
        _emit(scan_id, "progress", f"Crawl complete: {len(crawl_result.visited_urls)} URLs, {len(crawl_result.forms)} forms.")

        # --- RE-LOGIN (in case session expired during crawl) ---
        if "localhost:8080" in target_url:
            ok, msg = _dvwa_login(session, target_url)
            if ok:
                _emit(scan_id, "progress", "Re-authenticated with DVWA after crawl.")
            else:
                logger.warning("DVWA post-crawl re-login failed: %s", msg)
                _emit(scan_id, "module_error", msg)

        # 2. Run selected scanners (each isolated in its own try/except)
        all_raw_findings: list[dict[str, str]] = []
        module_map = {
            "sqli": ("scanner.sqli_scanner", "SQLi"),
            "xss": ("scanner.xss_scanner", "XSS"),
            "csrf": ("scanner.csrf_scanner", "CSRF"),
            "path_traversal": ("scanner.path_traversal_scanner", "PathTraversal"),
            "open_redirect": ("scanner.open_redirect_scanner", "OpenRedirect"),
        }

        for module_key in modules:
            if module_key not in module_map:
                continue
            mod_path, label = module_map[module_key]
            _emit(scan_id, "progress", f"Running {label} scanner…")
            try:
                import importlib
                mod = importlib.import_module(mod_path)
                raw = mod.scan(
                    crawl_result.forms,
                    crawl_result.links,
                    crawl_result.query_params,
                    session=session,
                )
                normalized = [
                    nf for item in (raw or [])
                    if (nf := _normalize_finding(item)) is not None
                ]
                all_raw_findings.extend(normalized)
                _emit(scan_id, "progress", f"{label}: {len(normalized)} finding(s).")
            except Exception as exc:
                logger.exception("Scanner module %s failed", mod_path)
                _emit(scan_id, "module_error", f"{label} error: {exc}")

        # Playwright DOM-XSS
        if "playwright" in modules:
            _emit(scan_id, "progress", "Running Playwright DOM-XSS scanner…")
            try:
                import playwright_scanner
                raw = playwright_scanner.scan(target_url, scan_id=scan_id)
                normalized = [
                    nf for item in (raw or [])
                    if (nf := _normalize_finding(item)) is not None
                ]
                all_raw_findings.extend(normalized)
                _emit(scan_id, "progress", f"DOM-XSS: {len(normalized)} finding(s).")
            except Exception as exc:
                logger.exception("Playwright scanner failed")
                _emit(scan_id, "module_error", f"Playwright error: {exc}")

        # 3. Persist findings + AI advice
        _emit(scan_id, "progress", "Saving findings…")
        for f in all_raw_findings:
            try:
                advice = get_remediation(
                    f["vulnerability_type"], f["endpoint"],
                    f["parameter"], f["payload"],
                )
            except Exception as exc:
                logger.warning("Remediation lookup failed: %s", exc)
                advice = ""
            try:
                insert_finding(
                    scan_id=scan_id,
                    vulnerability_type=f["vulnerability_type"],
                    endpoint=f["endpoint"],
                    parameter=f["parameter"],
                    payload=f["payload"],
                    evidence=f["evidence"],
                    severity=f["severity"],
                    confidence=f["confidence"],
                    remediation_advice=str(advice or ""),
                )
            except Exception as exc:
                logger.exception("Failed to insert finding %s", f)

        end_time = datetime.now(timezone.utc).isoformat()
        update_scan_status(scan_id, "Completed", end_time=end_time)
        _emit(scan_id, "status", "Completed")
        _emit(scan_id, "done", f"Scan #{scan_id} complete. {len(all_raw_findings)} finding(s).")
        terminal_emitted = True

    except Exception as exc:
        logger.exception("Scan %d failed", scan_id)
        update_scan_status(scan_id, "Failed")
        _emit(scan_id, "status", "Failed")
        _emit(scan_id, "error", str(exc))
        terminal_emitted = True
    finally:
        if not terminal_emitted:
            update_scan_status(scan_id, "Failed")
            _emit(scan_id, "status", "Failed")
            _emit(scan_id, "error", "Scan terminated unexpectedly.")

@app.get("/api/scans")
def api_list_scans():
    return jsonify(list_scans())

@app.post("/api/scans")
def api_start_scan():
    body = request.get_json(silent=True) or {}
    target_url = (body.get("target_url") or "").strip()
    modules = body.get("modules") or ["sqli", "xss"]
    if not target_url:
        return jsonify({"error": "target_url is required"}), 400
    try:
        validated = validate_target(target_url)
    except UnauthorisedTargetError as exc:
        return jsonify({"error": str(exc)}), 403
    scan_id = create_scan(validated)
    thread = threading.Thread(target=_run_scan, args=(scan_id, validated, modules), daemon=True)
    thread.start()
    return jsonify({"scan_id": scan_id, "status": "Pending"}), 202

@app.get("/api/scans/<int:scan_id>")
def api_get_scan(scan_id: int):
    scan = get_scan(scan_id)
    if not scan:
        abort(404)
    findings = get_findings(scan_id)
    return jsonify({"scan": scan, "findings": findings})

@app.get("/api/scans/<int:scan_id>/findings")
def api_get_findings(scan_id: int):
    if not get_scan(scan_id):
        abort(404)
    return jsonify(get_findings(scan_id))

@app.post("/api/findings/<int:finding_id>/fix")
def api_generate_fix(finding_id: int):
    from db import get_conn
    from ai_remediation import get_remediation
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if not row:
        abort(404)
    f = dict(row)
    advice = get_remediation(f["vulnerability_type"], f["endpoint"], f["parameter"], f["payload"])
    update_finding_remediation(finding_id, advice)
    return jsonify({"finding_id": finding_id, "remediation_advice": advice})

@app.get("/api/scans/<int:scan_id>/report")
def api_download_report(scan_id: int):
    scan = get_scan(scan_id)
    if not scan:
        abort(404)
    findings = get_findings(scan_id)
    from reporter import generate_pdf
    path = generate_pdf(scan, findings)
    return send_file(path, as_attachment=True, download_name=os.path.basename(path))

@app.get("/api/scans/<int:scan_id>/events")
def api_sse(scan_id: int):
    scan = get_scan(scan_id)
    if not scan:
        abort(404)
    q = _get_queue(scan_id)

    def event_stream():
        yield "data: connected\n\n"
        while True:
            try:
                msg = q.get(timeout=5)
                yield f"event: {msg['type']}\ndata: {msg['data']}\n\n"
                if msg["type"] in ("done", "error"):
                    break
            except queue.Empty:
                current = get_scan(scan_id)
                if current and current["status"] in ("Completed", "Failed"):
                    if current["status"] == "Completed":
                        yield "event: status\ndata: Completed\n\n"
                        yield f"event: done\ndata: Scan #{scan_id} complete.\n\n"
                    else:
                        yield "event: status\ndata: Failed\n\n"
                        yield f"event: error\ndata: Scan #{scan_id} failed.\n\n"
                    break
                yield ": keepalive\n\n"

    return Response(event_stream(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.get("/")
def index():
    return render_template("index.html")

if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db(DB_PATH)
    # CHANGED PORT TO 5001 HERE
    app.run(host="0.0.0.0", port=5001, debug=False, threaded=True)