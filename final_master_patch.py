import os

# 1. Rewrite app.py (Foolproof Login & Re-login)
app_code = '''"""
app.py – WebGuard Flask application.
"""
from __future__ import annotations
import logging, os, queue, sys, threading
from datetime import datetime, timezone
from typing import Any
from flask import Flask, Response, jsonify, render_template, request, send_file, abort
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import DB_PATH
from db import (create_scan, get_findings, get_scan, insert_finding, list_scans, update_finding_remediation, update_scan_status)
from init_db import init_db
from target_validator import UnauthorisedTargetError, validate_target

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s – %(message)s")
logger = logging.getLogger(__name__)
app = Flask(__name__, template_folder="templates", static_folder="static")
_sse_queues: dict[int, queue.Queue] = {}
_sse_lock = threading.Lock()

def _get_queue(scan_id: int) -> queue.Queue:
    with _sse_lock:
        if scan_id not in _sse_queues: _sse_queues[scan_id] = queue.Queue(maxsize=200)
        return _sse_queues[scan_id]

def _emit(scan_id: int, event_type: str, data: str) -> None:
    q = _get_queue(scan_id)
    try: q.put_nowait({"type": event_type, "data": data})
    except queue.Full: pass

def _run_scan(scan_id: int, target_url: str, modules: list[str]) -> None:
    start_time = datetime.now(timezone.utc).isoformat()
    update_scan_status(scan_id, "In Progress", start_time=start_time)
    _emit(scan_id, "status", "In Progress")

    try:
        import crawler, requests
        from bs4 import BeautifulSoup
        from ai_remediation import get_remediation

        session = requests.Session()
        if "localhost:8080" in target_url:
            login_url = "http://localhost:8080/login.php"
            resp = session.get(login_url)
            soup = BeautifulSoup(resp.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            if token_input:
                token = token_input["value"]
                session.post(login_url, data={"username": "admin", "password": "password", "Login": "Login", "user_token": token})
                _emit(scan_id, "progress", "Authenticated with DVWA (CSRF token handled).")

        _emit(scan_id, "progress", "Crawling target…")
        crawl_result = crawler.crawl(target_url, session=session)
        _emit(scan_id, "progress", f"Crawl complete: {len(crawl_result.visited_urls)} URLs, {len(crawl_result.forms)} forms.")

        # Re-login just in case crawler hit a logout link
        if "localhost:8080" in target_url:
            login_url = "http://localhost:8080/login.php"
            resp = session.get(login_url)
            soup = BeautifulSoup(resp.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            if token_input:
                session.post(login_url, data={"username": "admin", "password": "password", "Login": "Login", "user_token": token_input["value"]})
                _emit(scan_id, "progress", "Re-authenticated with DVWA.")

        all_raw_findings = []
        module_map = {
            "sqli": ("scanner.sqli_scanner", "SQLi"),
            "xss": ("scanner.xss_scanner", "XSS"),
            "csrf": ("scanner.csrf_scanner", "CSRF"),
            "path_traversal": ("scanner.path_traversal_scanner", "PathTraversal"),
            "open_redirect": ("scanner.open_redirect_scanner", "OpenRedirect"),
        }

        for module_key in modules:
            if module_key not in module_map: continue
            mod_path, label = module_map[module_key]
            _emit(scan_id, "progress", f"Running {label} scanner…")
            try:
                import importlib
                mod = importlib.import_module(mod_path)
                raw = mod.scan(crawl_result.forms, crawl_result.links, crawl_result.query_params, session=session)
                all_raw_findings.extend(raw)
                _emit(scan_id, "progress", f"{label}: {len(raw)} finding(s).")
            except Exception as exc:
                logger.exception("Scanner %s failed", mod_path)
                _emit(scan_id, "progress", f"{label} error: {exc}")

        if "playwright" in modules:
            _emit(scan_id, "progress", "Running Playwright DOM-XSS scanner…")
            try:
                import playwright_scanner
                raw = playwright_scanner.scan(target_url, scan_id=scan_id)
                all_raw_findings.extend(raw)
                _emit(scan_id, "progress", f"DOM-XSS: {len(raw)} finding(s).")
            except Exception as exc:
                _emit(scan_id, "progress", f"Playwright error: {exc}")

        _emit(scan_id, "progress", "Saving findings…")
        for f in all_raw_findings:
            advice = get_remediation(f["vulnerability_type"], f["endpoint"], f.get("parameter", ""), f.get("payload", ""))
            insert_finding(
                scan_id=scan_id, vulnerability_type=f["vulnerability_type"], endpoint=f["endpoint"],
                parameter=f.get("parameter", ""), payload=f.get("payload", ""), evidence=f.get("evidence", ""),
                severity=f["severity"], confidence=f["confidence"], remediation_advice=advice,
            )

        end_time = datetime.now(timezone.utc).isoformat()
        update_scan_status(scan_id, "Completed", end_time=end_time)
        _emit(scan_id, "status", "Completed")
        _emit(scan_id, "done", f"Scan #{scan_id} complete. {len(all_raw_findings)} finding(s).")

    except Exception as exc:
        logger.exception("Scan %d failed", scan_id)
        update_scan_status(scan_id, "Failed")
        _emit(scan_id, "status", "Failed")
        _emit(scan_id, "error", str(exc))

@app.get("/api/scans")
def api_list_scans(): return jsonify(list_scans())

@app.post("/api/scans")
def api_start_scan():
    body = request.get_json(silent=True) or {}
    target_url = (body.get("target_url") or "").strip()
    modules = body.get("modules") or ["sqli", "xss"]
    if not target_url: return jsonify({"error": "target_url is required"}), 400
    try: validated = validate_target(target_url)
    except UnauthorisedTargetError as exc: return jsonify({"error": str(exc)}), 403
    scan_id = create_scan(validated)
    threading.Thread(target=_run_scan, args=(scan_id, validated, modules), daemon=True).start()
    return jsonify({"scan_id": scan_id, "status": "Pending"}), 202

@app.get("/api/scans/<int:scan_id>")
def api_get_scan(scan_id: int):
    scan = get_scan(scan_id)
    if not scan: abort(404)
    return jsonify({"scan": scan, "findings": get_findings(scan_id)})

@app.get("/api/scans/<int:scan_id>/findings")
def api_get_findings(scan_id: int):
    if not get_scan(scan_id): abort(404)
    return jsonify(get_findings(scan_id))

@app.post("/api/findings/<int:finding_id>/fix")
def api_generate_fix(finding_id: int):
    from db import get_conn
    from ai_remediation import get_remediation
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if not row: abort(404)
    f = dict(row)
    advice = get_remediation(f["vulnerability_type"], f["endpoint"], f["parameter"], f["payload"])
    update_finding_remediation(finding_id, advice)
    return jsonify({"finding_id": finding_id, "remediation_advice": advice})

@app.get("/api/scans/<int:scan_id>/report")
def api_download_report(scan_id: int):
    scan = get_scan(scan_id)
    if not scan: abort(404)
    from reporter import generate_pdf
    path = generate_pdf(scan, get_findings(scan_id))
    return send_file(path, as_attachment=True, download_name=os.path.basename(path))

@app.get("/api/scans/<int:scan_id>/events")
def api_sse(scan_id: int):
    if not get_scan(scan_id): abort(404)
    q = _get_queue(scan_id)
    def event_stream():
        yield "data: connected\\n\\n"
        while True:
            try:
                msg = q.get(timeout=25)
                yield f"event: {msg['type']}\\ndata: {msg['data']}\\n\\n"
                if msg["type"] in ("done", "error"): break
            except queue.Empty: yield ": keepalive\\n\\n"
    return Response(event_stream(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.get("/")
def index(): return render_template("index.html")

if __name__ == "__main__":
    if not os.path.exists(DB_PATH): init_db(DB_PATH)
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
'''

# 2. Rewrite sqli_scanner.py (Final Fixes)
sqli_code = '''"""
scanner/sqli_scanner.py
"""
from __future__ import annotations
import json, logging, os
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
import requests
from analyzer import analyze, AnalysisResult
from config import PAYLOADS_DIR, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)
_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "sqli.json")

def _load_payloads() -> list[dict[str, str]]:
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh: return json.load(fh)

def scan(forms, links, query_params, session=None, timeout=REQUEST_TIMEOUT):
    sess = session or requests.Session()
    payloads = _load_payloads()
    findings = []

    for form in forms:
        action = form["action"].split('#')[0]
        method = form["method"]
        base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}
        
        if "Submit" not in base_data: base_data["Submit"] = "Submit"
        elif "submit" not in base_data: base_data["submit"] = "Submit"

        try:
            if method == "POST": baseline_resp = sess.post(action, data=base_data, timeout=timeout, allow_redirects=True)
            else: baseline_resp = sess.get(action, params=base_data, timeout=timeout, allow_redirects=True)
            baseline_text = baseline_resp.text
        except requests.RequestException: baseline_text = ""

        for param_info in form["inputs"]:
            param_name = param_info["name"]
            if param_name.lower() in ("submit", "login"): continue

            for entry in payloads:
                payload = entry["payload"]
                data = {**base_data, param_name: payload}
                try:
                    if method == "POST": resp = sess.post(action, data=data, timeout=timeout, allow_redirects=True)
                    else: resp = sess.get(action, params=data, timeout=timeout, allow_redirects=True)
                except requests.RequestException: continue

                result = analyze("SQLi", payload, resp.text, resp.status_code, dict(resp.headers), baseline_text=baseline_text)
                if result.confirmed:
                    findings.append(_make_finding(action, param_name, payload, result))
                    break

    for url, params in query_params.items():
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        for param_name in params:
            for entry in payloads:
                payload = entry["payload"]
                test_url = urlunparse(parsed._replace(query=urlencode({**qs, param_name: [payload]}, doseq=True)))
                try: resp = sess.get(test_url, timeout=timeout, allow_redirects=True)
                except requests.RequestException: continue
                result = analyze("SQLi", payload, resp.text, resp.status_code, dict(resp.headers))
                if result.confirmed:
                    findings.append(_make_finding(test_url, param_name, payload, result))
                    break
    return findings

def _make_finding(endpoint, parameter, payload, result):
    return {
        "vulnerability_type": "SQLi", "endpoint": endpoint, "parameter": parameter, "payload": payload,
        "evidence": result.evidence_snippet[:500], "severity": result.severity, "confidence": result.confidence,
    }
'''

# 3. Rewrite xss_scanner.py (Final Fixes)
xss_code = '''"""
scanner/xss_scanner.py
"""
from __future__ import annotations
import json, logging, os
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
import requests
from analyzer import analyze, AnalysisResult
from config import PAYLOADS_DIR, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)
_PAYLOAD_FILE = os.path.join(PAYLOADS_DIR, "xss.json")

def _load_payloads() -> list[dict[str, str]]:
    with open(_PAYLOAD_FILE, "r", encoding="utf-8") as fh: return json.load(fh)

def scan(forms, links, query_params, session=None, timeout=REQUEST_TIMEOUT):
    sess = session or requests.Session()
    payloads = _load_payloads()
    findings = []

    for form in forms:
        action = form["action"].split('#')[0]
        method = form["method"]
        base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}
        
        if "Submit" not in base_data: base_data["Submit"] = "Submit"
        elif "submit" not in base_data: base_data["submit"] = "Submit"

        for param_info in form["inputs"]:
            param_name = param_info["name"]
            if param_name.lower() in ("submit", "login"): continue

            for entry in payloads:
                payload = entry["payload"]
                data = {**base_data, param_name: payload}
                try:
                    if method == "POST": resp = sess.post(action, data=data, timeout=timeout, allow_redirects=True)
                    else: resp = sess.get(action, params=data, timeout=timeout, allow_redirects=True)
                except requests.RequestException: continue

                result = analyze("XSS", payload, resp.text, resp.status_code, dict(resp.headers))
                if result.confirmed:
                    findings.append(_make_finding(action, param_name, payload, result))
                    break

    for url, params in query_params.items():
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        for param_name in params:
            for entry in payloads:
                payload = entry["payload"]
                test_url = urlunparse(parsed._replace(query=urlencode({**qs, param_name: [payload]}, doseq=True)))
                try: resp = sess.get(test_url, timeout=timeout, allow_redirects=True)
                except requests.RequestException: continue
                result = analyze("XSS", payload, resp.text, resp.status_code, dict(resp.headers))
                if result.confirmed:
                    findings.append(_make_finding(test_url, param_name, payload, result))
                    break
    return findings

def _make_finding(endpoint, parameter, payload, result):
    return {
        "vulnerability_type": "XSS", "endpoint": endpoint, "parameter": parameter, "payload": payload,
        "evidence": result.evidence_snippet[:500], "severity": result.severity, "confidence": result.confidence,
    }
'''

with open("app.py", "w", encoding="utf-8") as f: f.write(app_code)
with open("scanner/sqli_scanner.py", "w", encoding="utf-8") as f: f.write(sqli_code)
with open("scanner/xss_scanner.py", "w", encoding="utf-8") as f: f.write(xss_code)
print("✅ Successfully rewrote app.py, sqli_scanner.py, and xss_scanner.py with absolute final fixes!")