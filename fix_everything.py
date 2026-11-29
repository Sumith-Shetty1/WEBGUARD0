import os

# 1. CRAWLER.PY - skip logout links entirely
crawler_code = '''"""
crawler.py – Requests + BeautifulSoup4 web crawler.
"""
from __future__ import annotations

import logging
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from bs4 import BeautifulSoup

from config import MAX_CRAWL_DEPTH, MAX_URLS, REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

class CrawlResult:
    def __init__(self) -> None:
        self.visited_urls: set[str] = set()
        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.query_params: dict[str, list[str]] = {}

def _same_host(base: str, url: str) -> bool:
    return urlparse(base).netloc == urlparse(url).netloc

def _extract_forms(page_url: str, soup: BeautifulSoup) -> list[dict[str, Any]]:
    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form"):
        action = form.get("action", "")
        action_url = urljoin(page_url, action) if action else page_url
        method = form.get("method", "get").upper()
        inputs: list[dict[str, str]] = []
        for tag in form.find_all(["input", "textarea", "select"]):
            name = tag.get("name")
            if name:
                inputs.append(
                    {
                        "name": name,
                        "type": tag.get("type", "text"),
                        "value": tag.get("value", ""),
                    }
                )
        forms.append(
            {
                "page_url": page_url,
                "action": action_url,
                "method": method,
                "inputs": inputs,
            }
        )
    return forms

def crawl(
    start_url: str,
    *,
    session: requests.Session | None = None,
    max_depth: int = MAX_CRAWL_DEPTH,
    max_urls: int = MAX_URLS,
    timeout: int = REQUEST_TIMEOUT,
) -> CrawlResult:
    sess = session or requests.Session()
    sess.headers.update({"User-Agent": "WebGuard-Crawler/1.0 (academic lab)"})

    result = CrawlResult()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])

    while queue and len(result.visited_urls) < max_urls:
        current_url, depth = queue.popleft()

        # CRITICAL FIX: Skip logout links
        if "logout" in current_url.lower():
            continue

        if current_url in result.visited_urls:
            continue
        if not _same_host(start_url, current_url):
            continue
        if depth > max_depth:
            continue

        try:
            resp = sess.get(current_url, timeout=timeout, allow_redirects=True)
        except requests.RequestException as exc:
            logger.debug("Skipping %s – %s", current_url, exc)
            continue

        result.visited_urls.add(current_url)
        result.links.append(current_url)

        qs = parse_qs(urlparse(current_url).query)
        if qs:
            result.query_params[current_url] = list(qs.keys())

        content_type = resp.headers.get("Content-Type", "")
        if "html" not in content_type:
            continue

        soup = BeautifulSoup(resp.text, "html.parser")
        result.forms.extend(_extract_forms(current_url, soup))

        if depth < max_depth:
            for a_tag in soup.find_all("a", href=True):
                href = a_tag["href"]
                next_url = urljoin(current_url, href).split("#")[0].rstrip("/")
                
                if "logout" in next_url.lower():
                    continue
                    
                if next_url not in result.visited_urls and _same_host(start_url, next_url):
                    queue.append((next_url, depth + 1))

    logger.info("Crawl finished: %d URLs, %d forms.", len(result.visited_urls), len(result.forms))
    return result
'''

# 2. APP.PY - add re-login after crawl
app_code = '''"""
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

def _run_scan(scan_id: int, target_url: str, modules: list[str]) -> None:
    start_time = datetime.now(timezone.utc).isoformat()
    update_scan_status(scan_id, "In Progress", start_time=start_time)
    _emit(scan_id, "status", "In Progress")

    try:
        import crawler
        import requests
        from bs4 import BeautifulSoup
        from ai_remediation import get_remediation

        # --- Setup Authenticated Session (with CSRF token) ---
        session = requests.Session()
        if "localhost:8080" in target_url:
            login_page = session.get("http://localhost:8080/login.php")
            soup = BeautifulSoup(login_page.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            user_token = token_input["value"] if token_input else ""
            session.post("http://localhost:8080/login.php", data={
                "username": "admin",
                "password": "password",
                "Login": "Login",
                "user_token": user_token,
            })
            _emit(scan_id, "progress", "Authenticated with DVWA (CSRF token handled).")

        # 1. Crawl
        _emit(scan_id, "progress", "Crawling target…")
        crawl_result = crawler.crawl(target_url, session=session)
        _emit(scan_id, "progress", f"Crawl complete: {len(crawl_result.visited_urls)} URLs, {len(crawl_result.forms)} forms.")

        # --- RE-LOGIN (in case the crawler hit /logout.php) ---
        if "localhost:8080" in target_url:
            login_page = session.get("http://localhost:8080/login.php")
            soup = BeautifulSoup(login_page.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            user_token = token_input["value"] if token_input else ""
            session.post("http://localhost:8080/login.php", data={
                "username": "admin",
                "password": "password",
                "Login": "Login",
                "user_token": user_token,
            })
            _emit(scan_id, "progress", "Re-authenticated with DVWA after crawl.")

        # 2. Run selected scanners
        all_raw_findings: list[dict[str, Any]] = []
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
                all_raw_findings.extend(raw)
                _emit(scan_id, "progress", f"{label}: {len(raw)} finding(s).")
            except Exception as exc:
                logger.exception("Scanner module %s failed", mod_path)
                _emit(scan_id, "progress", f"{label} error: {exc}")

        # Playwright DOM-XSS
        if "playwright" in modules:
            _emit(scan_id, "progress", "Running Playwright DOM-XSS scanner…")
            try:
                import playwright_scanner
                raw = playwright_scanner.scan(target_url, scan_id=scan_id)
                all_raw_findings.extend(raw)
                _emit(scan_id, "progress", f"DOM-XSS: {len(raw)} finding(s).")
            except Exception as exc:
                logger.exception("Playwright scanner failed")
                _emit(scan_id, "progress", f"Playwright error: {exc}")

        # 3. Persist findings + AI advice
        _emit(scan_id, "progress", "Saving findings…")
        for f in all_raw_findings:
            advice = get_remediation(
                f["vulnerability_type"], f["endpoint"],
                f.get("parameter", ""), f.get("payload", ""),
            )
            insert_finding(
                scan_id=scan_id,
                vulnerability_type=f["vulnerability_type"],
                endpoint=f["endpoint"],
                parameter=f.get("parameter", ""),
                payload=f.get("payload", ""),
                evidence=f.get("evidence", ""),
                severity=f["severity"],
                confidence=f["confidence"],
                remediation_advice=advice,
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
    if not get_scan(scan_id):
        abort(404)
    q = _get_queue(scan_id)
    def event_stream():
        yield "data: connected\\n\\n"
        while True:
            try:
                msg = q.get(timeout=25)
                yield f"event: {msg['type']}\\ndata: {msg['data']}\\n\\n"
                if msg["type"] in ("done", "error"):
                    break
            except queue.Empty:
                yield ": keepalive\\n\\n"
    return Response(event_stream(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.get("/")
def index():
    return render_template("index.html")

if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db(DB_PATH)
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
'''

with open("crawler.py", "w", encoding="utf-8") as f:
    f.write(crawler_code)
with open("app.py", "w", encoding="utf-8") as f:
    f.write(app_code)
print("Successfully rewrote crawler.py and app.py with session protection!")