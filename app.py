"""
app.py – WebGuard Flask application.

API routes
----------
GET  /                          → Dashboard HTML
GET  /api/scans                 → List all scans
POST /api/scans                 → Start a new scan
GET  /api/scans/<id>            → Get scan status + findings
GET  /api/scans/<id>/findings   → Findings list (JSON)
POST /api/findings/<id>/fix     → Generate AI remediation for a finding
GET  /api/scans/<id>/report     → Download PDF report
GET  /api/scans/<id>/events     → SSE stream for live progress
"""
from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_file,
    abort,
)

# ---------------------------------------------------------------------------
# Ensure project root is on sys.path regardless of CWD
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import DB_PATH
from db import (
    create_scan,
    get_findings,
    get_scan,
    insert_finding,
    list_scans,
    update_finding_remediation,
    update_scan_status,
)
from init_db import init_db
from target_validator import UnauthorisedTargetError, validate_target

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s – %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates", static_folder="static")

# ---------------------------------------------------------------------------
# SSE event queues  {scan_id: queue.Queue}
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# Background scan orchestrator
# ---------------------------------------------------------------------------

def _run_scan(scan_id: int, target_url: str, modules: list[str]) -> None:
    """Execute a full scan in a background thread."""
    start_time = datetime.now(timezone.utc).isoformat()
    update_scan_status(scan_id, "In Progress", start_time=start_time)
    _emit(scan_id, "status", "In Progress")

    try:
        import crawler
        from ai_remediation import get_remediation

        # 1. Crawl ----------------------------------------------------------
        _emit(scan_id, "progress", "Crawling target…")
        crawl_result = crawler.crawl(target_url)
        _emit(
            scan_id,
            "progress",
            f"Crawl complete: {len(crawl_result.visited_urls)} URLs, {len(crawl_result.forms)} forms.",
        )

        # 2. Run selected scanner modules -----------------------------------
        all_raw_findings: list[dict[str, Any]] = []

        module_map = {
            "sqli":           ("scanner.sqli_scanner",           "SQLi"),
            "xss":            ("scanner.xss_scanner",            "XSS"),
            "csrf":           ("scanner.csrf_scanner",           "CSRF"),
            "path_traversal": ("scanner.path_traversal_scanner", "PathTraversal"),
            "open_redirect":  ("scanner.open_redirect_scanner",  "OpenRedirect"),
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
                )
                all_raw_findings.extend(raw)
                _emit(scan_id, "progress", f"{label}: {len(raw)} finding(s).")
            except Exception as exc:  # noqa: BLE001
                logger.exception("Scanner module %s failed", mod_path)
                _emit(scan_id, "progress", f"{label} error: {exc}")

        # Playwright DOM-XSS ------------------------------------------------
        if "playwright" in modules:
            _emit(scan_id, "progress", "Running Playwright DOM-XSS scanner…")
            try:
                import playwright_scanner
                raw = playwright_scanner.scan(target_url, scan_id=scan_id)
                all_raw_findings.extend(raw)
                _emit(scan_id, "progress", f"DOM-XSS: {len(raw)} finding(s).")
            except Exception as exc:  # noqa: BLE001
                logger.exception("Playwright scanner failed")
                _emit(scan_id, "progress", f"Playwright error: {exc}")

        # 3. Persist findings + generate AI advice --------------------------
        _emit(scan_id, "progress", "Saving findings…")
        for f in all_raw_findings:
            advice = get_remediation(
                f["vulnerability_type"],
                f["endpoint"],
                f.get("parameter", ""),
                f.get("payload", ""),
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
        _emit(scan_id, "done",   f"Scan #{scan_id} complete. {len(all_raw_findings)} finding(s).")

    except Exception as exc:  # noqa: BLE001
        logger.exception("Scan %d failed", scan_id)
        update_scan_status(scan_id, "Failed")
        _emit(scan_id, "status", "Failed")
        _emit(scan_id, "error",  str(exc))


# ---------------------------------------------------------------------------
# Routes – API
# ---------------------------------------------------------------------------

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
    thread = threading.Thread(
        target=_run_scan, args=(scan_id, validated, modules), daemon=True
    )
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
        row = conn.execute(
            "SELECT * FROM findings WHERE id=?", (finding_id,)
        ).fetchone()

    if not row:
        abort(404)
    f = dict(row)

    advice = get_remediation(
        f["vulnerability_type"], f["endpoint"], f["parameter"], f["payload"]
    )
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


# ---------------------------------------------------------------------------
# Server-Sent Events
# ---------------------------------------------------------------------------

@app.get("/api/scans/<int:scan_id>/events")
def api_sse(scan_id: int):
    if not get_scan(scan_id):
        abort(404)
    q = _get_queue(scan_id)

    def event_stream():
        yield "data: connected\n\n"
        while True:
            try:
                msg = q.get(timeout=25)
                yield f"event: {msg['type']}\ndata: {msg['data']}\n\n"
                if msg["type"] in ("done", "error"):
                    break
            except queue.Empty:
                yield ": keepalive\n\n"

    return Response(event_stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---------------------------------------------------------------------------
# Frontend
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db(DB_PATH)
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
