# WebGuard – AI-Assisted Web Vulnerability Detection & Security Testing Platform

> **Academic mini-project · Defensive security only · Authorised lab targets only**

WebGuard is a DAST-style (Dynamic Application Security Testing) platform that
crawls a locally-hosted, intentionally-vulnerable target, runs configured
detection checks, correlates findings, assigns severity/confidence labels,
and produces both an interactive dashboard and a PDF report with AI-assisted
remediation advice.

---

## Architecture Overview

```
webguard/
├── app.py                      # Flask API + SSE orchestrator
├── config.py                   # Central config (env vars, paths)
├── init_db.py                  # One-time DB setup
├── db.py                       # SQLite helper
├── target_validator.py         # Authorised-target allow-list check
├── crawler.py                  # Requests + BeautifulSoup crawler
├── analyzer.py                 # Response correlation + severity rules
├── ai_remediation.py           # OpenAI-assisted fix suggestions
├── reporter.py                 # ReportLab PDF export
├── playwright_scanner.py       # Playwright DOM-XSS scanner
├── scanner/
│   ├── sqli_scanner.py         # SQL Injection module
│   ├── xss_scanner.py          # Reflected XSS module
│   ├── csrf_scanner.py         # CSRF stub
│   ├── path_traversal_scanner.py  # Path Traversal stub
│   └── open_redirect_scanner.py   # Open Redirect stub
├── payloads/
│   ├── sqli.json
│   ├── xss.json
│   ├── csrf.json
│   ├── path_traversal.json
│   └── open_redirect.json
├── templates/index.html        # Flask-served dashboard
├── static/css/style.css
├── static/js/app.js
├── tests/
│   ├── conftest.py
│   ├── test_analyzer.py
│   └── test_scanners.py
├── reports/                    # Generated PDF reports
├── screenshots/                # Playwright screenshot evidence
├── docker-compose.yml          # Vulnerable lab targets
├── requirements.txt
└── .env                        # API key + authorised targets (you create this)
```

---

## 1 · Prerequisites

| Requirement | Version |
|---|---|
| Python | 3.9 + |
| Docker Desktop | Latest |
| OpenAI API key | (or leave blank for offline fallback advice) |

---

## 2 · Setup

```bash
# Navigate into the project directory
cd "WEBGUARD MINI"

# Create a virtual environment
python -m venv venv

# Activate – Windows
venv\Scripts\activate

# Activate – Mac / Linux
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt

# Download Playwright browser binaries
playwright install
```

---

## 3 · Start the Vulnerable Test Lab (Docker)

```bash
docker-compose up -d
```

| Container | URL |
|---|---|
| DVWA (Damn Vulnerable Web App) | http://localhost:8080 |
| OWASP Juice Shop | http://localhost:3000 |
| Mutillidae II | http://localhost:8081 |

> DVWA default credentials: `admin` / `password`.  
> Set security level to **Low** in DVWA → DVWA Security for best test results.

---

## 4 · Configure Environment Variables

Create a `.env` file in the project root:

```
OPENAI_API_KEY=your_api_key_here
AUTHORIZED_TARGETS=http://localhost:8080,http://localhost:3000,http://localhost:8081
```

> If `OPENAI_API_KEY` is left blank, WebGuard falls back to built-in static
> remediation advice – the rest of the platform remains fully functional.

---

## 5 · Run the Application

```bash
# Initialise the SQLite database (run once)
python init_db.py

# Start the Flask development server
python app.py
```

Open **http://localhost:5000** in your browser.

---

## 6 · Manual Test Checklist

### A · SQL Injection + Reflected XSS
1. Enter `http://localhost:8080` in the **Target URL** field.
2. Check **SQL Injection** and **XSS (Reflected)**.
3. Click **▶ Start Scan**.
4. Watch the **Scan Progress** panel update with crawler and scanner output.
5. After completion, the **Findings Dashboard** appears.
6. Verify the table shows **Endpoint, Parameter, Payload, Evidence, Severity, Confidence**.
7. Confirm the **Severity Distribution** doughnut chart and **Findings by Type** bar chart render.

### B · AI Remediation
8. Click **🔧 Fix** on any finding.
9. A modal dialog appears with AI-generated (or static fallback) remediation advice.

### C · PDF Export
10. Click **⬇ Export PDF**.
11. A PDF file downloads containing the scan metadata, findings table, and remediation advice.

### D · DOM-Based XSS (Playwright)
12. Enter `http://localhost:3000` (Juice Shop), tick **DOM-XSS (Playwright)**.
13. After the scan, check the `screenshots/` directory for `.png` evidence files.
14. The finding row in the table will contain the screenshot path as evidence.

### E · Authorisation Guard
15. Enter `http://example.com` and click **Start Scan**.
16. The scanner must **refuse** with an error: `Target is NOT in AUTHORIZED_TARGETS`.

### F · Scan History
17. Click **Load** in the **Scan History** panel to see past scans.
18. Click **View** on a past scan to reload its findings and charts.

---

## 7 · Automated Tests (Pytest)

The test suite mocks all HTTP calls; the Docker lab is **not** required.

```bash
pytest tests/ -v
```

Expected passing tests:

| Test file | Coverage |
|---|---|
| `test_analyzer.py` | SQLi DB-error detection, reflected XSS, Open Redirect, DOM-XSS, severity/confidence rules |
| `test_scanners.py` | SQLi/XSS scanner with mocked HTTP, target validator allow-list |

---

## 8 · Tech Stack

| Layer | Technology |
|---|---|
| Backend / API | Python 3.x, Flask |
| HTTP + Parsing | Requests, BeautifulSoup4 |
| Browser Automation | Playwright (Chromium headless) |
| Database | SQLite (built-in `sqlite3`) |
| PDF Reports | ReportLab |
| AI Remediation | OpenAI Python SDK |
| Frontend | Vanilla HTML / CSS / JS, Chart.js (CDN) |
| Testing | Pytest |
| Lab Environment | Docker + docker-compose |

---

## 9 · Safety & Scope

- WebGuard **refuses** to scan any URL whose host is not in `AUTHORIZED_TARGETS`.
- All test payloads are loaded from local JSON files in `payloads/` — no hardcoded exploit strings in source code.
- No exploit chaining, no post-exploitation, no real-world target lists.
- Intended exclusively for use against **self-hosted, intentionally-vulnerable lab containers**.

---

## 10 · Extending WebGuard

| Module | Location | Status |
|---|---|---|
| SQL Injection | `scanner/sqli_scanner.py` | ✅ Implemented |
| Reflected XSS | `scanner/xss_scanner.py` | ✅ Implemented |
| DOM-based XSS | `playwright_scanner.py` | ✅ Implemented |
| CSRF | `scanner/csrf_scanner.py` | 🔶 Stub (token-absence check only) |
| Path Traversal | `scanner/path_traversal_scanner.py` | 🔶 Stub |
| Open Redirect | `scanner/open_redirect_scanner.py` | 🔶 Stub |

Stubs return informational findings and are ready for full implementation.
