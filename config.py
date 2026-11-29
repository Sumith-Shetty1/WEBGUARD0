"""
config.py – Central configuration loader for WebGuard.
Reads environment variables (or .env via manual load) and exposes
typed constants used across all modules.
"""
import os


def _load_env_file(path: str = ".env") -> None:
    """Minimal .env loader (no external deps)."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


_load_env_file()

# --- Authorisation -----------------------------------------------------------
_DEFAULT_TARGETS = (
    "http://localhost:8080,"
    "http://localhost:3000,"
    "http://localhost:8081"
)
AUTHORIZED_TARGETS: list[str] = [
    t.strip().rstrip("/")
    for t in os.environ.get("AUTHORIZED_TARGETS", _DEFAULT_TARGETS).split(",")
    if t.strip()
]

# --- OpenAI ------------------------------------------------------------------
OPENAI_API_KEY: str = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.environ.get("OPENAI_MODEL", "openai/gpt-oss-20b")
OPENAI_BASE_URL: str = os.environ.get("OPENAI_BASE_URL", "")
# --- Paths -------------------------------------------------------------------
BASE_DIR: str = os.path.dirname(os.path.abspath(__file__))
DB_PATH: str = os.path.join(BASE_DIR, "webguard.db")
PAYLOADS_DIR: str = os.path.join(BASE_DIR, "payloads")
REPORTS_DIR: str = os.path.join(BASE_DIR, "reports")
SCREENSHOTS_DIR: str = os.path.join(BASE_DIR, "screenshots")

# --- Scanner defaults --------------------------------------------------------
REQUEST_TIMEOUT: int = int(os.environ.get("REQUEST_TIMEOUT", "10"))
MAX_CRAWL_DEPTH: int = int(os.environ.get("MAX_CRAWL_DEPTH", "3"))
MAX_URLS: int = int(os.environ.get("MAX_URLS", "100"))
