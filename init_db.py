"""
init_db.py – One-time database initialisation for WebGuard.
Run once before starting the application: python init_db.py
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "webguard.db")


def init_db(db_path: str = DB_PATH) -> None:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url  TEXT    NOT NULL,
            status      TEXT    NOT NULL DEFAULT 'Pending',   -- Pending | In Progress | Completed | Failed
            start_time  TEXT,
            end_time    TEXT
        );

        CREATE TABLE IF NOT EXISTS findings (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id             INTEGER NOT NULL REFERENCES scans(id),
            vulnerability_type  TEXT    NOT NULL,   -- SQLi | XSS | CSRF | PathTraversal | OpenRedirect | DOM-XSS
            endpoint            TEXT    NOT NULL,
            parameter           TEXT,
            payload             TEXT,
            evidence            TEXT,
            severity            TEXT    NOT NULL,   -- High | Medium | Low
            confidence          TEXT    NOT NULL,   -- High | Medium | Low
            remediation_advice  TEXT
        );
        """
    )

    conn.commit()
    conn.close()
    print(f"[+] Database initialised at: {db_path}")


if __name__ == "__main__":
    init_db()
