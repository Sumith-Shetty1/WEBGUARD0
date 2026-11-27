"""
db.py – Thin SQLite helper used by all WebGuard modules.
"""
from __future__ import annotations

import sqlite3
import os
from contextlib import contextmanager
from typing import Any

from config import DB_PATH


@contextmanager
def get_conn(db_path: str = DB_PATH):
    """Yield a sqlite3 connection with row_factory set to Row."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Scan helpers
# ---------------------------------------------------------------------------

def create_scan(target_url: str) -> int:
    """Insert a new scan row (status=Pending) and return its id."""
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO scans (target_url, status) VALUES (?, 'Pending')",
            (target_url,),
        )
        return cur.lastrowid  # type: ignore[return-value]


def update_scan_status(scan_id: int, status: str, start_time: str | None = None, end_time: str | None = None) -> None:
    with get_conn() as conn:
        if start_time and end_time:
            conn.execute(
                "UPDATE scans SET status=?, start_time=?, end_time=? WHERE id=?",
                (status, start_time, end_time, scan_id),
            )
        elif start_time:
            conn.execute(
                "UPDATE scans SET status=?, start_time=? WHERE id=?",
                (status, start_time, scan_id),
            )
        elif end_time:
            conn.execute(
                "UPDATE scans SET status=?, end_time=? WHERE id=?",
                (status, end_time, scan_id),
            )
        else:
            conn.execute("UPDATE scans SET status=? WHERE id=?", (status, scan_id))


def get_scan(scan_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None


def list_scans() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Finding helpers
# ---------------------------------------------------------------------------

def insert_finding(
    scan_id: int,
    vulnerability_type: str,
    endpoint: str,
    parameter: str,
    payload: str,
    evidence: str,
    severity: str,
    confidence: str,
    remediation_advice: str = "",
) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO findings
              (scan_id, vulnerability_type, endpoint, parameter,
               payload, evidence, severity, confidence, remediation_advice)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                scan_id, vulnerability_type, endpoint, parameter,
                payload, evidence, severity, confidence, remediation_advice,
            ),
        )
        return cur.lastrowid  # type: ignore[return-value]


def update_finding_remediation(finding_id: int, advice: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE findings SET remediation_advice=? WHERE id=?",
            (advice, finding_id),
        )


def get_findings(scan_id: int) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY id",
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]
