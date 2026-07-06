"""
PhishGuard Enterprise — Scan History Logger
SQLite-based persistent scan history.
"""

import os
import sqlite3
from datetime import datetime

_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard_history.db")


def _get_conn():
    conn = sqlite3.connect(_DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            url TEXT NOT NULL,
            ml_result TEXT NOT NULL,
            ml_confidence REAL,
            domain_age INTEGER,
            domain_suspicious INTEGER,
            vt_malicious INTEGER,
            vt_error TEXT
        )
    """)
    conn.commit()
    return conn


def log_scan(url, ml_result, ml_confidence=None, domain_age=None,
             domain_suspicious=None, vt_malicious=None, vt_error=None):
    """Log a single scan result to the database."""
    conn = _get_conn()
    conn.execute(
        """INSERT INTO scan_history
           (timestamp, url, ml_result, ml_confidence, domain_age,
            domain_suspicious, vt_malicious, vt_error)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            datetime.now().isoformat(),
            url,
            ml_result,
            ml_confidence,
            domain_age,
            1 if domain_suspicious else 0 if domain_suspicious is not None else None,
            vt_malicious,
            vt_error,
        ),
    )
    conn.commit()
    conn.close()


def get_history(limit=200):
    """Return recent scan history as list of dicts, newest first."""
    conn = _get_conn()
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats():
    """Return aggregate stats: total scans, phishing count, safe count."""
    conn = _get_conn()
    total = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    phishing = conn.execute(
        "SELECT COUNT(*) FROM scan_history WHERE ml_result='Phishing'"
    ).fetchone()[0]
    safe = conn.execute(
        "SELECT COUNT(*) FROM scan_history WHERE ml_result='Safe'"
    ).fetchone()[0]
    conn.close()
    return {"total": total, "phishing": phishing, "safe": safe}


def clear_history():
    """Delete all scan history."""
    conn = _get_conn()
    conn.execute("DELETE FROM scan_history")
    conn.commit()
    conn.close()
