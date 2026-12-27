"""DEPRECATED legacy Phase 10 SQLite helper.

Use `src/case_store.py` (with `src/migrations.py`) for all VPhishing persistence.
That layer provides multi-tenant `organization_id` isolation, RBAC memberships,
audit logging, and dual SQLite/PostgreSQL backend support.
"""

import sqlite3
import json
import uuid

from pathlib import Path
from datetime import datetime, timezone


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_DIR = PROJECT_ROOT / "database"
DATABASE_PATH = DATABASE_DIR / "vphishing.db"


def get_connection():
    """Create a connection to the VPhishing SQLite database."""
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def init_db():
    """Create database tables if they do not already exist."""
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                filename TEXT NOT NULL,
                analyst TEXT NOT NULL,
                sha256 TEXT,
                risk_score INTEGER,
                priority TEXT,
                verdict TEXT NOT NULL DEFAULT 'Pending review',
                notes TEXT DEFAULT '',
                report_json TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                ioc_value TEXT NOT NULL,
                FOREIGN KEY (case_id)
                    REFERENCES cases(case_id)
                    ON DELETE CASCADE
            )
        """)


def save_case(
    report,
    filename,
    analyst="local-analyst",
    verdict="Pending review",
    notes="",
    case_id=None,
    sha256=None
):
    """Save an investigation report and its IOCs."""

    case_id = case_id or f"CASE-{uuid.uuid4().hex[:12].upper()}"

    risk = report.get("risk_assessment", {})
    ioc_results = report.get("ioc_results", {})

    created_at = datetime.now(timezone.utc).isoformat()

    report_json = json.dumps(report, indent=2, default=str)

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO cases (
                case_id, created_at, filename, analyst,
                sha256, risk_score, priority, verdict,
                notes, report_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            created_at,
            filename,
            analyst,
            sha256,
            risk.get("risk_score"),
            risk.get("priority"),
            verdict,
            notes,
            report_json
        ))

        for ioc_type, values in ioc_results.items():
            for value in values:
                connection.execute("""
                    INSERT INTO iocs (case_id, ioc_type, ioc_value)
                    VALUES (?, ?, ?)
                """, (case_id, ioc_type, str(value)))

    return case_id


def get_all_cases():
    """Return all investigation cases, newest first."""
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT case_id, created_at, filename, analyst,
                   sha256, risk_score, priority, verdict, notes
            FROM cases
            ORDER BY created_at DESC
        """).fetchall()

    return [dict(row) for row in rows]


def get_case(case_id):
    """Return one case and its complete report."""
    with get_connection() as connection:
        row = connection.execute("""
            SELECT * FROM cases WHERE case_id = ?
        """, (case_id,)).fetchone()

    if row is None:
        return None

    result = dict(row)
    result["report"] = json.loads(result.pop("report_json"))
    return result


def get_case_iocs(case_id):
    """Return all IOCs associated with a case."""
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT ioc_type, ioc_value
            FROM iocs
            WHERE case_id = ?
            ORDER BY ioc_type, ioc_value
        """, (case_id,)).fetchall()

    return [dict(row) for row in rows]


def update_analyst_review(case_id, verdict, notes, analyst):
    """Update the analyst's verdict and investigation notes."""
    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE cases
            SET verdict = ?, notes = ?, analyst = ?
            WHERE case_id = ?
        """, (verdict, notes, analyst, case_id))

    return cursor.rowcount > 0


if __name__ == "__main__":
    init_db()
    print("VPhishing database initialized successfully.")
    print(f"Database location: {DATABASE_PATH}")
