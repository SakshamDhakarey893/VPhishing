"""SQLite persistence and CSV IOC tracker management for VPhishing."""

from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path
from typing import Any

from config import Config

CSV_FIELDNAMES = [
    "timestamp",
    "email_subject",
    "ioc_type",
    "ioc_value",
    "source",
    "reputation",
    "confidence",
    "notes",
]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) in CSV cells."""
    text = str(value if value is not None else "")
    stripped = text.lstrip(" ")
    if stripped.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def _get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    target = Path(db_path or Config.DB_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Create SQLite tables if they do not exist."""
    with _get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                filename TEXT NOT NULL,
                subject TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence TEXT NOT NULL,
                summary TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER,
                timestamp TEXT NOT NULL,
                email_subject TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                ioc_value TEXT NOT NULL,
                source TEXT NOT NULL,
                reputation TEXT NOT NULL,
                confidence TEXT NOT NULL,
                notes TEXT NOT NULL,
                UNIQUE(ioc_type, ioc_value),
                FOREIGN KEY(investigation_id) REFERENCES investigations(id)
            )
            """
        )
        conn.commit()


def _sync_csv_file(conn: sqlite3.Connection, csv_path: Path | None = None) -> None:
    """Rewrite the IOC CSV tracker from deduplicated database rows with formula protection."""
    target_csv = Path(csv_path or Config.IOC_CSV_PATH)
    target_csv.parent.mkdir(parents=True, exist_ok=True)
    rows = conn.execute(
        """
        SELECT timestamp, email_subject, ioc_type, ioc_value, source, reputation, confidence, notes
        FROM iocs
        ORDER BY id DESC
        """
    ).fetchall()

    with target_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            raw = dict(row)
            writer.writerow({k: sanitize_csv_cell(v) for k, v in raw.items()})


def add_ioc(
    ioc_record: dict[str, Any],
    investigation_id: int | None = None,
    db_path: Path | None = None,
    csv_path: Path | None = None,
) -> bool:
    """Insert an IOC into SQLite and CSV tracker, skipping duplicates. Returns True if inserted."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO iocs (
                investigation_id, timestamp, email_subject, ioc_type,
                ioc_value, source, reputation, confidence, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                investigation_id,
                str(ioc_record.get("timestamp", "")),
                str(ioc_record.get("email_subject", "")),
                str(ioc_record.get("ioc_type", "")),
                str(ioc_record.get("ioc_value", "")),
                str(ioc_record.get("source", "")),
                str(ioc_record.get("reputation", "unknown")),
                str(ioc_record.get("confidence", "low")),
                str(ioc_record.get("notes", "")),
            ),
        )
        inserted = cursor.rowcount > 0
        if inserted:
            _sync_csv_file(conn, csv_path)
        conn.commit()
        return inserted


def save_investigation(
    report: dict[str, Any],
    db_path: Path | None = None,
    csv_path: Path | None = None,
) -> int:
    """Persist an investigation report and upsert/enrich its deduplicated IOCs."""
    init_db(db_path)
    meta = report.get("email_metadata", {})
    classification = report.get("classification", {})
    explanation = "; ".join(classification.get("reasons", [])[:3]) or "Investigation completed."

    with _get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO investigations (
                created_at, filename, subject, sender, recipient,
                verdict, risk_score, confidence, summary, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(report.get("investigation_timestamp", "")),
                str(meta.get("source_file", "unknown.eml")),
                str(meta.get("subject", "(no subject)")),
                str(meta.get("sender", "")),
                str(meta.get("recipient", "")),
                str(classification.get("verdict", "Inconclusive")),
                int(classification.get("risk_score", 0)),
                str(classification.get("confidence", "low")),
                explanation,
                json.dumps(report),
            ),
        )
        inv_id = int(cursor.lastrowid)

        for ioc in report.get("iocs", []) or []:
            # Upgrade stored reputation/confidence when a new scan brings stronger intel
            conn.execute(
                """
                INSERT INTO iocs (
                    investigation_id, timestamp, email_subject, ioc_type,
                    ioc_value, source, reputation, confidence, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_type, ioc_value) DO UPDATE SET
                    investigation_id = excluded.investigation_id,
                    timestamp = excluded.timestamp,
                    source = CASE
                        WHEN iocs.reputation = 'unknown' AND excluded.reputation != 'unknown'
                        THEN excluded.source ELSE iocs.source END,
                    reputation = CASE
                        WHEN excluded.reputation LIKE 'malicious%' THEN excluded.reputation
                        WHEN iocs.reputation = 'unknown' AND excluded.reputation != 'unknown'
                        THEN excluded.reputation ELSE iocs.reputation END,
                    confidence = CASE
                        WHEN excluded.confidence = 'high' THEN 'high'
                        ELSE iocs.confidence END
                """,
                (
                    inv_id,
                    str(ioc.get("timestamp", "")),
                    str(ioc.get("email_subject", "")),
                    str(ioc.get("ioc_type", "")),
                    str(ioc.get("ioc_value", "")),
                    str(ioc.get("source", "")),
                    str(ioc.get("reputation", "unknown")),
                    str(ioc.get("confidence", "low")),
                    str(ioc.get("notes", "")),
                ),
            )

        _sync_csv_file(conn, csv_path)
        conn.commit()
        return inv_id


def get_investigation(investigation_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch a single stored investigation and decode its full report JSON."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE id = ?", (investigation_id,)
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["report"] = json.loads(item["report_json"])
        return item


def list_investigations(limit: int = 50, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Return recent investigations ordered newest first."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, filename, subject, sender, recipient,
                   verdict, risk_score, confidence, summary
            FROM investigations
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def list_iocs(
    ioc_type: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Query stored IOCs with optional type filter and substring search."""
    init_db(db_path)
    query = "SELECT * FROM iocs WHERE 1=1"
    params: list[str] = []
    if ioc_type and ioc_type.lower() != "all":
        query += " AND LOWER(ioc_type) = ?"
        params.append(ioc_type.lower())
    if search:
        query += " AND (LOWER(ioc_value) LIKE ? OR LOWER(email_subject) LIKE ? OR LOWER(notes) LIKE ?)"
        pattern = f"%{search.lower()}%"
        params.extend([pattern, pattern, pattern])
    query += " ORDER BY id DESC"

    with _get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_dashboard_stats(db_path: Path | None = None) -> dict[str, Any]:
    """Compute summary counts for the SOC dashboard."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        verdict_rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM investigations GROUP BY verdict"
        ).fetchall()
        counts = {"Benign": 0, "Suspicious": 0, "Malicious": 0, "Inconclusive": 0}
        for row in verdict_rows:
            if row["verdict"] in counts:
                counts[row["verdict"]] = int(row["cnt"])

        total_emails = sum(counts.values())

        ioc_rows = conn.execute(
            "SELECT ioc_type, COUNT(*) AS cnt FROM iocs GROUP BY ioc_type"
        ).fetchall()
        ioc_by_type = {row["ioc_type"]: int(row["cnt"]) for row in ioc_rows}
        total_iocs = sum(ioc_by_type.values())

        return {
            "total_emails": total_emails,
            "malicious_emails": counts["Malicious"],
            "suspicious_emails": counts["Suspicious"],
            "benign_emails": counts["Benign"],
            "inconclusive_emails": counts["Inconclusive"],
            "total_iocs": total_iocs,
            "ioc_by_type": ioc_by_type,
        }


def export_iocs_csv(output_path: Path | None = None, db_path: Path | None = None) -> Path:
    """Export all stored IOCs to CSV and return the path."""
    init_db(db_path)
    target = Path(output_path or Config.IOC_CSV_PATH)
    with _get_connection(db_path) as conn:
        _sync_csv_file(conn, target)
    return target
