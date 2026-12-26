"""Persistent SQLite case management, input validation, logging, and CSV safety."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "vphishing_cases.db"
DEFAULT_LOG_PATH = PROJECT_ROOT / "logs" / "vphishing.log"

MAX_EML_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_MIME_TYPES = frozenset(
    {"message/rfc822", "text/plain", "application/octet-stream", ""}
)
VALID_VERDICTS = (
    "Pending analyst review",
    "Benign",
    "Suspicious",
    "Malicious",
    "Inconclusive",
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _resolve_log_path(log_path: Path | None = None) -> Path:
    if log_path is not None:
        return Path(log_path)
    env_path = os.getenv("VPHISHING_LOG_PATH")
    return Path(env_path) if env_path else DEFAULT_LOG_PATH


def _resolve_db_path(db_path: Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("VPHISHING_CASE_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def get_logger(log_path: Path | None = None) -> logging.Logger:
    """Return a configured rotating file logger that avoids logging sensitive payloads."""
    logger = logging.getLogger("vphishing")
    if logger.handlers:
        return logger

    target = _resolve_log_path(log_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(
        target, maxBytes=1_048_576, backupCount=3, encoding="utf-8"
    )
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) in CSV cells."""
    text = str(value if value is not None else "")
    if text.lstrip(" ").startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def validate_uploaded_eml(
    filename: str,
    raw_bytes: bytes,
    mime_type: str = "",
    max_size_bytes: int = MAX_EML_SIZE_BYTES,
) -> dict[str, Any]:
    """Validate uploaded .eml filename, size, MIME type, and RFC 5322 structure."""
    safe_name = Path(filename or "").name.strip()
    if not safe_name:
        raise ValueError("Uploaded file has an empty filename.")

    if Path(safe_name).suffix.lower() != ".eml":
        raise ValueError("Invalid file type. Only .eml files are permitted.")

    normalized_mime = (mime_type or "").lower().strip()
    if normalized_mime and normalized_mime not in ALLOWED_MIME_TYPES:
        raise ValueError(f"Unsupported MIME type '{normalized_mime}' for an .eml file.")

    size_bytes = len(raw_bytes)
    if size_bytes == 0:
        raise ValueError("Uploaded .eml file is empty.")
    if size_bytes > max_size_bytes:
        limit_mb = max_size_bytes // (1024 * 1024)
        raise ValueError(
            f"Uploaded file ({size_bytes} bytes) exceeds the {limit_mb} MB size limit."
        )

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        raise ValueError("File could not be parsed as a valid RFC 5322 email.") from exc

    if not msg.keys():
        raise ValueError("Malformed email: no valid RFC 5322 headers found.")

    return {
        "safe_filename": safe_name,
        "size_bytes": size_bytes,
        "email_sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }


def generate_case_id() -> str:
    """Generate a unique case identifier such as CASE-20261226-A1B2C3D4."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    token = secrets.token_hex(4).upper()
    return f"CASE-{date_part}-{token}"


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    target = _resolve_db_path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_case_db(db_path: Path | None = None) -> None:
    """Initialize SQLite schema for persistent investigation cases and IOCs."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                analyst TEXT NOT NULL,
                filename TEXT NOT NULL,
                email_sha256 TEXT NOT NULL,
                sender TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                priority TEXT NOT NULL,
                verdict TEXT NOT NULL,
                analyst_notes TEXT NOT NULL DEFAULT '',
                external_intel_enabled INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS case_iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                ioc_value TEXT NOT NULL,
                UNIQUE(case_id, ioc_type, ioc_value),
                FOREIGN KEY(case_id) REFERENCES cases(case_id) ON DELETE CASCADE
            )
            """
        )
        conn.commit()


def save_case(
    report: dict[str, Any],
    safe_filename: str,
    email_sha256: str,
    analyst: str,
    external_intel_enabled: bool,
    db_path: Path | None = None,
) -> str:
    """Persist a triage report under a newly generated case_id."""
    init_case_db(db_path)
    case_id = generate_case_id()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    risk = report.get("risk_assessment", {})
    headers = report.get("header_analysis", {})
    iocs = report.get("ioc_results", {})

    enriched_report = dict(report)
    enriched_report["case_metadata"] = {
        "case_id": case_id,
        "created_at": now_iso,
        "analyst": analyst,
        "filename": safe_filename,
        "email_sha256": email_sha256,
        "external_intel_enabled": external_intel_enabled,
    }

    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO cases (
                case_id, created_at, updated_at, analyst, filename, email_sha256,
                sender, risk_score, priority, verdict, analyst_notes,
                external_intel_enabled, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                now_iso,
                now_iso,
                analyst.strip() or "local-analyst",
                safe_filename,
                email_sha256,
                str(headers.get("sender", ""))[:320],
                int(risk.get("risk_score", 0)),
                str(risk.get("priority", "LOW")),
                str(risk.get("verdict", "Pending analyst review")),
                "",
                1 if external_intel_enabled else 0,
                json.dumps(enriched_report),
            ),
        )

        for ioc_type, values in (iocs or {}).items():
            for val in values or []:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO case_iocs (case_id, ioc_type, ioc_value)
                    VALUES (?, ?, ?)
                    """,
                    (case_id, str(ioc_type), str(val)),
                )
        conn.commit()

    return case_id


def update_case_verdict(
    case_id: str,
    verdict: str,
    analyst_notes: str,
    analyst: str,
    db_path: Path | None = None,
) -> bool:
    """Update analyst verdict and notes on an existing case."""
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"Unsupported verdict '{verdict}'.")

    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    clean_notes = (analyst_notes or "").strip()[:2000]

    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT report_json FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not row:
            return False

        report = json.loads(row["report_json"])
        report.setdefault("risk_assessment", {})["verdict"] = verdict
        report.setdefault("case_metadata", {})["analyst_notes"] = clean_notes
        report["case_metadata"]["last_reviewed_by"] = analyst.strip() or "local-analyst"
        report["case_metadata"]["updated_at"] = now_iso

        conn.execute(
            """
            UPDATE cases
            SET verdict = ?, analyst_notes = ?, updated_at = ?, report_json = ?
            WHERE case_id = ?
            """,
            (verdict, clean_notes, now_iso, json.dumps(report), case_id),
        )
        conn.commit()
    return True


def list_cases(limit: int = 100, db_path: Path | None = None) -> list[dict[str, Any]]:
    """List persisted investigation cases newest first."""
    init_case_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT case_id, created_at, updated_at, analyst, filename,
                   email_sha256, sender, risk_score, priority, verdict,
                   analyst_notes, external_intel_enabled
            FROM cases
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_case(case_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch a single case and its decoded JSON report."""
    init_case_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not row:
            return None
        record = dict(row)
        record["report"] = json.loads(record["report_json"])
        return record


def list_all_iocs(
    case_id: str | None = None,
    ioc_type: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Query persisted IOCs filtered by optional case_id and ioc_type."""
    init_case_db(db_path)
    query = """
        SELECT ci.case_id, c.filename, c.verdict, ci.ioc_type, ci.ioc_value
        FROM case_iocs ci
        JOIN cases c ON c.case_id = ci.case_id
        WHERE 1=1
    """
    params: list[str] = []
    if case_id and case_id != "All cases":
        query += " AND ci.case_id = ?"
        params.append(case_id)
    if ioc_type and ioc_type != "All types":
        query += " AND ci.ioc_type = ?"
        params.append(ioc_type)
    query += " ORDER BY ci.id DESC"

    with _connect(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]
