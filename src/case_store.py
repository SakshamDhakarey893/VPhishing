"""Persistent SQLite case management, input validation, IOC correlation, and logging."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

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
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$"
)
_PLACEHOLDER_API_KEYS = frozenset(
    {"", "your_virustotal_api_key", "your_urlscan_api_key", "changeme", "none"}
)


def is_configured_api_key(key: str | None) -> bool:
    """Return True if an API key is non-empty and not a placeholder."""
    if not key:
        return False
    return key.strip().lower() not in _PLACEHOLDER_KEYS


def is_valid_sha256(value: str | None) -> bool:
    """Validate a 64-character hexadecimal SHA-256 hash."""
    return bool(value and _SHA256_RE.fullmatch(value.strip()))


def is_valid_ipv4(value: str | None) -> bool:
    """Validate an IPv4 address string."""
    if not value:
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ipaddress.AddressValueError:
        return False


def is_valid_domain(value: str | None) -> bool:
    """Validate a DNS domain name."""
    if not value:
        return False
    return bool(_DOMAIN_RE.fullmatch(value.strip().rstrip(".")))


def is_valid_url(value: str | None) -> bool:
    """Validate an HTTP/HTTPS URL before static or external processing."""
    if not value or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value.strip())
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname)


def is_production_environment() -> bool:
    """Return True when running on Render or with production/mandatory auth flags."""
    render_flag = (os.getenv("RENDER") or "").strip().lower()
    env_name = (os.getenv("VPHISHING_ENV") or "").strip().lower()
    require_auth = (os.getenv("VPHISHING_REQUIRE_AUTH") or "").strip().lower()
    return (
        render_flag in {"1", "true", "yes"}
        or env_name == "production"
        or require_auth in {"1", "true", "yes"}
    )


def resolve_log_path(log_path: Path | None = None) -> Path:
    """Resolve the log file path from argument, VPHISHING_LOG_PATH, or default."""
    if log_path is not None:
        return Path(log_path)
    env_path = (os.getenv("VPHISHING_LOG_PATH") or "").strip()
    return Path(env_path).expanduser().resolve() if env_path else DEFAULT_LOG_PATH


def resolve_db_path(db_path: Path | None = None) -> Path:
    """Resolve SQLite path from argument, VPHISHING_DB_PATH, VPHISHING_CASE_DB_PATH, or default."""
    if db_path is not None:
        return Path(db_path)
    env_path = (os.getenv("VPHISHING_DB_PATH") or os.getenv("VPHISHING_CASE_DB_PATH") or "").strip()
    return Path(env_path).expanduser().resolve() if env_path else DEFAULT_DB_PATH


def _resolve_log_path(log_path: Path | None = None) -> Path:
    return resolve_log_path(log_path)


def _resolve_db_path(db_path: Path | None = None) -> Path:
    return resolve_db_path(db_path)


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
    raw_filename = filename or ""
    if "\x00" in raw_filename or ".." in raw_filename:
        raise ValueError("Invalid filename: path traversal or null bytes are not permitted.")

    safe_name = Path(raw_filename).name.strip()
    safe_name = re.sub(r"[\x00-\x1f\x7f]", "", safe_name)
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
    """Generate a unique case identifier such as CASE-20261227-A1B2C3D4."""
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


@contextmanager
def _db_session(db_path: Path | None = None):
    """Context manager that commits/rolls back and always closes SQLite connection."""
    conn = _connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_case_db(db_path: Path | None = None) -> None:
    """Initialize SQLite schema and safely migrate existing case_iocs columns."""
    with _db_session(db_path) as conn:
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
                source TEXT NOT NULL DEFAULT '',
                reputation TEXT NOT NULL DEFAULT 'unknown',
                provider TEXT NOT NULL DEFAULT 'offline',
                detection_info TEXT NOT NULL DEFAULT '',
                investigated_at TEXT NOT NULL DEFAULT '',
                UNIQUE(case_id, ioc_type, ioc_value),
                FOREIGN KEY(case_id) REFERENCES cases(case_id) ON DELETE CASCADE
            )
            """
        )

        # Safe additive migration for existing databases (preserves prior cases)
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(case_iocs)").fetchall()
        }
        enrichment_migrations = {
            "source": "TEXT NOT NULL DEFAULT ''",
            "reputation": "TEXT NOT NULL DEFAULT 'unknown'",
            "provider": "TEXT NOT NULL DEFAULT 'offline'",
            "detection_info": "TEXT NOT NULL DEFAULT ''",
            "investigated_at": "TEXT NOT NULL DEFAULT ''",
        }
        for col_name, col_def in enrichment_migrations.items():
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE case_iocs ADD COLUMN {col_name} {col_def}")


def save_case(
    report: dict[str, Any],
    safe_filename: str,
    email_sha256: str,
    analyst: str,
    external_intel_enabled: bool,
    db_path: Path | None = None,
) -> str:
    """Persist a triage report and enriched IOCs under a newly generated case_id."""
    init_case_db(db_path)
    case_id = generate_case_id()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    risk = report.get("risk_assessment", {})
    headers = report.get("header_analysis", {})
    iocs = report.get("ioc_results", {})
    enrichment_list = report.get("ioc_enrichment", []) or []

    enriched_report = dict(report)
    enriched_report["case_metadata"] = {
        "case_id": case_id,
        "created_at": now_iso,
        "analyst": analyst,
        "filename": safe_filename,
        "email_sha256": email_sha256,
        "external_intel_enabled": external_intel_enabled,
    }

    with _db_session(db_path) as conn:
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

        if enrichment_list:
            for item in enrichment_list:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO case_iocs (
                        case_id, ioc_type, ioc_value, source,
                        reputation, provider, detection_info, investigated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        case_id,
                        str(item.get("ioc_type", "")),
                        str(item.get("ioc_value", "")),
                        str(item.get("source", "Email Triage")),
                        str(item.get("reputation", "unknown")),
                        str(item.get("provider", "offline")),
                        str(item.get("detection_info", "")),
                        str(item.get("investigated_at", now_iso)),
                    ),
                )
        else:
            for ioc_type, values in (iocs or {}).items():
                for val in values or []:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO case_iocs (
                            case_id, ioc_type, ioc_value, source,
                            reputation, provider, detection_info, investigated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            case_id,
                            str(ioc_type),
                            str(val),
                            "Email Triage",
                            "unknown",
                            "offline",
                            "",
                            now_iso,
                        ),
                    )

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

    with _db_session(db_path) as conn:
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
    return True


def list_cases(limit: int = 200, db_path: Path | None = None) -> list[dict[str, Any]]:
    """List persisted investigation cases newest first."""
    init_case_db(db_path)
    with _db_session(db_path) as conn:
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
    with _db_session(db_path) as conn:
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
    reputation: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Query persisted IOCs with enrichment details and cross-case counts."""
    init_case_db(db_path)
    query = """
        SELECT
            ci.case_id,
            c.filename,
            c.verdict,
            c.created_at AS case_created_at,
            ci.ioc_type,
            ci.ioc_value,
            ci.source,
            ci.reputation,
            ci.provider,
            ci.detection_info,
            COALESCE(NULLIF(ci.investigated_at, ''), c.created_at) AS investigated_at,
            (
                SELECT COUNT(DISTINCT ci2.case_id)
                FROM case_iocs ci2
                WHERE ci2.ioc_type = ci.ioc_type AND ci2.ioc_value = ci.ioc_value
            ) AS related_case_count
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
    if reputation and reputation != "All reputations":
        query += " AND LOWER(ci.reputation) = ?"
        params.append(reputation.lower())
    if search and search.strip():
        query += " AND (LOWER(ci.ioc_value) LIKE ? OR LOWER(ci.case_id) LIKE ?)"
        pattern = f"%{search.strip().lower()}%"
        params.extend([pattern, pattern])
    query += " ORDER BY ci.id DESC"

    with _db_session(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def correlate_iocs(
    case_id: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Identify IOCs shared across two or more distinct cases for analyst correlation."""
    init_case_db(db_path)
    with _db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                ci.ioc_type,
                ci.ioc_value,
                COUNT(DISTINCT ci.case_id) AS case_count,
                GROUP_CONCAT(DISTINCT ci.case_id) AS related_case_ids_raw,
                GROUP_CONCAT(DISTINCT c.filename) AS related_filenames_raw,
                MAX(ci.reputation) AS reputation
            FROM case_iocs ci
            JOIN cases c ON c.case_id = ci.case_id
            GROUP BY ci.ioc_type, ci.ioc_value
            HAVING COUNT(DISTINCT ci.case_id) >= 2
            ORDER BY case_count DESC, ci.ioc_type, ci.ioc_value
            """
        ).fetchall()

    correlations: list[dict[str, Any]] = []
    for row in rows:
        case_ids = sorted(
            cid for cid in (row["related_case_ids_raw"] or "").split(",") if cid
        )
        if case_id and case_id not in case_ids:
            continue
        filenames = sorted(
            fname for fname in (row["related_filenames_raw"] or "").split(",") if fname
        )
        correlations.append(
            {
                "ioc_type": row["ioc_type"],
                "ioc_value": row["ioc_value"],
                "case_count": int(row["case_count"]),
                "related_case_ids": case_ids,
                "related_filenames": filenames,
                "reputation": row["reputation"] or "unknown",
                "correlation_note": (
                    "Shared indicator observed across multiple cases; "
                    "treat as supporting correlation rather than definitive attribution."
                ),
            }
        )
    return correlations


def build_structured_report(
    case_record: dict[str, Any],
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Assemble a structured SOC investigation report for a persisted case."""
    report = case_record.get("report", {})
    headers = report.get("header_analysis", {})
    urls = report.get("url_analysis", [])
    attachments = report.get("attachment_analysis", {}).get("attachments", [])
    risk = report.get("risk_assessment", {})
    case_id = case_record.get("case_id", "")

    suspicious_urls = [
        {
            "defanged_url": item.get("static_analysis", {}).get("defanged_url", ""),
            "registered_domain": item.get("static_analysis", {}).get("registered_domain", ""),
            "findings": item.get("static_analysis", {}).get("findings", []),
            "virustotal": item.get("virustotal", {}),
            "urlscan": item.get("urlscan", {}),
        }
        for item in urls
    ]
    attachment_summaries = [
        {
            "filename": att.get("filename"),
            "actual_file_type": att.get("actual_file_type"),
            "size_bytes": att.get("size_bytes"),
            "sha256": att.get("sha256"),
            "findings": att.get("findings", []),
            "virustotal": att.get("virustotal", {}),
        }
        for att in attachments
    ]
    file_hashes = [att.get("sha256") for att in attachments if att.get("sha256")]

    return {
        "case_id": case_id,
        "investigated_at": case_record.get("created_at"),
        "analyst": case_record.get("analyst"),
        "email_sender": headers.get("sender", case_record.get("sender", "")),
        "sender_domain": headers.get("from_domain"),
        "suspicious_urls": suspicious_urls,
        "attachments": attachment_summaries,
        "file_hashes": file_hashes,
        "threat_intelligence": {
            "external_intel_enabled": bool(case_record.get("external_intel_enabled")),
            "domain_intel": report.get("domain_intel", {}),
            "ioc_enrichment": report.get("ioc_enrichment", []),
        },
        "correlated_iocs": correlate_iocs(case_id=case_id, db_path=db_path),
        "risk_score": case_record.get("risk_score", risk.get("risk_score", 0)),
        "priority": case_record.get("priority", risk.get("priority", "LOW")),
        "analyst_verdict": case_record.get("verdict", risk.get("verdict", "Pending analyst review")),
        "analyst_notes": case_record.get("analyst_notes", ""),
        "reasons": risk.get("reasons", []),
    }
