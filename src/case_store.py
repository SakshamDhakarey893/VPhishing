"""Persistent SQLite case management, input validation, IOC correlation, and logging."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from src.migrations import (
        DEFAULT_LOCAL_ORG_ID,
        apply_postgres_migrations,
        apply_sqlite_migrations,
        normalize_postgres_dsn,
    )
    from src.permissions import (
        PLATFORM_ONLY_ACTIONS,
        AuthorizationError,
        authorize_context_action,
        has_permission,
    )
except ImportError:
    from migrations import (
        DEFAULT_LOCAL_ORG_ID,
        apply_postgres_migrations,
        apply_sqlite_migrations,
        normalize_postgres_dsn,
    )
    from permissions import (
        PLATFORM_ONLY_ACTIONS,
        AuthorizationError,
        authorize_context_action,
        has_permission,
    )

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
VALID_CASE_STATUSES = ("Open", "In Progress", "Escalated", "Closed")
VALID_DATE_RANGES = ("All time", "Last 30 days", "Last 7 days", "Last 24 hours")
VALID_TIMEZONES = (
    "UTC",
    "Asia/Kolkata",
    "America/New_York",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Berlin",
)
VALID_INVITATION_STATUSES = ("pending", "accepted", "rejected", "revoked")
VALID_ORG_ROLES = ("organization_admin", "analyst", "viewer")
VALID_ALL_ROLES = ("platform_admin", "organization_admin", "analyst", "viewer")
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


def resolve_database_url(db_path: Path | None = None) -> str:
    """Return normalized PostgreSQL DSN from DATABASE_URL unless explicit SQLite db_path is passed."""
    if db_path is not None:
        return ""
    return normalize_postgres_dsn(os.getenv("DATABASE_URL") or "")


def generate_case_id() -> str:
    """Generate a unique case identifier such as CASE-20261227-A1B2C3D4."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    token = secrets.token_hex(4).upper()
    return f"CASE-{date_part}-{token}"


def generate_entity_id(prefix: str) -> str:
    """Generate a prefixed random identifier for organizations, users, and memberships."""
    return f"{prefix}_{secrets.token_hex(12)}"


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize backend-specific types (datetime/JSONB) into consistent Python primitives."""
    normalized: dict[str, Any] = {}
    for key, value in row.items():
        if isinstance(value, datetime):
            dt = value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
            normalized[key] = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            normalized[key] = value
    return normalized


class _DbAdapter:
    """Unified parameterized SQL interface over SQLite and PostgreSQL connections."""

    def __init__(self, conn: Any, dialect: str) -> None:
        self.conn = conn
        self.dialect = dialect

    def _sql(self, query: str) -> str:
        return query.replace("?", "%s") if self.dialect == "postgresql" else query

    def bool_val(self, flag: bool) -> Any:
        return bool(flag) if self.dialect == "postgresql" else (1 if flag else 0)

    def execute(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> Any:
        return self.conn.execute(self._sql(query), tuple(params))

    def fetchone(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        row = self.execute(query, params).fetchone()
        return _normalize_row(dict(row)) if row is not None else None

    def fetchall(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        rows = self.execute(query, params).fetchall()
        return [_normalize_row(dict(r)) for r in rows]


def _connect_sqlite(db_path: Path | None = None) -> sqlite3.Connection:
    target = _resolve_db_path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


_PG_POOL_LOCK = threading.Lock()
_PG_POOLS: dict[str, queue.LifoQueue[tuple[Any, float]]] = {}
_PG_POOL_MAXSIZE = 4
_PG_POOL_IDLE_TTL_SECONDS = 45.0


def _is_poolable_postgres_conn(conn: Any) -> bool:
    """Only pool healthy live psycopg connections (never mocks or broken sockets)."""
    if conn is None or not type(conn).__module__.startswith("psycopg"):
        return False
    return not bool(getattr(conn, "closed", False)) and not bool(getattr(conn, "broken", False))


def _acquire_postgres_connection(dsn: str) -> Any:
    """Reuse a healthy warm PostgreSQL connection for dsn, or open a new one."""
    with _PG_POOL_LOCK:
        pool = _PG_POOLS.get(dsn)
    now = time.monotonic()
    while pool is not None:
        try:
            conn, returned_at = pool.get_nowait()
        except queue.Empty:
            break
        if (now - returned_at) <= _PG_POOL_IDLE_TTL_SECONDS and _is_poolable_postgres_conn(conn):
            return conn
        try:
            conn.close()
        except Exception:
            pass
    return _connect_postgres(dsn)


def _release_postgres_connection(dsn: str, conn: Any) -> None:
    """Return a healthy psycopg connection to the pool, or close it if unusable/full."""
    if not _is_poolable_postgres_conn(conn):
        try:
            conn.close()
        except Exception:
            pass
        return
    with _PG_POOL_LOCK:
        pool = _PG_POOLS.setdefault(dsn, queue.LifoQueue(maxsize=_PG_POOL_MAXSIZE))
    try:
        pool.put_nowait((conn, time.monotonic()))
    except queue.Full:
        try:
            conn.close()
        except Exception:
            pass


def clear_postgres_pool(dsn: str | None = None) -> None:
    """Close and clear cached PostgreSQL connections (all pools or one DSN)."""
    with _PG_POOL_LOCK:
        keys = [dsn] if dsn is not None else list(_PG_POOLS.keys())
        pools = [_PG_POOLS.pop(k, None) for k in keys]
    for pool in pools:
        if pool is None:
            continue
        while True:
            try:
                conn, _ = pool.get_nowait()
            except queue.Empty:
                break
            try:
                conn.close()
            except Exception:
                pass


def _connect_postgres(dsn: str) -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL backend requires psycopg[binary]. Run pip install -r requirements.txt."
        ) from exc
    try:
        return psycopg.connect(dsn, row_factory=dict_row, connect_timeout=10)
    except Exception as exc:
        raise RuntimeError(
            f"PostgreSQL connection failed ({exc.__class__.__name__}). Verify DATABASE_URL and network access."
        ) from None


@contextmanager
def _db_session(db_path: Path | None = None):
    """Context manager yielding a dialect-aware _DbAdapter with safe commit/rollback."""
    dsn = resolve_database_url(db_path)
    if dsn:
        conn = _acquire_postgres_connection(dsn)
        dialect = "postgresql"
    else:
        conn = _connect_sqlite(db_path)
        dialect = "sqlite"

    adapter = _DbAdapter(conn, dialect)
    errored = False
    try:
        yield adapter
        conn.commit()
    except Exception:
        errored = True
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        if dsn and not errored:
            _release_postgres_connection(dsn, conn)
        else:
            try:
                conn.close()
            except Exception:
                pass


def _resolve_effective_org_id(
    organization_id: str | None,
    db_path: Path | None = None,
) -> str:
    """Resolve effective tenant ID, rejecting unscoped calls in production or PostgreSQL mode."""
    cleaned = (organization_id or "").strip()
    if cleaned:
        return cleaned
    if resolve_database_url(db_path) or is_production_environment():
        raise ValueError(
            "organization_id is required when operating in production or PostgreSQL multi-tenant mode."
        )
    return DEFAULT_LOCAL_ORG_ID


def _enforce_org_operation_context(
    auth_context: Any,
    action: str,
    organization_id: str | None = None,
    resource_type: str = "",
    resource_id: str = "",
    db_path: Path | None = None,
) -> str:
    """Enforce backend AuthContext in production (or whenever supplied) and return verified org_id."""
    if auth_context is not None:
        return _authorize_backend_operation(
            auth_context,
            action,
            target_organization_id=organization_id,
            resource_type=resource_type,
            resource_id=resource_id,
            db_path=db_path,
        )
    if is_production_environment():
        try:
            record_audit_event(
                action="unauthorized_access",
                actor_email="anonymous",
                organization_id=(organization_id or "").strip() or None,
                resource_type=resource_type or action,
                resource_id=resource_id,
                outcome="denied",
                details={"attempted_action": action, "reason": "missing_auth_context_in_production"},
                db_path=db_path,
            )
        except Exception:
            pass
        raise AuthorizationError(
            "Backend authorization context is required for tenant operations in production."
        )
    return _resolve_effective_org_id(organization_id, db_path=db_path)


def _decode_json_field(raw_value: Any) -> dict[str, Any]:
    if isinstance(raw_value, dict):
        return raw_value
    if not raw_value:
        return {}
    return json.loads(raw_value)


def is_postgres_required() -> bool:
    """Return True in production environments where PostgreSQL is mandatory."""
    return is_production_environment()


_INITIALIZED_PG_DSNS: set[str] = set()
_INIT_PG_LOCK = threading.Lock()


def init_case_db(
    db_path: Path | None = None,
    allow_production_postgres_ddl: bool = False,
) -> None:
    """Initialize SQLite locally or apply PostgreSQL migrations once per process/DSN."""
    pg_dsn = resolve_database_url(db_path)
    if pg_dsn:
        if is_production_environment() and not allow_production_postgres_ddl:
            # Never run implicit DDL migrations on every request/startup in production PostgreSQL mode
            return
        with _INIT_PG_LOCK:
            if pg_dsn in _INITIALIZED_PG_DSNS and not allow_production_postgres_ddl:
                return
            with _db_session(db_path) as db:
                if db.dialect == "postgresql":
                    apply_postgres_migrations(db.conn)
            _INITIALIZED_PG_DSNS.add(pg_dsn)
        return
    with _db_session(db_path) as db:
        apply_sqlite_migrations(db.conn)


def create_organization(
    name: str,
    slug: str,
    auth0_org_id: str | None = None,
    allow_external_intel: bool = False,
    organization_id: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create a tenant organization record and return it."""
    clean_name = (name or "").strip()
    clean_slug = re.sub(r"[^a-z0-9-]+", "-", (slug or "").strip().lower()).strip("-")
    if not clean_name or not clean_slug:
        raise ValueError("Organization name and slug must be non-empty.")

    init_case_db(db_path)
    org_id = (organization_id or "").strip() or generate_entity_id("org")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    clean_auth0_org = (auth0_org_id or "").strip() or None

    with _db_session(db_path) as db:
        db.execute(
            """
            INSERT INTO organizations (
                id, slug, name, auth0_org_id, allow_external_intel, is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                org_id,
                clean_slug,
                clean_name,
                clean_auth0_org,
                db.bool_val(allow_external_intel),
                db.bool_val(True),
                now_iso,
            ),
        )
        created = db.fetchone("SELECT * FROM organizations WHERE id = ?", (org_id,))
    assert created is not None
    return created


def get_organization(
    organization_id: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch an organization by primary ID."""
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchone("SELECT * FROM organizations WHERE id = ?", (organization_id,))


def get_organization_by_auth0_id(
    auth0_org_id: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch an organization by its Auth0 Organization ID claim."""
    init_case_db(db_path)
    clean_id = (auth0_org_id or "").strip()
    if not clean_id:
        return None
    with _db_session(db_path) as db:
        return db.fetchone(
            "SELECT * FROM organizations WHERE auth0_org_id = ?", (clean_id,)
        )


def list_organizations(db_path: Path | None = None) -> list[dict[str, Any]]:
    """List all registered organizations (platform-admin utility)."""
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchall("SELECT * FROM organizations ORDER BY created_at ASC")


def upsert_user(
    auth0_sub: str,
    email: str,
    display_name: str,
    is_platform_admin: bool = False,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create or update an authenticated user keyed by immutable Auth0 subject ID."""
    clean_sub = (auth0_sub or "").strip()
    clean_email = (email or "").strip().lower()
    if not clean_sub or not clean_email:
        raise ValueError("auth0_sub and email are required to register a user.")
    clean_name = (display_name or "").strip() or clean_email

    init_case_db(db_path)
    user_id = generate_entity_id("usr")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    with _db_session(db_path) as db:
        # Never elevate is_platform_admin during existing-user login upserts
        db.execute(
            """
            INSERT INTO users (
                id, auth0_sub, email, display_name, is_platform_admin,
                is_active, last_login_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(auth0_sub) DO UPDATE SET
                email = excluded.email,
                display_name = excluded.display_name,
                last_login_at = excluded.last_login_at
            """,
            (
                user_id,
                clean_sub,
                clean_email,
                clean_name,
                db.bool_val(is_platform_admin),
                db.bool_val(True),
                now_iso,
                now_iso,
            ),
        )
        user = db.fetchone("SELECT * FROM users WHERE auth0_sub = ?", (clean_sub,))
    assert user is not None
    return user


def get_user_by_sub(
    auth0_sub: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a user by Auth0 subject identifier."""
    init_case_db(db_path)
    clean_sub = (auth0_sub or "").strip()
    if not clean_sub:
        return None
    with _db_session(db_path) as db:
        return db.fetchone("SELECT * FROM users WHERE auth0_sub = ?", (clean_sub,))


def get_user_by_email(
    email: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a user by normalized email address."""
    init_case_db(db_path)
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    with _db_session(db_path) as db:
        return db.fetchone("SELECT * FROM users WHERE LOWER(email) = ?", (clean_email,))


def assign_membership(
    organization_id: str,
    user_id: str,
    role: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Assign or update a user's organization role (organization_admin, analyst, viewer)."""
    clean_role = (role or "").strip().lower()
    if clean_role not in VALID_ORG_ROLES:
        raise ValueError(
            f"Unsupported organization role '{role}'. Expected one of {VALID_ORG_ROLES}."
        )

    init_case_db(db_path)
    membership_id = generate_entity_id("mem")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    with _db_session(db_path) as db:
        db.execute(
            """
            INSERT INTO memberships (id, organization_id, user_id, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(organization_id, user_id) DO UPDATE SET
                role = excluded.role
            """,
            (membership_id, organization_id, user_id, clean_role, now_iso),
        )
        row = db.fetchone(
            "SELECT * FROM memberships WHERE organization_id = ? AND user_id = ?",
            (organization_id, user_id),
        )
    assert row is not None
    return row


def list_user_memberships(
    user_id: str,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return active organization memberships and roles for a verified user."""
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchall(
            """
            SELECT
                m.id AS membership_id,
                m.organization_id,
                m.role,
                o.slug AS organization_slug,
                o.name AS organization_name,
                o.auth0_org_id,
                o.allow_external_intel
            FROM memberships m
            JOIN organizations o ON o.id = m.organization_id
            WHERE m.user_id = ? AND o.is_active = ?
            ORDER BY o.name ASC
            """,
            (user_id, db.bool_val(True)),
        )


def get_user_org_role(
    user_id: str,
    organization_id: str,
    db_path: Path | None = None,
) -> str | None:
    """Return the user's role within a specific active organization, or None."""
    init_case_db(db_path)
    with _db_session(db_path) as db:
        row = db.fetchone(
            """
            SELECT m.role
            FROM memberships m
            JOIN organizations o ON o.id = m.organization_id
            WHERE m.user_id = ? AND m.organization_id = ? AND o.is_active = ?
            """,
            (user_id, organization_id, db.bool_val(True)),
        )
    return str(row["role"]) if row else None


def record_audit_event(
    action: str,
    actor_email: str,
    organization_id: str | None = None,
    actor_user_id: str | None = None,
    resource_type: str = "",
    resource_id: str = "",
    outcome: str = "success",
    details: dict[str, Any] | None = None,
    db_path: Path | None = None,
) -> None:
    """Persist a structured security audit event scoped to an organization when known."""
    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    clean_org = (organization_id or "").strip() or None
    clean_user = (actor_user_id or "").strip() or None

    with _db_session(db_path) as db:
        db.execute(
            """
            INSERT INTO audit_logs (
                created_at, organization_id, actor_user_id, actor_email,
                action, resource_type, resource_id, outcome, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso,
                clean_org,
                clean_user,
                (actor_email or "unknown").strip()[:320],
                (action or "").strip()[:120],
                (resource_type or "").strip()[:64],
                (resource_id or "").strip()[:128],
                (outcome or "success").strip()[:32],
                json.dumps(details or {}),
            ),
        )


def _query_audit_logs_scoped(
    organization_id: str,
    limit: int = 200,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    clean_org = (organization_id or "").strip()
    if not clean_org:
        raise ValueError("organization_id is required to query audit logs.")
    init_case_db(db_path)
    with _db_session(db_path) as db:
        rows = db.fetchall(
            """
            SELECT id, created_at, organization_id, actor_user_id, actor_email,
                   action, resource_type, resource_id, outcome, details_json
            FROM audit_logs
            WHERE organization_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (clean_org, limit),
        )
    for row in rows:
        row["details"] = _decode_json_field(row.get("details_json"))
    return rows


def list_audit_logs(
    organization_id: str,
    limit: int = 200,
    db_path: Path | None = None,
    auth_context: Any = None,
) -> list[dict[str, Any]]:
    """Return audit events strictly scoped to a single organization (auth enforced in production)."""
    org_id = _enforce_org_operation_context(
        auth_context,
        "view_audit_logs",
        organization_id=organization_id,
        resource_type="audit_logs",
        db_path=db_path,
    )
    return _query_audit_logs_scoped(org_id, limit=limit, db_path=db_path)


def _authorize_backend_operation(
    auth_context: Any,
    action: str,
    target_organization_id: str | None = None,
    resource_type: str = "",
    resource_id: str = "",
    db_path: Path | None = None,
) -> str:
    """Verify RBAC permission, tenant isolation, and live DB membership, auditing denials."""
    actor_email = (getattr(auth_context, "email", "") or "unknown") if auth_context else "anonymous"
    actor_user_id = getattr(auth_context, "user_id", None) if auth_context else None
    active_org_id = (getattr(auth_context, "organization_id", "") or "").strip() if auth_context else ""

    try:
        live_role: str | None = None
        authorize_context_action(
            auth_context,
            action,
            target_organization_id=target_organization_id,
        )

        # Re-verify live DB user/membership state in a single query when backed by an authenticated DB user
        if actor_user_id and action not in PLATFORM_ONLY_ACTIONS:
            with _db_session(db_path) as db:
                auth_row = db.fetchone(
                    """
                    SELECT u.is_active AS user_active,
                           m.role AS org_role,
                           o.is_active AS org_active
                    FROM users u
                    LEFT JOIN memberships m
                      ON m.user_id = u.id AND m.organization_id = ?
                    LEFT JOIN organizations o
                      ON o.id = m.organization_id
                    WHERE u.id = ?
                    """,
                    (active_org_id, actor_user_id),
                )
            if not auth_row or not bool(auth_row.get("user_active", 0)):
                raise AuthorizationError("User account is inactive or no longer exists.")

            live_role = (
                str(auth_row["org_role"])
                if auth_row.get("org_role") and bool(auth_row.get("org_active", 0))
                else None
            )
            if not live_role:
                raise AuthorizationError(
                    "Organization membership is missing or the organization is inactive."
                )
            authorize_context_action(
                auth_context,
                action,
                target_organization_id=target_organization_id,
                effective_role_override=live_role,
            )
    except AuthorizationError as exc:
        try:
            record_audit_event(
                action="unauthorized_access",
                actor_email=actor_email,
                organization_id=active_org_id or None,
                actor_user_id=actor_user_id,
                resource_type=resource_type or action,
                resource_id=resource_id,
                outcome="denied",
                details={
                    "attempted_action": action,
                    "role": getattr(auth_context, "role", "none") if auth_context else "none",
                    "reason": str(exc),
                },
                db_path=db_path,
            )
        except Exception:
            pass
        raise

    return active_org_id


def is_org_external_intel_allowed(
    organization_id: str,
    db_path: Path | None = None,
) -> bool:
    """Return True if the active organization permits external threat intelligence lookups."""
    clean_org = (organization_id or "").strip()
    if not clean_org:
        return False
    org = get_organization(clean_org, db_path=db_path)
    return bool(org and bool(org.get("is_active", 1)) and bool(org.get("allow_external_intel", 0)))


def authorize_external_intel_request(
    auth_context: Any,
    action: str = "external_intel_lookup",
    resource_type: str = "email_triage",
    resource_id: str = "",
    db_path: Path | None = None,
) -> tuple[bool, str]:
    """Enforce role permission and organization policy for external lookups, recording audit events."""
    org_id = _authorize_backend_operation(
        auth_context,
        "run_external_intel",
        resource_type=resource_type,
        resource_id=resource_id,
        db_path=db_path,
    )
    allowed = is_org_external_intel_allowed(org_id, db_path=db_path)
    actor_email = getattr(auth_context, "email", "unknown")
    actor_user_id = getattr(auth_context, "user_id", None)

    if not allowed:
        reason = (
            "External intelligence lookups are disabled for this organization. "
            "An organization administrator can enable allow_external_intel in Organization Admin."
        )
        record_audit_event(
            action=action,
            actor_email=actor_email,
            organization_id=org_id,
            actor_user_id=actor_user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome="denied",
            details={"reason": "org_external_intel_disabled"},
            db_path=db_path,
        )
        return False, reason

    record_audit_event(
        action=action,
        actor_email=actor_email,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome="success",
        details={"policy": "allow_external_intel"},
        db_path=db_path,
    )
    return True, ""


def list_organization_members(
    auth_context: Any,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """List users and roles belonging strictly to the caller's active organization."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="organization",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchall(
            """
            SELECT
                m.id AS membership_id,
                m.organization_id,
                m.user_id,
                m.role,
                m.created_at AS assigned_at,
                u.email,
                u.display_name,
                u.is_active,
                u.last_login_at
            FROM memberships m
            JOIN users u ON u.id = m.user_id
            WHERE m.organization_id = ?
            ORDER BY m.role ASC, u.email ASC
            """,
            (org_id,),
        )


def add_organization_member(
    auth_context: Any,
    user_email: str,
    role: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Add an existing authenticated user to the active organization with a validated org role."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="membership",
        resource_id=(user_email or "").strip().lower(),
        db_path=db_path,
    )
    clean_role = (role or "").strip().lower()
    if clean_role not in VALID_ORG_ROLES:
        raise ValueError(
            f"Unsupported organization role '{role}'. Must be one of {VALID_ORG_ROLES}."
        )

    user = get_user_by_email(user_email, db_path=db_path)
    if not user:
        raise ValueError(
            f"No signed-in VPhishing user found for email '{(user_email or '').strip().lower()}'."
        )

    membership = assign_membership(org_id, user["id"], clean_role, db_path=db_path)
    record_audit_event(
        action="member_added",
        actor_email=auth_context.email,
        organization_id=org_id,
        actor_user_id=auth_context.user_id,
        resource_type="membership",
        resource_id=user["id"],
        outcome="success",
        details={"member_email": user["email"], "role": clean_role},
        db_path=db_path,
    )
    return membership


def _count_active_org_admins(db: _DbAdapter, organization_id: str) -> int:
    row = db.fetchone(
        """
        SELECT COUNT(*) AS cnt
        FROM memberships m
        JOIN users u ON u.id = m.user_id
        WHERE m.organization_id = ? AND m.role = 'organization_admin' AND u.is_active = ?
        """,
        (organization_id, db.bool_val(True)),
    )
    return int((row or {}).get("cnt", 0) or 0)


def update_organization_member_role(
    auth_context: Any,
    target_user_id: str,
    new_role: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Update an active organization member's role safely, preventing admin lockout."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="membership",
        resource_id=target_user_id,
        db_path=db_path,
    )
    clean_role = (new_role or "").strip().lower()
    if clean_role not in VALID_ORG_ROLES:
        raise ValueError(
            f"Unsupported organization role '{new_role}'. Must be one of {VALID_ORG_ROLES}."
        )

    init_case_db(db_path)
    with _db_session(db_path) as db:
        existing = db.fetchone(
            "SELECT * FROM memberships WHERE organization_id = ? AND user_id = ?",
            (org_id, target_user_id),
        )
        if not existing:
            raise ValueError("Target user is not a member of the active organization.")

        if existing["role"] == "organization_admin" and clean_role != "organization_admin":
            if _count_active_org_admins(db, org_id) <= 1:
                raise ValueError(
                    "Cannot demote the last active organization administrator."
                )

        db.execute(
            "UPDATE memberships SET role = ? WHERE organization_id = ? AND user_id = ?",
            (clean_role, org_id, target_user_id),
        )
        updated = db.fetchone(
            "SELECT * FROM memberships WHERE organization_id = ? AND user_id = ?",
            (org_id, target_user_id),
        )

    assert updated is not None
    record_audit_event(
        action="member_role_updated",
        actor_email=auth_context.email,
        organization_id=org_id,
        actor_user_id=auth_context.user_id,
        resource_type="membership",
        resource_id=target_user_id,
        outcome="success",
        details={"previous_role": existing["role"], "new_role": clean_role},
        db_path=db_path,
    )
    return updated


def remove_organization_member(
    auth_context: Any,
    target_user_id: str,
    db_path: Path | None = None,
) -> bool:
    """Safely remove a member from the active organization without losing cases/audit history."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="membership",
        resource_id=target_user_id,
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        existing = db.fetchone(
            "SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?",
            (org_id, target_user_id),
        )
        if not existing:
            return False

        if existing["role"] == "organization_admin" and _count_active_org_admins(db, org_id) <= 1:
            raise ValueError(
                "Cannot remove the last active organization administrator."
            )

        db.execute(
            "DELETE FROM memberships WHERE organization_id = ? AND user_id = ?",
            (org_id, target_user_id),
        )

    record_audit_event(
        action="member_removed",
        actor_email=auth_context.email,
        organization_id=org_id,
        actor_user_id=auth_context.user_id,
        resource_type="membership",
        resource_id=target_user_id,
        outcome="success",
        details={"removed_role": existing["role"]},
        db_path=db_path,
    )
    return True


def update_organization_settings(
    auth_context: Any,
    allow_external_intel: bool | None = None,
    name: str | None = None,
    slug: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Update organization-scoped security policy, name, and slug for the caller's active org."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_org_settings",
        resource_type="organization",
        db_path=db_path,
    )
    init_case_db(db_path)
    updates: list[str] = []
    params: list[Any] = []
    details: dict[str, Any] = {}

    with _db_session(db_path) as db:
        current = db.fetchone("SELECT * FROM organizations WHERE id = ?", (org_id,))
        if not current:
            raise ValueError("Active organization not found.")

        if allow_external_intel is not None:
            updates.append("allow_external_intel = ?")
            params.append(db.bool_val(bool(allow_external_intel)))
            details["allow_external_intel"] = bool(allow_external_intel)

        if name is not None:
            clean_name = name.strip()
            if not clean_name or len(clean_name) > 80:
                raise ValueError("Organization name must be between 1 and 80 characters.")
            updates.append("name = ?")
            params.append(clean_name)
            details["name"] = clean_name

        if slug is not None:
            clean_slug = re.sub(r"[^a-z0-9-]+", "-", slug.strip().lower()).strip("-")
            if not clean_slug or len(clean_slug) > 64:
                raise ValueError("Organization slug must contain lowercase letters, digits, or hyphens (1–64 chars).")
            clash = db.fetchone(
                "SELECT id FROM organizations WHERE slug = ? AND id != ?",
                (clean_slug, org_id),
            )
            if clash:
                raise ValueError(f"Organization slug '{clean_slug}' is already in use.")
            updates.append("slug = ?")
            params.append(clean_slug)
            details["slug"] = clean_slug

        if updates:
            params.append(org_id)
            db.execute(
                f"UPDATE organizations SET {', '.join(updates)} WHERE id = ?",
                tuple(params),
            )
        updated = db.fetchone("SELECT * FROM organizations WHERE id = ?", (org_id,))

    assert updated is not None
    if updates:
        record_audit_event(
            action="org_settings_updated",
            actor_email=auth_context.email,
            organization_id=org_id,
            actor_user_id=auth_context.user_id,
            resource_type="organization",
            resource_id=org_id,
            outcome="success",
            details=details,
            db_path=db_path,
        )
    return updated


def reject_unassigned_user_as_platform_admin(
    auth_context: Any,
    target_user_id: str,
    db_path: Path | None = None,
) -> bool:
    """Deactivate a pending unassigned user account (platform_admin only)."""
    _authorize_backend_operation(
        auth_context,
        "manage_organizations",
        resource_type="user",
        resource_id=target_user_id,
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        target = db.fetchone("SELECT * FROM users WHERE id = ?", (target_user_id,))
        if not target:
            raise ValueError("User not found.")
        has_mem = db.fetchone("SELECT 1 FROM memberships WHERE user_id = ? LIMIT 1", (target_user_id,))
        if has_mem:
            raise ValueError("Cannot reject a user who already belongs to an organization.")
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (db.bool_val(False), target_user_id))

    record_audit_event(
        action="pending_user_rejected",
        actor_email=auth_context.email,
        organization_id=auth_context.organization_id,
        actor_user_id=auth_context.user_id,
        resource_type="user",
        resource_id=target_user_id,
        outcome="success",
        details={"rejected_email": target.get("email")},
        db_path=db_path,
    )
    return True


def create_organization_invitation(
    auth_context: Any,
    email: str,
    role: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create or re-open a pending email invitation for the caller's active organization."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="invitation",
        db_path=db_path,
    )
    clean_email = (email or "").strip().lower()
    if "@" not in clean_email or len(clean_email) > 254:
        raise ValueError("Enter a valid email address.")
    clean_role = (role or "").strip()
    if clean_role not in VALID_ORG_ROLES:
        raise ValueError(f"Unsupported organization role '{role}'. Expected one of {VALID_ORG_ROLES}.")

    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    invite_id = generate_entity_id("inv")

    with _db_session(db_path) as db:
        existing_user = db.fetchone("SELECT id FROM users WHERE LOWER(email) = ?", (clean_email,))
        if existing_user:
            existing_mem = db.fetchone(
                "SELECT 1 FROM memberships WHERE organization_id = ? AND user_id = ?",
                (org_id, existing_user["id"]),
            )
            if existing_mem:
                raise ValueError(f"{clean_email} is already a member of this organization.")

        db.execute(
            """
            INSERT INTO organization_invitations (
                id, organization_id, email, role, status, invited_by_user_id, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
            ON CONFLICT(organization_id, email) DO UPDATE SET
                role = excluded.role,
                status = 'pending',
                invited_by_user_id = excluded.invited_by_user_id,
                updated_at = excluded.updated_at
            """,
            (invite_id, org_id, clean_email, clean_role, auth_context.user_id, now_iso, now_iso),
        )
        row = db.fetchone(
            "SELECT * FROM organization_invitations WHERE organization_id = ? AND email = ?",
            (org_id, clean_email),
        )

    assert row is not None
    record_audit_event(
        action="org_invitation_created",
        actor_email=auth_context.email,
        organization_id=org_id,
        actor_user_id=auth_context.user_id,
        resource_type="invitation",
        resource_id=row["id"],
        outcome="success",
        details={"email": clean_email, "role": clean_role},
        db_path=db_path,
    )
    return row


def list_organization_invitations(
    auth_context: Any,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """List invitations scoped to the caller's active organization."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="invitation",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchall(
            """
            SELECT id, organization_id, email, role, status, invited_by_user_id, created_at, updated_at
            FROM organization_invitations
            WHERE organization_id = ?
            ORDER BY updated_at DESC, created_at DESC
            """,
            (org_id,),
        )


def revoke_organization_invitation(
    auth_context: Any,
    invitation_id: str,
    db_path: Path | None = None,
) -> bool:
    """Revoke a pending invitation inside the caller's active organization."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="invitation",
        resource_id=invitation_id,
        db_path=db_path,
    )
    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _db_session(db_path) as db:
        row = db.fetchone(
            "SELECT * FROM organization_invitations WHERE id = ? AND organization_id = ?",
            (invitation_id, org_id),
        )
        if not row:
            return False
        db.execute(
            "UPDATE organization_invitations SET status = 'revoked', updated_at = ? WHERE id = ? AND organization_id = ?",
            (now_iso, invitation_id, org_id),
        )

    record_audit_event(
        action="org_invitation_revoked",
        actor_email=auth_context.email,
        organization_id=org_id,
        actor_user_id=auth_context.user_id,
        resource_type="invitation",
        resource_id=invitation_id,
        outcome="success",
        details={"email": row.get("email")},
        db_path=db_path,
    )
    return True


def accept_pending_invitations_for_user(
    user_id: str,
    email: str,
    db_path: Path | None = None,
) -> int:
    """Auto-accept pending invitations for a verified Auth0 email address."""
    clean_email = (email or "").strip().lower()
    if not user_id or not clean_email:
        return 0
    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    accepted = 0
    with _db_session(db_path) as db:
        invites = db.fetchall(
            """
            SELECT i.id, i.organization_id, i.role
            FROM organization_invitations i
            JOIN organizations o ON o.id = i.organization_id
            WHERE LOWER(i.email) = ? AND i.status = 'pending' AND o.is_active = ?
            """,
            (clean_email, db.bool_val(True)),
        )
        for inv in invites:
            mem_id = generate_entity_id("mem")
            db.execute(
                """
                INSERT INTO memberships (id, organization_id, user_id, role, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(organization_id, user_id) DO NOTHING
                """,
                (mem_id, inv["organization_id"], user_id, inv["role"], now_iso),
            )
            db.execute(
                "UPDATE organization_invitations SET status = 'accepted', updated_at = ? WHERE id = ?",
                (now_iso, inv["id"]),
            )
            accepted += 1
    return accepted


def get_user_preferences(
    auth_context: Any,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Return persistent per-user preferences (defaults when none saved yet)."""
    defaults: dict[str, Any] = {
        "user_id": getattr(auth_context, "user_id", None),
        "default_date_range": "All time",
        "timezone_name": "UTC",
        "email_alerts_enabled": False,
        "high_risk_alerts_only": True,
        "updated_at": None,
    }
    user_id = getattr(auth_context, "user_id", None)
    if not user_id:
        return defaults
    init_case_db(db_path)
    with _db_session(db_path) as db:
        row = db.fetchone("SELECT * FROM user_preferences WHERE user_id = ?", (user_id,))
    if not row:
        return defaults
    return {
        "user_id": row["user_id"],
        "default_date_range": row.get("default_date_range") if row.get("default_date_range") in VALID_DATE_RANGES else "All time",
        "timezone_name": row.get("timezone_name") if row.get("timezone_name") in VALID_TIMEZONES else "UTC",
        "email_alerts_enabled": bool(row.get("email_alerts_enabled", False)),
        "high_risk_alerts_only": bool(row.get("high_risk_alerts_only", True)),
        "updated_at": row.get("updated_at"),
    }


def update_user_preferences(
    auth_context: Any,
    default_date_range: str = "All time",
    timezone_name: str = "UTC",
    email_alerts_enabled: bool = False,
    high_risk_alerts_only: bool = True,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Persist per-user UI and alert preferences strictly for the authenticated user."""
    user_id = getattr(auth_context, "user_id", None)
    if not user_id:
        raise ValueError("Persistent user preferences require a database-backed user account.")
    if default_date_range not in VALID_DATE_RANGES:
        raise ValueError(f"Unsupported default date range '{default_date_range}'.")
    if timezone_name not in VALID_TIMEZONES:
        raise ValueError(f"Unsupported timezone '{timezone_name}'.")

    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _db_session(db_path) as db:
        db.execute(
            """
            INSERT INTO user_preferences (
                user_id, default_date_range, timezone_name, email_alerts_enabled, high_risk_alerts_only, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                default_date_range = excluded.default_date_range,
                timezone_name = excluded.timezone_name,
                email_alerts_enabled = excluded.email_alerts_enabled,
                high_risk_alerts_only = excluded.high_risk_alerts_only,
                updated_at = excluded.updated_at
            """,
            (
                user_id,
                default_date_range,
                timezone_name,
                db.bool_val(bool(email_alerts_enabled)),
                db.bool_val(bool(high_risk_alerts_only)),
                now_iso,
            ),
        )
    record_audit_event(
        action="user_preferences_updated",
        actor_email=getattr(auth_context, "email", "unknown"),
        organization_id=getattr(auth_context, "organization_id", None),
        actor_user_id=user_id,
        resource_type="user_preferences",
        resource_id=user_id,
        outcome="success",
        details={"default_date_range": default_date_range, "timezone_name": timezone_name},
        db_path=db_path,
    )
    return get_user_preferences(auth_context, db_path=db_path)


def list_audit_logs_authorized(
    auth_context: Any,
    action_filter: str | None = None,
    outcome_filter: str | None = None,
    limit: int = 200,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Query organization-scoped audit logs strictly for authorized administrators."""
    org_id = _authorize_backend_operation(
        auth_context,
        "view_audit_logs",
        resource_type="audit_logs",
        db_path=db_path,
    )
    rows = _query_audit_logs_scoped(org_id, limit=limit, db_path=db_path)
    if action_filter and action_filter != "All actions":
        rows = [r for r in rows if r["action"] == action_filter]
    if outcome_filter and outcome_filter != "All outcomes":
        rows = [r for r in rows if r["outcome"] == outcome_filter]
    return rows


def create_organization_as_platform_admin(
    auth_context: Any,
    name: str,
    slug: str,
    auth0_org_id: str | None = None,
    allow_external_intel: bool = False,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create a new tenant organization (strictly restricted to platform_admin)."""
    _authorize_backend_operation(
        auth_context,
        "manage_organizations",
        resource_type="organization",
        resource_id=slug,
        db_path=db_path,
    )
    org = create_organization(
        name=name,
        slug=slug,
        auth0_org_id=auth0_org_id,
        allow_external_intel=allow_external_intel,
        db_path=db_path,
    )
    record_audit_event(
        action="organization_created",
        actor_email=auth_context.email,
        organization_id=org["id"],
        actor_user_id=auth_context.user_id,
        resource_type="organization",
        resource_id=org["id"],
        outcome="success",
        details={"slug": org["slug"], "allow_external_intel": bool(allow_external_intel)},
        db_path=db_path,
    )
    return org


def list_organizations_as_platform_admin(
    auth_context: Any,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """List all tenant organizations (strictly restricted to platform_admin)."""
    _authorize_backend_operation(
        auth_context,
        "manage_organizations",
        resource_type="organization",
        db_path=db_path,
    )
    return list_organizations(db_path=db_path)


def list_unassigned_users_as_platform_admin(
    auth_context: Any,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """List verified active users with zero organization memberships (platform_admin only)."""
    _authorize_backend_operation(
        auth_context,
        "manage_organizations",
        resource_type="user_queue",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchall(
            """
            SELECT u.id, u.email, u.display_name, u.is_active, u.last_login_at, u.created_at
            FROM users u
            LEFT JOIN memberships m ON m.user_id = u.id
            WHERE m.id IS NULL AND u.is_active = ?
            ORDER BY u.created_at DESC
            """,
            (db.bool_val(True),),
        )


def get_org_analyst_activity(
    auth_context: Any,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return aggregate per-member case and review counts scoped to the active organization."""
    org_id = _authorize_backend_operation(
        auth_context,
        "manage_members",
        resource_type="organization_metrics",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        members = db.fetchall(
            """
            SELECT u.id AS user_id, u.display_name, m.role, u.is_active
            FROM memberships m
            JOIN users u ON u.id = m.user_id
            WHERE m.organization_id = ?
            ORDER BY u.display_name ASC, u.id ASC
            """,
            (org_id,),
        )
        case_rows = db.fetchall(
            """
            SELECT created_by_user_id, last_reviewed_by_user_id, verdict
            FROM cases
            WHERE organization_id = ?
            """,
            (org_id,),
        )

    created_counts: dict[str, int] = {}
    reviewed_counts: dict[str, int] = {}
    for row in case_rows:
        creator = row.get("created_by_user_id")
        if creator:
            created_counts[str(creator)] = created_counts.get(str(creator), 0) + 1
        reviewer = row.get("last_reviewed_by_user_id")
        if reviewer and row.get("verdict") != "Pending analyst review":
            reviewed_counts[str(reviewer)] = reviewed_counts.get(str(reviewer), 0) + 1

    return [
        {
            "display_name": str(m.get("display_name") or "Analyst"),
            "role": str(m.get("role") or ""),
            "is_active": bool(m.get("is_active", 0)),
            "cases_investigated": created_counts.get(str(m["user_id"]), 0),
            "verdicts_reviewed": reviewed_counts.get(str(m["user_id"]), 0),
        }
        for m in members
    ]


def get_platform_organizations_overview(
    auth_context: Any,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return tenant organizations with aggregate member and case counts (platform_admin only)."""
    _authorize_backend_operation(
        auth_context,
        "manage_organizations",
        resource_type="organization_overview",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        orgs = db.fetchall(
            """
            SELECT id, slug, name, auth0_org_id, allow_external_intel, is_active, created_at
            FROM organizations
            ORDER BY name ASC
            """
        )
        member_rows = db.fetchall(
            "SELECT organization_id, COUNT(*) AS cnt FROM memberships GROUP BY organization_id"
        )
        case_rows = db.fetchall(
            "SELECT organization_id, COUNT(*) AS cnt FROM cases GROUP BY organization_id"
        )

    member_map = {str(r["organization_id"]): int(r["cnt"] or 0) for r in member_rows}
    case_map = {str(r["organization_id"]): int(r["cnt"] or 0) for r in case_rows}
    return [
        {
            **org,
            "member_count": member_map.get(str(org["id"]), 0),
            "case_count": case_map.get(str(org["id"]), 0),
        }
        for org in orgs
    ]


def update_organization_as_platform_admin(
    auth_context: Any,
    target_organization_id: str,
    allow_external_intel: bool | None = None,
    is_active: bool | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Update tenant policy or active state (strictly restricted to platform_admin)."""
    _authorize_backend_operation(
        auth_context,
        "manage_organizations",
        resource_type="organization",
        resource_id=target_organization_id,
        db_path=db_path,
    )
    clean_org = (target_organization_id or "").strip()
    if not clean_org:
        raise ValueError("target_organization_id is required.")

    init_case_db(db_path)
    with _db_session(db_path) as db:
        existing = db.fetchone("SELECT * FROM organizations WHERE id = ?", (clean_org,))
        if not existing:
            raise ValueError(f"Organization '{clean_org}' not found.")
        next_intel = (
            bool(existing.get("allow_external_intel", 0))
            if allow_external_intel is None
            else bool(allow_external_intel)
        )
        next_active = (
            bool(existing.get("is_active", 1))
            if is_active is None
            else bool(is_active)
        )
        db.execute(
            "UPDATE organizations SET allow_external_intel = ?, is_active = ? WHERE id = ?",
            (db.bool_val(next_intel), db.bool_val(next_active), clean_org),
        )
        updated = db.fetchone("SELECT * FROM organizations WHERE id = ?", (clean_org,))

    assert updated is not None
    record_audit_event(
        action="org_policy_updated_platform",
        actor_email=auth_context.email,
        organization_id=clean_org,
        actor_user_id=auth_context.user_id,
        resource_type="organization",
        resource_id=clean_org,
        outcome="success",
        details={
            "allow_external_intel": next_intel,
            "is_active": next_active,
        },
        db_path=db_path,
    )
    return updated


def save_case(
    report: dict[str, Any],
    safe_filename: str,
    email_sha256: str,
    analyst: str,
    external_intel_enabled: bool,
    db_path: Path | None = None,
    organization_id: str | None = None,
    created_by_user_id: str | None = None,
    auth_context: Any = None,
) -> str:
    """Persist a triage report and enriched IOCs scoped to an organization."""
    org_id = _enforce_org_operation_context(
        auth_context,
        "investigate_email",
        organization_id=organization_id,
        resource_type="case",
        resource_id=safe_filename,
        db_path=db_path,
    )
    if auth_context is not None:
        created_by_user_id = getattr(auth_context, "user_id", created_by_user_id)
        analyst = getattr(auth_context, "email", analyst) or analyst
    init_case_db(db_path)
    case_id = generate_case_id()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    risk = report.get("risk_assessment", {})
    headers = report.get("header_analysis", {})
    iocs = report.get("ioc_results", {})
    enrichment_list = report.get("ioc_enrichment", []) or []

    # Automated risk scoring never assigns a final malicious/benign security verdict
    raw_verdict = str(risk.get("verdict", "Pending analyst review"))
    initial_verdict = (
        raw_verdict if raw_verdict in VALID_VERDICTS else "Pending analyst review"
    )

    enriched_report = dict(report)
    enriched_report["case_metadata"] = {
        "case_id": case_id,
        "organization_id": org_id,
        "created_at": now_iso,
        "analyst": analyst,
        "created_by_user_id": created_by_user_id,
        "filename": safe_filename,
        "email_sha256": email_sha256,
        "external_intel_enabled": external_intel_enabled,
    }

    with _db_session(db_path) as db:
        email_subject = str(headers.get("subject") or "").strip()[:300]
        assigned_analyst = (analyst.strip() or "local-analyst")[:120]
        db.execute(
            """
            INSERT INTO cases (
                case_id, organization_id, created_by_user_id, created_at, updated_at,
                analyst, filename, email_sha256, sender, email_subject, case_status,
                assigned_analyst, risk_score, priority, verdict, analyst_notes,
                external_intel_enabled, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                org_id,
                created_by_user_id,
                now_iso,
                now_iso,
                assigned_analyst,
                safe_filename,
                email_sha256,
                str(headers.get("sender", ""))[:320],
                email_subject,
                "Open" if initial_verdict == "Pending analyst review" else "Closed",
                assigned_analyst,
                int(risk.get("risk_score", 0)),
                str(risk.get("priority", "LOW")),
                initial_verdict,
                "",
                db.bool_val(external_intel_enabled),
                json.dumps(enriched_report),
            ),
        )

        if enrichment_list:
            for item in enrichment_list:
                db.execute(
                    """
                    INSERT INTO case_iocs (
                        organization_id, case_id, ioc_type, ioc_value, source,
                        reputation, provider, detection_info, investigated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(organization_id, case_id, ioc_type, ioc_value) DO NOTHING
                    """,
                    (
                        org_id,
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
                    db.execute(
                        """
                        INSERT INTO case_iocs (
                            organization_id, case_id, ioc_type, ioc_value, source,
                            reputation, provider, detection_info, investigated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(organization_id, case_id, ioc_type, ioc_value) DO NOTHING
                        """,
                        (
                            org_id,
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

    if auth_context is not None:
        record_audit_event(
            action="case_created",
            actor_email=getattr(auth_context, "email", analyst),
            organization_id=org_id,
            actor_user_id=created_by_user_id,
            resource_type="case",
            resource_id=case_id,
            outcome="success",
            details={
                "filename": safe_filename,
                "risk_score": int(risk.get("risk_score", 0)),
                "external_intel_enabled": bool(external_intel_enabled),
            },
            db_path=db_path,
        )

    return case_id


def update_case_verdict(
    case_id: str,
    verdict: str,
    analyst_notes: str,
    analyst: str,
    db_path: Path | None = None,
    organization_id: str | None = None,
    reviewer_user_id: str | None = None,
    auth_context: Any = None,
) -> bool:
    """Update analyst verdict and notes on an existing case within the active organization."""
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"Unsupported verdict '{verdict}'.")

    org_id = _enforce_org_operation_context(
        auth_context,
        "update_verdict",
        organization_id=organization_id,
        resource_type="case",
        resource_id=case_id,
        db_path=db_path,
    )
    if auth_context is not None:
        reviewer_user_id = getattr(auth_context, "user_id", reviewer_user_id)
        analyst = getattr(auth_context, "email", analyst) or analyst
    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    clean_notes = (analyst_notes or "").strip()[:2000]

    prev_verdict = ""
    with _db_session(db_path) as db:
        row = db.fetchone(
            "SELECT verdict, report_json FROM cases WHERE case_id = ? AND organization_id = ?",
            (case_id, org_id),
        )
        if not row:
            return False

        prev_verdict = str(row.get("verdict") or "")
        report = _decode_json_field(row["report_json"])
        report.setdefault("risk_assessment", {})["verdict"] = verdict
        report.setdefault("case_metadata", {})["analyst_notes"] = clean_notes
        report["case_metadata"]["last_reviewed_by"] = analyst.strip() or "local-analyst"
        report["case_metadata"]["updated_at"] = now_iso

        db.execute(
            """
            UPDATE cases
            SET verdict = ?, analyst_notes = ?, updated_at = ?,
                last_reviewed_by_user_id = ?, report_json = ?
            WHERE case_id = ? AND organization_id = ?
            """,
            (
                verdict,
                clean_notes,
                now_iso,
                reviewer_user_id,
                json.dumps(report),
                case_id,
                org_id,
            ),
        )

    if auth_context is not None:
        record_audit_event(
            action="verdict_updated",
            actor_email=getattr(auth_context, "email", analyst),
            organization_id=org_id,
            actor_user_id=reviewer_user_id,
            resource_type="case",
            resource_id=case_id,
            outcome="success",
            details={
                "previous_verdict": prev_verdict,
                "new_verdict": verdict,
                "notes_length": len(clean_notes),
            },
            db_path=db_path,
        )
    return True


def update_case_workflow(
    case_id: str,
    case_status: str,
    assigned_analyst: str,
    db_path: Path | None = None,
    organization_id: str | None = None,
    auth_context: Any = None,
) -> bool:
    """Update workflow status and assigned analyst for a tenant-scoped case."""
    clean_status = (case_status or "").strip()
    if clean_status not in VALID_CASE_STATUSES:
        raise ValueError(f"Unsupported case status '{case_status}'. Expected one of {VALID_CASE_STATUSES}.")
    clean_assignee = (assigned_analyst or "").strip()[:120]

    org_id = _enforce_org_operation_context(
        auth_context,
        "update_verdict",
        organization_id=organization_id,
        resource_type="case",
        resource_id=case_id,
        db_path=db_path,
    )
    init_case_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _db_session(db_path) as db:
        row = db.fetchone(
            "SELECT case_id, case_status, assigned_analyst FROM cases WHERE case_id = ? AND organization_id = ?",
            (case_id, org_id),
        )
        if not row:
            return False
        db.execute(
            "UPDATE cases SET case_status = ?, assigned_analyst = ?, updated_at = ? WHERE case_id = ? AND organization_id = ?",
            (clean_status, clean_assignee, now_iso, case_id, org_id),
        )

    if auth_context is not None:
        record_audit_event(
            action="case_workflow_updated",
            actor_email=getattr(auth_context, "email", "unknown"),
            organization_id=org_id,
            actor_user_id=getattr(auth_context, "user_id", None),
            resource_type="case",
            resource_id=case_id,
            outcome="success",
            details={
                "previous_status": row.get("case_status"),
                "new_status": clean_status,
                "assigned_analyst": clean_assignee,
            },
            db_path=db_path,
        )
    return True


def list_cases(
    limit: int = 200,
    db_path: Path | None = None,
    organization_id: str | None = None,
    auth_context: Any = None,
) -> list[dict[str, Any]]:
    """List persisted investigation cases for a single organization newest first."""
    org_id = _enforce_org_operation_context(
        auth_context,
        "view_cases",
        organization_id=organization_id,
        resource_type="case",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        return db.fetchall(
            """
            SELECT case_id, organization_id, created_at, updated_at, analyst,
                   filename, email_sha256, sender, email_subject, case_status,
                   assigned_analyst, risk_score, priority, verdict,
                   analyst_notes, external_intel_enabled
            FROM cases
            WHERE organization_id = ?
            ORDER BY created_at DESC, case_id DESC
            LIMIT ?
            """,
            (org_id, limit),
        )


def get_case(
    case_id: str,
    db_path: Path | None = None,
    organization_id: str | None = None,
    auth_context: Any = None,
) -> dict[str, Any] | None:
    """Fetch a single tenant-scoped case and its decoded JSON report."""
    org_id = _enforce_org_operation_context(
        auth_context,
        "view_cases",
        organization_id=organization_id,
        resource_type="case",
        resource_id=case_id,
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        row = db.fetchone(
            "SELECT * FROM cases WHERE case_id = ? AND organization_id = ?",
            (case_id, org_id),
        )
        if not row:
            return None
        row["report"] = _decode_json_field(row.get("report_json"))
        return row


def list_all_iocs(
    case_id: str | None = None,
    ioc_type: str | None = None,
    reputation: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
    organization_id: str | None = None,
    auth_context: Any = None,
) -> list[dict[str, Any]]:
    """Query persisted IOCs strictly within one organization."""
    org_id = _enforce_org_operation_context(
        auth_context,
        "view_iocs",
        organization_id=organization_id,
        resource_type="ioc",
        resource_id=case_id or "",
        db_path=db_path,
    )
    init_case_db(db_path)
    query = """
        SELECT
            ci.case_id,
            ci.organization_id,
            c.filename,
            c.verdict,
            c.created_at AS case_created_at,
            ci.ioc_type,
            ci.ioc_value,
            ci.source,
            ci.reputation,
            ci.provider,
            ci.detection_info,
            ci.investigated_at AS investigated_at,
            (
                SELECT COUNT(DISTINCT ci2.case_id)
                FROM case_iocs ci2
                WHERE ci2.organization_id = ci.organization_id
                  AND ci2.ioc_type = ci.ioc_type
                  AND ci2.ioc_value = ci.ioc_value
            ) AS related_case_count
        FROM case_iocs ci
        JOIN cases c
          ON c.case_id = ci.case_id
         AND c.organization_id = ci.organization_id
        WHERE ci.organization_id = ?
    """
    params: list[Any] = [org_id]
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

    with _db_session(db_path) as db:
        rows = db.fetchall(query, params)

    for row in rows:
        if not str(row.get("investigated_at") or "").strip():
            row["investigated_at"] = row.get("case_created_at") or ""
    return rows


def correlate_iocs(
    case_id: str | None = None,
    db_path: Path | None = None,
    organization_id: str | None = None,
    auth_context: Any = None,
) -> list[dict[str, Any]]:
    """Identify IOCs shared across two or more distinct cases within the same organization."""
    org_id = _enforce_org_operation_context(
        auth_context,
        "view_iocs",
        organization_id=organization_id,
        resource_type="ioc_correlation",
        resource_id=case_id or "",
        db_path=db_path,
    )
    init_case_db(db_path)
    with _db_session(db_path) as db:
        if db.dialect == "postgresql":
            case_agg = "STRING_AGG(DISTINCT ci.case_id, ',')"
            file_agg = "STRING_AGG(DISTINCT c.filename, ',')"
        else:
            case_agg = "GROUP_CONCAT(DISTINCT ci.case_id)"
            file_agg = "GROUP_CONCAT(DISTINCT c.filename)"

        rows = db.fetchall(
            f"""
            SELECT
                ci.ioc_type,
                ci.ioc_value,
                COUNT(DISTINCT ci.case_id) AS case_count,
                {case_agg} AS related_case_ids_raw,
                {file_agg} AS related_filenames_raw,
                MAX(ci.reputation) AS reputation
            FROM case_iocs ci
            JOIN cases c
              ON c.case_id = ci.case_id
             AND c.organization_id = ci.organization_id
            WHERE ci.organization_id = ?
            GROUP BY ci.ioc_type, ci.ioc_value
            HAVING COUNT(DISTINCT ci.case_id) >= 2
            ORDER BY case_count DESC, ci.ioc_type, ci.ioc_value
            """,
            (org_id,),
        )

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
                "organization_id": org_id,
                "ioc_type": row["ioc_type"],
                "ioc_value": row["ioc_value"],
                "case_count": int(row["case_count"]),
                "related_case_ids": case_ids,
                "related_filenames": filenames,
                "reputation": row["reputation"] or "unknown",
                "correlation_note": (
                    "Shared indicator observed across multiple cases within this organization; "
                    "treat as supporting correlation rather than definitive attribution."
                ),
            }
        )
    return correlations


def build_structured_report(
    case_record: dict[str, Any],
    db_path: Path | None = None,
    organization_id: str | None = None,
    auth_context: Any = None,
) -> dict[str, Any]:
    """Assemble a structured SOC investigation report for a persisted case."""
    case_id = case_record.get("case_id", "")
    record_org = case_record.get("organization_id")
    if auth_context is not None or is_production_environment():
        effective_org = _enforce_org_operation_context(
            auth_context,
            "export_reports",
            organization_id=organization_id or record_org,
            resource_type="report",
            resource_id=case_id,
            db_path=db_path,
        )
        if record_org and record_org != effective_org:
            record_audit_event(
                action="unauthorized_access",
                actor_email=getattr(auth_context, "email", "unknown"),
                organization_id=effective_org,
                actor_user_id=getattr(auth_context, "user_id", None),
                resource_type="report",
                resource_id=case_id,
                outcome="denied",
                details={"attempted_action": "export_reports", "reason": "cross_org_record"},
                db_path=db_path,
            )
            raise AuthorizationError("Cross-organization report export denied.")
    else:
        effective_org = organization_id or record_org

    report = case_record.get("report", {})
    headers = report.get("header_analysis", {})
    urls = report.get("url_analysis", [])
    attachments = report.get("attachment_analysis", {}).get("attachments", [])
    risk = report.get("risk_assessment", {})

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
        "organization_id": effective_org or DEFAULT_LOCAL_ORG_ID,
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
        "correlated_iocs": correlate_iocs(
            case_id=case_id,
            db_path=db_path,
            organization_id=effective_org,
            auth_context=auth_context,
        ),
        "risk_score": case_record.get("risk_score", risk.get("risk_score", 0)),
        "priority": case_record.get("priority", risk.get("priority", "LOW")),
        "analyst_verdict": case_record.get("verdict", risk.get("verdict", "Pending analyst review")),
        "analyst_notes": case_record.get("analyst_notes", ""),
        "reasons": risk.get("reasons", []),
    }
