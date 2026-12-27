"""Multi-tenant SQLite and PostgreSQL schema definitions and safe migrations."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_LOCAL_ORG_ID = "org_local_default"
DEFAULT_LOCAL_ORG_SLUG = "local-default"
DEFAULT_LOCAL_ORG_NAME = "Local Workspace"
SCHEMA_VERSION = 3

SQLITE_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        slug TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        auth0_org_id TEXT UNIQUE,
        allow_external_intel INTEGER NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        auth0_sub TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        is_platform_admin INTEGER NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1,
        last_login_at TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS memberships (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('organization_admin', 'analyst', 'viewer')),
        created_at TEXT NOT NULL,
        UNIQUE(organization_id, user_id),
        FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL DEFAULT 'org_local_default',
        created_by_user_id TEXT,
        last_reviewed_by_user_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        analyst TEXT NOT NULL,
        filename TEXT NOT NULL,
        email_sha256 TEXT NOT NULL,
        sender TEXT NOT NULL,
        email_subject TEXT NOT NULL DEFAULT '',
        case_status TEXT NOT NULL DEFAULT 'Open',
        assigned_analyst TEXT NOT NULL DEFAULT '',
        risk_score INTEGER NOT NULL,
        priority TEXT NOT NULL,
        verdict TEXT NOT NULL,
        analyst_notes TEXT NOT NULL DEFAULT '',
        external_intel_enabled INTEGER NOT NULL DEFAULT 0,
        report_json TEXT NOT NULL,
        UNIQUE(organization_id, case_id),
        FOREIGN KEY(organization_id) REFERENCES organizations(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS case_iocs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        organization_id TEXT NOT NULL DEFAULT 'org_local_default',
        case_id TEXT NOT NULL,
        ioc_type TEXT NOT NULL,
        ioc_value TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT '',
        reputation TEXT NOT NULL DEFAULT 'unknown',
        provider TEXT NOT NULL DEFAULT 'offline',
        detection_info TEXT NOT NULL DEFAULT '',
        investigated_at TEXT NOT NULL DEFAULT '',
        UNIQUE(organization_id, case_id, ioc_type, ioc_value),
        FOREIGN KEY(organization_id, case_id) REFERENCES cases(organization_id, case_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        organization_id TEXT,
        actor_user_id TEXT,
        actor_email TEXT NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL DEFAULT '',
        resource_id TEXT NOT NULL DEFAULT '',
        outcome TEXT NOT NULL DEFAULT 'success',
        details_json TEXT NOT NULL DEFAULT '{}',
        FOREIGN KEY(organization_id) REFERENCES organizations(id),
        FOREIGN KEY(actor_user_id) REFERENCES users(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS organization_invitations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        email TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('organization_admin', 'analyst', 'viewer')),
        status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'revoked')),
        invited_by_user_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(organization_id, email),
        FOREIGN KEY(organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
        FOREIGN KEY(invited_by_user_id) REFERENCES users(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_preferences (
        user_id TEXT PRIMARY KEY,
        default_date_range TEXT NOT NULL DEFAULT 'All time',
        timezone_name TEXT NOT NULL DEFAULT 'UTC',
        email_alerts_enabled INTEGER NOT NULL DEFAULT 0,
        high_risk_alerts_only INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
)

POSTGRES_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        slug TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        auth0_org_id TEXT UNIQUE,
        allow_external_intel BOOLEAN NOT NULL DEFAULT FALSE,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        auth0_sub TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        last_login_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS memberships (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK (role IN ('organization_admin', 'analyst', 'viewer')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE(organization_id, user_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id),
        created_by_user_id TEXT REFERENCES users(id),
        last_reviewed_by_user_id TEXT REFERENCES users(id),
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        analyst TEXT NOT NULL,
        filename TEXT NOT NULL,
        email_sha256 TEXT NOT NULL,
        sender TEXT NOT NULL,
        email_subject TEXT NOT NULL DEFAULT '',
        case_status TEXT NOT NULL DEFAULT 'Open',
        assigned_analyst TEXT NOT NULL DEFAULT '',
        risk_score INTEGER NOT NULL,
        priority TEXT NOT NULL,
        verdict TEXT NOT NULL,
        analyst_notes TEXT NOT NULL DEFAULT '',
        external_intel_enabled BOOLEAN NOT NULL DEFAULT FALSE,
        report_json JSONB NOT NULL,
        UNIQUE(organization_id, case_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS case_iocs (
        id BIGSERIAL PRIMARY KEY,
        organization_id TEXT NOT NULL,
        case_id TEXT NOT NULL,
        ioc_type TEXT NOT NULL,
        ioc_value TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT '',
        reputation TEXT NOT NULL DEFAULT 'unknown',
        provider TEXT NOT NULL DEFAULT 'offline',
        detection_info TEXT NOT NULL DEFAULT '',
        investigated_at TEXT NOT NULL DEFAULT '',
        UNIQUE(organization_id, case_id, ioc_type, ioc_value),
        FOREIGN KEY(organization_id, case_id) REFERENCES cases(organization_id, case_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        id BIGSERIAL PRIMARY KEY,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        organization_id TEXT REFERENCES organizations(id),
        actor_user_id TEXT REFERENCES users(id),
        actor_email TEXT NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL DEFAULT '',
        resource_id TEXT NOT NULL DEFAULT '',
        outcome TEXT NOT NULL DEFAULT 'success',
        details_json JSONB NOT NULL DEFAULT '{}'::jsonb
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_cases_org_created ON cases(organization_id, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_cases_org_verdict ON cases(organization_id, verdict)",
    "CREATE INDEX IF NOT EXISTS idx_case_iocs_org_ioc ON case_iocs(organization_id, ioc_type, ioc_value)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON audit_logs(organization_id, created_at DESC)",
    """
    CREATE TABLE IF NOT EXISTS organization_invitations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        email TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('organization_admin', 'analyst', 'viewer')),
        status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'revoked')),
        invited_by_user_id TEXT REFERENCES users(id),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE(organization_id, email)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_preferences (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        default_date_range TEXT NOT NULL DEFAULT 'All time',
        timezone_name TEXT NOT NULL DEFAULT 'UTC',
        email_alerts_enabled BOOLEAN NOT NULL DEFAULT FALSE,
        high_risk_alerts_only BOOLEAN NOT NULL DEFAULT TRUE,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_org_invites_email_status ON organization_invitations(LOWER(email), status)",
)


def _sqlite_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    return {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    }


def _is_production_flags_set() -> bool:
    return (
        (os.getenv("RENDER") or "").strip().lower() in {"1", "true", "yes"}
        or (os.getenv("VPHISHING_ENV") or "").strip().lower() == "production"
        or (os.getenv("VPHISHING_REQUIRE_AUTH") or "").strip().lower() in {"1", "true", "yes"}
    )


def apply_sqlite_migrations(conn: sqlite3.Connection) -> None:
    """Create or atomically migrate SQLite tables while preserving existing local cases."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manage_tx = not conn.in_transaction
    prev_isolation = conn.isolation_level
    if manage_tx:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")

    try:
        # Check if legacy cases exist before DDL creates an empty cases table
        has_existing_cases = False
        existing_cases_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cases'"
        ).fetchone()
        if existing_cases_tbl is not None:
            has_existing_cases = (
                conn.execute("SELECT 1 FROM cases LIMIT 1").fetchone() is not None
            )

        for stmt in SQLITE_SCHEMA_STATEMENTS:
            conn.execute(stmt)

        # Seed local default org only in non-production dev or when preserving legacy rows
        if (not _is_production_flags_set()) or has_existing_cases:
            conn.execute(
                """
                INSERT INTO organizations (id, slug, name, auth0_org_id, allow_external_intel, is_active, created_at)
                VALUES (?, ?, ?, NULL, ?, 1, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                (
                    DEFAULT_LOCAL_ORG_ID,
                    DEFAULT_LOCAL_ORG_SLUG,
                    DEFAULT_LOCAL_ORG_NAME,
                    0 if _is_production_flags_set() else 1,
                    now_iso,
                ),
            )

        # Safe additive migration for legacy v1/v2 cases table
        case_cols = _sqlite_columns(conn, "cases")
        case_additions = {
            "organization_id": f"TEXT NOT NULL DEFAULT '{DEFAULT_LOCAL_ORG_ID}'",
            "created_by_user_id": "TEXT",
            "last_reviewed_by_user_id": "TEXT",
            "email_subject": "TEXT NOT NULL DEFAULT ''",
            "case_status": "TEXT NOT NULL DEFAULT 'Open'",
            "assigned_analyst": "TEXT NOT NULL DEFAULT ''",
        }
        for col_name, col_def in case_additions.items():
            if col_name not in case_cols:
                conn.execute(f"ALTER TABLE cases ADD COLUMN {col_name} {col_def}")
        if "case_status" not in case_cols:
            conn.execute(
                "UPDATE cases SET case_status = 'Closed' WHERE verdict != 'Pending analyst review'"
            )
        if "assigned_analyst" not in case_cols:
            conn.execute(
                "UPDATE cases SET assigned_analyst = analyst WHERE assigned_analyst = ''"
            )

        # Safe additive migration for legacy v1 case_iocs table
        ioc_cols = _sqlite_columns(conn, "case_iocs")
        ioc_additions = {
            "organization_id": f"TEXT NOT NULL DEFAULT '{DEFAULT_LOCAL_ORG_ID}'",
            "source": "TEXT NOT NULL DEFAULT ''",
            "reputation": "TEXT NOT NULL DEFAULT 'unknown'",
            "provider": "TEXT NOT NULL DEFAULT 'offline'",
            "detection_info": "TEXT NOT NULL DEFAULT ''",
            "investigated_at": "TEXT NOT NULL DEFAULT ''",
        }
        for col_name, col_def in ioc_additions.items():
            if col_name not in ioc_cols:
                conn.execute(f"ALTER TABLE case_iocs ADD COLUMN {col_name} {col_def}")

        # Backfill case_iocs.organization_id from parent cases where needed
        conn.execute(
            """
            UPDATE case_iocs
            SET organization_id = COALESCE(
                (SELECT cases.organization_id FROM cases WHERE cases.case_id = case_iocs.case_id),
                ?
            )
            WHERE organization_id IS NULL OR organization_id = ''
            """,
            (DEFAULT_LOCAL_ORG_ID,),
        )

        sqlite_indexes = (
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_cases_org_case ON cases(organization_id, case_id)",
            "CREATE INDEX IF NOT EXISTS idx_cases_org_created ON cases(organization_id, created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_cases_org_verdict ON cases(organization_id, verdict)",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_case_iocs_org_case_val ON case_iocs(organization_id, case_id, ioc_type, ioc_value)",
            "CREATE INDEX IF NOT EXISTS idx_case_iocs_org_ioc ON case_iocs(organization_id, ioc_type, ioc_value)",
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created ON audit_logs(organization_id, created_at DESC)",
        )
        for idx_stmt in sqlite_indexes:
            conn.execute(idx_stmt)

        conn.execute(
            """
            INSERT INTO schema_migrations (version, applied_at)
            VALUES (?, ?)
            ON CONFLICT(version) DO NOTHING
            """,
            (SCHEMA_VERSION, now_iso),
        )
        if manage_tx:
            conn.execute("COMMIT")
    except Exception:
        if manage_tx:
            conn.execute("ROLLBACK")
        raise
    finally:
        if manage_tx:
            conn.isolation_level = prev_isolation


def _first_col(row: Any) -> Any:
    """Read the first column value from either a tuple row or a dict_row."""
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0]


def apply_postgres_migrations(conn: Any) -> None:
    """Create PostgreSQL multi-tenant schema and indexes idempotently without unnecessary locks."""
    # Fast read-only exit when schema is already at SCHEMA_VERSION (avoids AccessExclusiveLock deadlocks)
    tbl_row = conn.execute(
        "SELECT to_regclass('public.schema_migrations')"
    ).fetchone()
    if tbl_row and _first_col(tbl_row) is not None:
        ver_row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
        if ver_row and int(_first_col(ver_row) or 0) >= SCHEMA_VERSION:
            return

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for stmt in POSTGRES_SCHEMA_STATEMENTS:
        conn.execute(stmt)

    # Check existing columns before running ALTER TABLE so no unnecessary AccessExclusiveLock is taken
    existing_cols = {
        str(row["column_name"] if isinstance(row, dict) else row[0])
        for row in conn.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'cases'
            """
        ).fetchall()
    }
    v3_case_cols = {
        "email_subject": "TEXT NOT NULL DEFAULT ''",
        "case_status": "TEXT NOT NULL DEFAULT 'Open'",
        "assigned_analyst": "TEXT NOT NULL DEFAULT ''",
    }
    for col_name, col_def in v3_case_cols.items():
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {col_name} {col_def}")

    conn.execute(
        """
        INSERT INTO schema_migrations (version, applied_at)
        VALUES (%s, %s)
        ON CONFLICT(version) DO NOTHING
        """,
        (SCHEMA_VERSION, now_iso),
    )


def normalize_postgres_dsn(database_url: str) -> str:
    """Normalize postgres:// URLs (used by some PaaS providers) to postgresql://."""
    cleaned = (database_url or "").strip()
    if cleaned.startswith("postgres://"):
        return "postgresql://" + cleaned[len("postgres://") :]
    return cleaned


def migrate_sqlite_to_postgres(
    sqlite_path: Path,
    database_url: str,
    target_organization_id: str = DEFAULT_LOCAL_ORG_ID,
    target_organization_name: str = DEFAULT_LOCAL_ORG_NAME,
    target_organization_slug: str = DEFAULT_LOCAL_ORG_SLUG,
) -> dict[str, int]:
    """Explicit, non-destructive utility to copy local SQLite cases and IOCs into PostgreSQL."""
    if not sqlite_path.is_file():
        raise FileNotFoundError(f"SQLite source database not found: {sqlite_path}")

    import psycopg  # Lazy import so local offline installs work without psycopg

    dsn = normalize_postgres_dsn(database_url)
    sqlite_conn = sqlite3.connect(sqlite_path, timeout=10.0)
    sqlite_conn.row_factory = sqlite3.Row

    migrated_cases = 0
    migrated_iocs = 0

    try:
        apply_sqlite_migrations(sqlite_conn)
        cases = sqlite_conn.execute("SELECT * FROM cases").fetchall()
        iocs = sqlite_conn.execute("SELECT * FROM case_iocs").fetchall()

        with psycopg.connect(dsn) as pg_conn:
            apply_postgres_migrations(pg_conn)
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            pg_conn.execute(
                """
                INSERT INTO organizations (id, slug, name, allow_external_intel, is_active, created_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT(id) DO NOTHING
                """,
                (
                    target_organization_id,
                    target_organization_slug,
                    target_organization_name,
                    False,
                    True,
                    now_iso,
                ),
            )

            for row in cases:
                cur = pg_conn.execute(
                    """
                    INSERT INTO cases (
                        case_id, organization_id, created_at, updated_at, analyst,
                        filename, email_sha256, sender, risk_score, priority,
                        verdict, analyst_notes, external_intel_enabled, report_json
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT(case_id) DO NOTHING
                    """,
                    (
                        row["case_id"],
                        target_organization_id,
                        row["created_at"],
                        row["updated_at"],
                        row["analyst"],
                        row["filename"],
                        row["email_sha256"],
                        row["sender"],
                        int(row["risk_score"]),
                        row["priority"],
                        row["verdict"],
                        row["analyst_notes"],
                        bool(row["external_intel_enabled"]),
                        json.dumps(json.loads(row["report_json"])),
                    ),
                )
                migrated_cases += int(cur.rowcount or 0)

            for ioc in iocs:
                cur = pg_conn.execute(
                    """
                    INSERT INTO case_iocs (
                        organization_id, case_id, ioc_type, ioc_value, source,
                        reputation, provider, detection_info, investigated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(organization_id, case_id, ioc_type, ioc_value) DO NOTHING
                    """,
                    (
                        target_organization_id,
                        ioc["case_id"],
                        ioc["ioc_type"],
                        ioc["ioc_value"],
                        ioc["source"],
                        ioc["reputation"],
                        ioc["provider"],
                        ioc["detection_info"],
                        ioc["investigated_at"],
                    ),
                )
                migrated_iocs += int(cur.rowcount or 0)

            pg_conn.commit()
    finally:
        sqlite_conn.close()

    return {"cases_migrated": migrated_cases, "iocs_migrated": migrated_iocs}


def verify_postgres_connection_and_schema(database_url: str) -> tuple[bool, str]:
    """Validate PostgreSQL connectivity and verify SCHEMA_VERSION is migrated (read-only)."""
    dsn = normalize_postgres_dsn(database_url)
    if not dsn:
        return False, "PostgreSQL DATABASE_URL is not configured."

    try:
        import psycopg
    except ImportError:
        return False, "PostgreSQL driver psycopg is not installed."

    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            conn.execute("SELECT 1").fetchone()
            row = conn.execute(
                "SELECT MAX(version) FROM schema_migrations"
            ).fetchone()
            current_ver = int(row[0] or 0) if row else 0
            if current_ver < SCHEMA_VERSION:
                return (
                    False,
                    f"Database schema version ({current_ver}) is behind required version ({SCHEMA_VERSION}). Run 'python -m src.migrations migrate'.",
                )
    except Exception as exc:
        return (
            False,
            f"PostgreSQL readiness check failed ({exc.__class__.__name__}). Verify DATABASE_URL and ensure migrations have been applied.",
        )

    return True, f"PostgreSQL schema v{SCHEMA_VERSION} verified."


def run_explicit_postgres_migrations(database_url: str) -> dict[str, Any]:
    """Validate connectivity first, then explicitly apply idempotent PostgreSQL migrations."""
    dsn = normalize_postgres_dsn(database_url)
    if not dsn:
        raise ValueError("DATABASE_URL is required to run PostgreSQL migrations.")

    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL driver psycopg is not installed. Run pip install -r requirements.txt."
        ) from exc

    try:
        with psycopg.connect(dsn, connect_timeout=10) as conn:
            conn.execute("SELECT 1").fetchone()
            apply_postgres_migrations(conn)
            conn.commit()
    except Exception as exc:
        raise RuntimeError(
            f"PostgreSQL migration failed ({exc.__class__.__name__}). Check connection and permissions."
        ) from None

    return {"status": "migrated", "schema_version": SCHEMA_VERSION}


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="VPhishing database migration utility")
    subparsers = parser.add_subparsers(dest="action", required=True)
    subparsers.add_parser("check", help="Verify PostgreSQL connection and schema version")
    subparsers.add_parser("migrate", help="Validate PostgreSQL connection and apply schema migrations")
    copy_cmd = subparsers.add_parser(
        "migrate-sqlite",
        help="Explicitly copy local SQLite cases/IOCs into PostgreSQL (non-destructive)",
    )
    copy_cmd.add_argument("--sqlite-path", default="data/vphishing_cases.db")
    copy_cmd.add_argument("--org-id", default=DEFAULT_LOCAL_ORG_ID)
    copy_cmd.add_argument("--org-name", default=DEFAULT_LOCAL_ORG_NAME)
    copy_cmd.add_argument("--org-slug", default=DEFAULT_LOCAL_ORG_SLUG)

    args = parser.parse_args()
    db_url = os.getenv("DATABASE_URL") or ""

    if args.action == "check":
        ok, msg = verify_postgres_connection_and_schema(db_url)
        print(msg)
        raise SystemExit(0 if ok else 1)

    if args.action == "migrate":
        try:
            res = run_explicit_postgres_migrations(db_url)
            print(f"Migrations applied cleanly (schema version {res['schema_version']}).")
        except Exception as err:
            print(f"Migration error: {err}", file=sys.stderr)
            raise SystemExit(1)
    elif args.action == "migrate-sqlite":
        try:
            summary = migrate_sqlite_to_postgres(
                Path(args.sqlite_path),
                db_url,
                target_organization_id=args.org_id,
                target_organization_name=args.org_name,
                target_organization_slug=args.org_slug,
            )
            print(
                f"Copied {summary['cases_migrated']} cases and {summary['iocs_migrated']} IOCs into PostgreSQL."
            )
        except Exception as err:
            print(f"SQLite-to-PostgreSQL copy error: {err}", file=sys.stderr)
            raise SystemExit(1)
