
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

from contextlib import closing
from pathlib import Path

from unittest.mock import MagicMock, patch

from src.case_store import (
    DEFAULT_DB_PATH,
    DEFAULT_LOCAL_ORG_ID,
    VALID_VERDICTS,
    assign_membership,
    build_structured_report,
    clear_postgres_pool,
    correlate_iocs,
    create_organization,
    get_case,
    get_organization_by_auth0_id,
    get_user_by_sub,
    get_user_org_role,
    init_case_db,
    is_production_environment,
    is_valid_domain,
    is_valid_ipv4,
    is_valid_sha256,
    is_valid_url,
    list_all_iocs,
    list_audit_logs,
    list_cases,
    list_user_memberships,
    record_audit_event,
    resolve_database_url,
    resolve_db_path,
    save_case,
    update_case_verdict,
    upsert_user,
    validate_uploaded_eml,
    sanitize_csv_cell,
)
from src.migrations import apply_postgres_migrations


class TestVPhishingCaseStore(unittest.TestCase):

    def setUp(self):
        """Create an isolated temporary database for each test."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_vphishing.db"

        init_case_db(self.db_path)

        self.sample_report = {
            "header_analysis": {
                "sender": "security@example.com"
            },
            "risk_assessment": {
                "risk_score": 55,
                "priority": "HIGH",
                "verdict": "Pending analyst review",
                "reasons": ["SPF failure", "Suspicious URL"]
            },
            "ioc_results": {
                "urls": ["https://example.com/verify"],
                "domains": ["example.com"],
                "email_addresses": ["security@example.com"],
                "ip_addresses": [],
                "sha256_hashes": []
            }
        }

    def tearDown(self):
        """Remove the temporary database after each test."""
        self.temp_dir.cleanup()

    def create_case(self):
        return save_case(
            report=self.sample_report,
            safe_filename="test_email.eml",
            email_sha256="a" * 64,
            analyst="test-analyst",
            external_intel_enabled=False,
            db_path=self.db_path
        )

    def test_database_initialization(self):
        """Verify that required tables are created."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }

        self.assertIn("cases", tables)
        self.assertIn("case_iocs", tables)
        self.assertIn("organizations", tables)
        self.assertIn("users", tables)
        self.assertIn("memberships", tables)
        self.assertIn("audit_logs", tables)
        self.assertIn("schema_migrations", tables)

    def test_save_and_retrieve_case(self):
        """Verify that a case can be saved and retrieved."""
        case_id = self.create_case()

        case = get_case(case_id, self.db_path)

        self.assertIsNotNone(case)
        assert case is not None
        self.assertEqual(case["filename"], "test_email.eml")
        self.assertEqual(case["risk_score"], 55)
        self.assertEqual(case["priority"], "HIGH")
        self.assertIn("report", case)

    def test_case_history(self):
        """Verify that saved cases appear in investigation history."""
        self.create_case()

        cases = list_cases(db_path=self.db_path)

        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["analyst"], "test-analyst")

    def test_ioc_storage(self):
        """Verify that extracted IOCs are stored with their case."""
        case_id = self.create_case()

        iocs = list_all_iocs(
            case_id=case_id,
            db_path=self.db_path
        )

        values = [item["ioc_value"] for item in iocs]

        self.assertIn("example.com", values)
        self.assertIn("https://example.com/verify", values)

    def test_update_analyst_verdict(self):
        """Verify that analyst verdicts and notes are saved."""
        case_id = self.create_case()

        result = update_case_verdict(
            case_id=case_id,
            verdict="Malicious",
            analyst_notes="Confirmed malicious during testing.",
            analyst="test-analyst",
            db_path=self.db_path
        )

        case = get_case(case_id, self.db_path)

        self.assertTrue(result)
        assert case is not None
        self.assertEqual(case["verdict"], "Malicious")
        self.assertEqual(
            case["analyst_notes"],
            "Confirmed malicious during testing."
        )

    def test_invalid_verdict_rejected(self):
        """Verify that unsupported analyst verdicts are rejected."""
        case_id = self.create_case()

        with self.assertRaises(ValueError):
            update_case_verdict(
                case_id=case_id,
                verdict="Unknown",
                analyst_notes="Invalid test",
                analyst="test-analyst",
                db_path=self.db_path
            )

        self.assertEqual(len(VALID_VERDICTS), 5)

    def test_valid_email_upload(self):
        """Verify that a valid .eml upload is accepted."""
        email_bytes = (
            b"From: sender@example.com\r\n"
            b"To: analyst@example.com\r\n"
            b"Subject: Test Email\r\n"
            b"\r\n"
            b"This is a harmless test email."
        )

        result = validate_uploaded_eml(
            filename="test_email.eml",
            raw_bytes=email_bytes
        )

        self.assertEqual(result["safe_filename"], "test_email.eml")
        self.assertEqual(len(result["email_sha256"]), 64)

    def test_invalid_file_extension_rejected(self):
        """Verify that non-EML uploads are rejected."""
        with self.assertRaises(ValueError):
            validate_uploaded_eml(
                filename="malware.exe",
                raw_bytes=b"harmless test data"
            )

    def test_csv_formula_injection_protection(self):
        """Verify that dangerous spreadsheet formulas are neutralized."""
        dangerous_value = "=SUM(1+1)"
        safe_value = sanitize_csv_cell(dangerous_value)

        self.assertEqual(safe_value, "'=SUM(1+1)")

    def test_missing_case_returns_none(self):
        """Verify that an unknown case ID returns None."""
        result = get_case("CASE-DOES-NOT-EXIST", self.db_path)

        self.assertIsNone(result)

    def test_path_traversal_and_ioc_validators(self):
        """Verify path traversal rejection and URL/domain/IP/SHA-256 validators."""
        with self.assertRaises(ValueError):
            validate_uploaded_eml("../evil.eml", b"From: a@b.com\r\n\r\nhi")

        self.assertTrue(is_valid_url("https://example.com/path"))
        self.assertFalse(is_valid_url("javascript:alert(1)"))
        self.assertTrue(is_valid_domain("sub.example.com"))
        self.assertFalse(is_valid_domain("not_a_domain"))
        self.assertTrue(is_valid_ipv4("203.0.113.10"))
        self.assertFalse(is_valid_ipv4("999.999.999.999"))
        self.assertTrue(is_valid_sha256("a" * 64))
        self.assertFalse(is_valid_sha256("short"))

    def test_ioc_correlation_and_structured_report(self):
        """Verify cross-case IOC correlation and structured report generation."""
        cid1 = self.create_case()
        cid2 = save_case(
            report=self.sample_report,
            safe_filename="second_email.eml",
            email_sha256="b" * 64,
            analyst="analyst-two",
            external_intel_enabled=False,
            db_path=self.db_path,
        )

        correlations = correlate_iocs(case_id=cid1, db_path=self.db_path)
        shared_values = {c["ioc_value"] for c in correlations}
        self.assertIn("https://example.com/verify", shared_values)
        self.assertTrue(all(cid2 in c["related_case_ids"] for c in correlations))
        self.assertTrue(
            all("supporting correlation" in c["correlation_note"] for c in correlations)
        )

        case_rec = get_case(cid1, self.db_path)
        assert case_rec is not None
        structured = build_structured_report(case_rec, db_path=self.db_path)
        self.assertEqual(structured["case_id"], cid1)
        self.assertEqual(structured["email_sender"], "security@example.com")
        self.assertEqual(structured["risk_score"], 55)
        self.assertTrue(structured["correlated_iocs"])

    def test_vphishing_db_path_env_configuration(self):
        """Verify VPHISHING_DB_PATH overrides the default SQLite path and creates parent dirs."""
        prev_db = os.environ.get("VPHISHING_DB_PATH")
        prev_case_db = os.environ.get("VPHISHING_CASE_DB_PATH")
        prev_url = os.environ.get("DATABASE_URL")
        try:
            os.environ.pop("DATABASE_URL", None)
            os.environ.pop("VPHISHING_DB_PATH", None)
            os.environ.pop("VPHISHING_CASE_DB_PATH", None)
            self.assertEqual(resolve_db_path(), DEFAULT_DB_PATH)

            custom_db = Path(self.temp_dir.name) / "render_mount" / "var_data" / "vphishing_cases.db"
            os.environ["VPHISHING_DB_PATH"] = str(custom_db)
            self.assertEqual(resolve_db_path(), custom_db.resolve())

            cid = save_case(
                report=self.sample_report,
                safe_filename="render_env.eml",
                email_sha256="c" * 64,
                analyst="render-analyst",
                external_intel_enabled=False,
            )
            self.assertTrue(custom_db.exists())
            loaded = get_case(cid)
            assert loaded is not None
            self.assertEqual(loaded["analyst"], "render-analyst")
            self.assertEqual(len(list_cases()), 1)
        finally:
            if prev_db is None:
                os.environ.pop("VPHISHING_DB_PATH", None)
            else:
                os.environ["VPHISHING_DB_PATH"] = prev_db
            if prev_case_db is None:
                os.environ.pop("VPHISHING_CASE_DB_PATH", None)
            else:
                os.environ["VPHISHING_CASE_DB_PATH"] = prev_case_db
            if prev_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_url

    def test_production_environment_detection(self):
        """Verify RENDER and VPHISHING_ENV production flags."""
        prev_render = os.environ.get("RENDER")
        prev_env = os.environ.get("VPHISHING_ENV")
        try:
            os.environ.pop("RENDER", None)
            os.environ.pop("VPHISHING_ENV", None)
            self.assertFalse(is_production_environment())

            os.environ["RENDER"] = "true"
            self.assertTrue(is_production_environment())

            os.environ.pop("RENDER", None)
            os.environ["VPHISHING_ENV"] = "production"
            self.assertTrue(is_production_environment())
        finally:
            if prev_render is None:
                os.environ.pop("RENDER", None)
            else:
                os.environ["RENDER"] = prev_render
            if prev_env is None:
                os.environ.pop("VPHISHING_ENV", None)
            else:
                os.environ["VPHISHING_ENV"] = prev_env

    def test_legacy_v1_sqlite_safe_migration_preserves_existing_cases(self):
        """Verify legacy single-tenant SQLite DB migrates cleanly without losing cases or IOCs."""
        legacy_db = Path(self.temp_dir.name) / "legacy_v1.db"
        with closing(sqlite3.connect(legacy_db)) as conn:
            conn.execute(
                """
                CREATE TABLE cases (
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
                CREATE TABLE case_iocs (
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
            conn.execute(
                """
                INSERT INTO cases VALUES (
                    'CASE-LEGACY-001', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z',
                    'legacy-analyst', 'old.eml', ?, 'legacy@example.com',
                    65, 'HIGH', 'Suspicious', 'Preserved note', 0, '{"risk_assessment": {"risk_score": 65}}'
                )
                """,
                ("d" * 64,),
            )
            conn.execute(
                """
                INSERT INTO case_iocs (case_id, ioc_type, ioc_value, source)
                VALUES ('CASE-LEGACY-001', 'domains', 'legacy-phish.example', 'Legacy')
                """
            )
            conn.commit()

        init_case_db(legacy_db)

        migrated_case = get_case("CASE-LEGACY-001", db_path=legacy_db)
        self.assertIsNotNone(migrated_case)
        assert migrated_case is not None
        self.assertEqual(migrated_case["organization_id"], DEFAULT_LOCAL_ORG_ID)
        self.assertEqual(migrated_case["analyst_notes"], "Preserved note")

        migrated_iocs = list_all_iocs(case_id="CASE-LEGACY-001", db_path=legacy_db)
        self.assertEqual(len(migrated_iocs), 1)
        self.assertEqual(migrated_iocs[0]["ioc_value"], "legacy-phish.example")
        self.assertEqual(migrated_iocs[0]["organization_id"], DEFAULT_LOCAL_ORG_ID)

    def test_organization_user_membership_and_audit_logs(self):
        """Verify organization, user, RBAC membership, and scoped audit log persistence."""
        org_a = create_organization(
            name="Alpha Corp SOC",
            slug="alpha-corp",
            auth0_org_id="org_auth0_alpha",
            allow_external_intel=True,
            db_path=self.db_path,
        )
        org_b = create_organization(
            name="Beta Bank SOC",
            slug="beta-bank",
            auth0_org_id="org_auth0_beta",
            db_path=self.db_path,
        )
        self.assertEqual(
            (get_organization_by_auth0_id("org_auth0_alpha", self.db_path) or {}).get("id"),
            org_a["id"],
        )

        user = upsert_user(
            auth0_sub="auth0|analyst1",
            email="Analyst1@Alpha.example",
            display_name="Analyst One",
            is_platform_admin=False,
            db_path=self.db_path,
        )
        self.assertEqual(user["email"], "analyst1@alpha.example")
        # Re-upserting with admin flag must not silently elevate existing user
        reloaded_user = upsert_user(
            auth0_sub="auth0|analyst1",
            email="analyst1@alpha.example",
            display_name="Analyst One Updated",
            is_platform_admin=True,
            db_path=self.db_path,
        )
        self.assertEqual(reloaded_user["is_platform_admin"], 0)
        self.assertEqual((get_user_by_sub("auth0|analyst1", self.db_path) or {}).get("id"), user["id"])

        assign_membership(org_a["id"], user["id"], "analyst", db_path=self.db_path)
        self.assertEqual(get_user_org_role(user["id"], org_a["id"], self.db_path), "analyst")
        self.assertIsNone(get_user_org_role(user["id"], org_b["id"], self.db_path))

        memberships = list_user_memberships(user["id"], db_path=self.db_path)
        self.assertEqual([m["organization_id"] for m in memberships], [org_a["id"]])

        with self.assertRaises(ValueError):
            assign_membership(org_a["id"], user["id"], "platform_admin", db_path=self.db_path)

        record_audit_event(
            action="case_created",
            actor_email=user["email"],
            organization_id=org_a["id"],
            actor_user_id=user["id"],
            resource_type="case",
            resource_id="CASE-1",
            details={"risk_score": 40},
            db_path=self.db_path,
        )
        record_audit_event(
            action="case_created",
            actor_email="beta@beta.example",
            organization_id=org_b["id"],
            resource_type="case",
            resource_id="CASE-2",
            db_path=self.db_path,
        )
        alpha_logs = list_audit_logs(org_a["id"], db_path=self.db_path)
        self.assertEqual(len(alpha_logs), 1)
        self.assertEqual(alpha_logs[0]["resource_id"], "CASE-1")
        self.assertEqual(alpha_logs[0]["details"]["risk_score"], 40)

    def test_cross_organization_case_and_ioc_isolation(self):
        """Verify Org A cannot read, mutate, or correlate Org B cases or IOCs."""
        org_a = create_organization("Org Alpha", "org-alpha", db_path=self.db_path)["id"]
        org_b = create_organization("Org Beta", "org-beta", db_path=self.db_path)["id"]

        case_a = save_case(
            report=self.sample_report,
            safe_filename="alpha_phish.eml",
            email_sha256="1" * 64,
            analyst="alpha@example.com",
            external_intel_enabled=False,
            db_path=self.db_path,
            organization_id=org_a,
        )
        case_b = save_case(
            report=self.sample_report,
            safe_filename="beta_phish.eml",
            email_sha256="2" * 64,
            analyst="beta@example.com",
            external_intel_enabled=False,
            db_path=self.db_path,
            organization_id=org_b,
        )

        # Case listing and ID lookup are strictly scoped
        self.assertEqual([c["case_id"] for c in list_cases(db_path=self.db_path, organization_id=org_a)], [case_a])
        self.assertIsNone(get_case(case_b, db_path=self.db_path, organization_id=org_a))

        # Cross-tenant verdict update fails closed and leaves Case B unchanged
        updated = update_case_verdict(
            case_id=case_b,
            verdict="Malicious",
            analyst_notes="Tamper attempt",
            analyst="alpha@example.com",
            db_path=self.db_path,
            organization_id=org_a,
        )
        self.assertFalse(updated)
        case_b_rec = get_case(case_b, db_path=self.db_path, organization_id=org_b)
        assert case_b_rec is not None
        self.assertEqual(case_b_rec["verdict"], "Pending analyst review")

        # Shared IOC value in Org A & Org B must NOT correlate across tenant boundary
        iocs_a = list_all_iocs(db_path=self.db_path, organization_id=org_a)
        self.assertTrue(all(row["related_case_count"] == 1 for row in iocs_a))
        self.assertEqual(correlate_iocs(db_path=self.db_path, organization_id=org_a), [])

        # Automated score stays separate from verdict
        high_score_report = dict(self.sample_report)
        high_score_report["risk_assessment"] = {
            "risk_score": 95,
            "priority": "CRITICAL",
            "verdict": "Pending analyst review",
            "reasons": ["Multiple indicators"],
        }
        high_case_id = save_case(
            report=high_score_report,
            safe_filename="high.eml",
            email_sha256="3" * 64,
            analyst="alpha@example.com",
            external_intel_enabled=False,
            db_path=self.db_path,
            organization_id=org_a,
        )
        high_case = get_case(high_case_id, db_path=self.db_path, organization_id=org_a)
        assert high_case is not None
        self.assertEqual(high_case["risk_score"], 95)
        self.assertEqual(high_case["verdict"], "Pending analyst review")

    def test_postgres_dsn_normalization_and_tenant_enforcement(self):
        """Verify DATABASE_URL requires explicit organization_id and translates PostgreSQL DDL/SQL."""
        prev_url = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = "postgres://user:pass@localhost:5432/vphishing"
        try:
            self.assertEqual(
                resolve_database_url(),
                "postgresql://user:pass@localhost:5432/vphishing",
            )
            with self.assertRaisesRegex(ValueError, "organization_id is required"):
                list_cases()

            mock_conn = MagicMock()
            apply_postgres_migrations(mock_conn)
            ddl_calls = " ".join(str(c.args[0]) for c in mock_conn.execute.call_args_list)
            self.assertIn("CREATE TABLE IF NOT EXISTS organizations", ddl_calls)
            self.assertIn("FOREIGN KEY(organization_id, case_id)", ddl_calls)

            mock_cur = MagicMock()
            mock_cur.fetchall.return_value = []
            mock_conn.execute.return_value = mock_cur
            with patch("src.case_store._connect_postgres", return_value=mock_conn):
                rows = correlate_iocs(organization_id="org_pg_1")
            self.assertEqual(rows, [])
            last_sql = mock_conn.execute.call_args_list[-1].args[0]
            self.assertIn("STRING_AGG(DISTINCT ci.case_id, ',')", last_sql)
            self.assertIn("%s", last_sql)
            self.assertNotIn("?", last_sql)
        finally:
            clear_postgres_pool()
            if prev_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_url

    def test_postgres_connection_pool_reuse_and_single_query_rbac(self):
        """Verify PG pool reuses healthy connections, drops errored ones, and RBAC uses 1 query."""
        import src.case_store as cs
        from src.auth import AuthContext

        # 1. Single-query RBAC verification via _authorize_backend_operation
        org = create_organization("Pool Org", "pool-org", db_path=self.db_path)
        user = upsert_user("auth0|pool", "pool@example.com", "Pool User", db_path=self.db_path)
        assign_membership(org["id"], user["id"], "analyst", db_path=self.db_path)
        ctx = AuthContext(
            authenticated=True,
            auth_mode="oidc",
            user_id=user["id"],
            auth0_sub=user["auth0_sub"],
            email=user["email"],
            display_name=user["display_name"],
            is_platform_admin=False,
            organization_id=org["id"],
            organization_name=org["name"],
            organization_slug=org["slug"],
            allow_external_intel=False,
            role="analyst",
            memberships=({"organization_id": org["id"], "role": "analyst"},),
        )
        session_calls = 0
        orig_db_session = cs._db_session

        def counting_session(*args, **kwargs):
            nonlocal session_calls
            session_calls += 1
            return orig_db_session(*args, **kwargs)

        with patch("src.case_store._db_session", side_effect=counting_session):
            resolved_org = cs._authorize_backend_operation(
                ctx,
                "view_cases",
                target_organization_id=org["id"],
                db_path=self.db_path,
            )
        self.assertEqual(resolved_org, org["id"])
        self.assertEqual(session_calls, 1)

        # 2. PostgreSQL connection pooling lifecycle (healthy reuse + drop on error)
        prev_url = os.environ.get("DATABASE_URL")
        test_dsn = "postgresql://user:pass@localhost:5432/vphishing_pool_test"
        os.environ["DATABASE_URL"] = test_dsn
        try:
            clear_postgres_pool(test_dsn)
            conn1 = MagicMock(closed=False, broken=False)
            conn2 = MagicMock(closed=False, broken=False)

            with (
                patch("src.case_store._connect_postgres", side_effect=[conn1, conn2]) as mock_connect,
                patch(
                    "src.case_store._is_poolable_postgres_conn",
                    side_effect=lambda c: not getattr(c, "closed", False) and not getattr(c, "broken", False),
                ),
            ):
                with cs._db_session() as db:
                    db.execute("SELECT 1")
                # Healthy connection reused without opening a second connection
                with cs._db_session() as db:
                    db.execute("SELECT 2")
                self.assertEqual(mock_connect.call_count, 1)
                self.assertEqual(conn1.close.call_count, 0)

                # Errored session must close conn1 and not return it to the pool
                with self.assertRaises(RuntimeError):
                    with cs._db_session():
                        raise RuntimeError("boom")
                self.assertEqual(conn1.rollback.call_count, 1)
                self.assertEqual(conn1.close.call_count, 1)

                # Next session opens conn2 instead of reusing the failed connection
                with cs._db_session() as db:
                    db.execute("SELECT 3")
                self.assertEqual(mock_connect.call_count, 2)
        finally:
            clear_postgres_pool(test_dsn)
            if prev_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_url


if __name__ == "__main__":
    unittest.main(verbosity=2)
