"""Optional real PostgreSQL integration tests (executed ONLY when TEST_DATABASE_URL is set)."""

from __future__ import annotations

import os
import unittest

from src.auth import resolve_oidc_auth_context
from src.case_store import (
    assign_membership,
    correlate_iocs,
    create_organization,
    get_case,
    init_case_db,
    list_audit_logs_authorized,
    list_cases,
    save_case,
    upsert_user,
)
from src.migrations import normalize_postgres_dsn

TEST_DATABASE_URL = (os.getenv("TEST_DATABASE_URL") or "").strip()


@unittest.skipUnless(
    bool(TEST_DATABASE_URL),
    "TEST_DATABASE_URL not configured; skipping live PostgreSQL integration tests.",
)
class TestPostgresIntegration(unittest.TestCase):
    """Runs against a dedicated test PostgreSQL instance specified by TEST_DATABASE_URL."""

    def setUp(self) -> None:
        self._prev_db_url = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = normalize_postgres_dsn(TEST_DATABASE_URL)

        import psycopg

        self.psycopg = psycopg
        init_case_db(allow_production_postgres_ddl=True)

    def tearDown(self) -> None:
        if self._prev_db_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = self._prev_db_url

    def test_postgres_migrations_isolation_fk_and_rollback(self) -> None:
        # Duplicate migration safety
        init_case_db()

        suffix = os.urandom(4).hex()
        org_a = create_organization(f"PG Org A {suffix}", f"pg-a-{suffix}")
        org_b = create_organization(f"PG Org B {suffix}", f"pg-b-{suffix}")
        usr_a = upsert_user(f"auth0|pga_{suffix}", f"a_{suffix}@pg.example", "PG A")
        usr_b = upsert_user(f"auth0|pgb_{suffix}", f"b_{suffix}@pg.example", "PG B")
        assign_membership(org_a["id"], usr_a["id"], "organization_admin")
        assign_membership(org_b["id"], usr_b["id"], "organization_admin")

        ctx_a, err_a = resolve_oidc_auth_context(
            {"is_logged_in": True, "sub": usr_a["auth0_sub"], "email": usr_a["email"], "email_verified": True, "exp": 9999999999}
        )
        ctx_b, err_b = resolve_oidc_auth_context(
            {"is_logged_in": True, "sub": usr_b["auth0_sub"], "email": usr_b["email"], "email_verified": True, "exp": 9999999999}
        )
        self.assertEqual(err_a, "")
        self.assertEqual(err_b, "")
        assert ctx_a is not None and ctx_b is not None

        sample = {
            "header_analysis": {"sender": "phish@pg-test.example"},
            "risk_assessment": {"risk_score": 50, "priority": "HIGH", "verdict": "Pending analyst review", "reasons": ["Test"]},
            "ioc_results": {"urls": ["https://pg-shared.example/1"], "domains": ["pg-shared.example"], "email_addresses": [], "ip_addresses": [], "sha256_hashes": []},
        }
        cid_a = save_case(sample, "pg_a.eml", "a" * 64, ctx_a.email, False, auth_context=ctx_a)
        cid_b = save_case(sample, "pg_b.eml", "b" * 64, ctx_b.email, False, auth_context=ctx_b)

        self.assertIsNotNone(get_case(cid_a, auth_context=ctx_a))
        self.assertIsNone(get_case(cid_b, auth_context=ctx_a))
        self.assertEqual(correlate_iocs(auth_context=ctx_a), [])
        self.assertTrue(any(c["case_id"] == cid_a for c in list_cases(auth_context=ctx_a)))
        self.assertGreaterEqual(len(list_audit_logs_authorized(ctx_a)), 1)

        # Composite foreign key constraint & transaction rollback verification
        dsn = normalize_postgres_dsn(TEST_DATABASE_URL)
        with self.psycopg.connect(dsn) as conn:
            with self.assertRaises(Exception):
                conn.execute(
                    "INSERT INTO case_iocs (organization_id, case_id, ioc_type, ioc_value) VALUES (%s, %s, 'domains', 'bad-fk.example')",
                    (org_a["id"], cid_b),
                )
            conn.rollback()


if __name__ == "__main__":
    unittest.main(verbosity=2)
