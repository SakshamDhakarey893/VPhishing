"""Phase 5 comprehensive cross-tenant security, Auth0 claims, cache/log hygiene, and migration tests.

NOTE: Identity claims in OIDC/Auth0 tests are explicitly mocked; no live Auth0 or VirusTotal
credentials are required or contacted by this regression suite.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

from streamlit.testing.v1 import AppTest

from src.attachment_analyzer import analyze_attachment
from src.auth import resolve_oidc_auth_context, validate_oidc_claims
from src.case_store import (
    DEFAULT_LOCAL_ORG_ID,
    _db_session,
    add_organization_member,
    assign_membership,
    build_structured_report,
    correlate_iocs,
    create_organization,
    create_organization_as_platform_admin,
    get_case,
    get_logger,
    init_case_db,
    list_all_iocs,
    list_audit_logs,
    list_audit_logs_authorized,
    list_cases,
    list_organization_members,
    remove_organization_member,
    save_case,
    update_case_verdict,
    update_organization_member_role,
    update_organization_settings,
    upsert_user,
)
from src.email_triage import run_triage_authorized, submit_urlscan_authorized
from src.migrations import (
    POSTGRES_SCHEMA_STATEMENTS,
    SQLITE_SCHEMA_STATEMENTS,
    apply_sqlite_migrations,
    verify_postgres_connection_and_schema,
)
from src.permissions import AuthorizationError
from src.url_analyzer import analyze_url


class TestMultitenantSecurityRegression(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)
        self.db_path = self.tmp_path / "sec_reg.db"
        init_case_db(self.db_path)

        self.org_a = create_organization(
            "Organization A",
            "org-a",
            auth0_org_id="org_auth0_a",
            allow_external_intel=False,
            db_path=self.db_path,
        )
        self.org_b = create_organization(
            "Organization B",
            "org-b",
            auth0_org_id="org_auth0_b",
            allow_external_intel=True,
            db_path=self.db_path,
        )

        self.u_a_admin = upsert_user("auth0|a_admin", "a.admin@org-a.example", "OrgA Admin", db_path=self.db_path)
        self.u_a_analyst = upsert_user("auth0|a_analyst", "a.analyst@org-a.example", "OrgA Analyst", db_path=self.db_path)
        self.u_a_viewer = upsert_user("auth0|a_viewer", "a.viewer@org-a.example", "OrgA Viewer", db_path=self.db_path)
        self.u_b_admin = upsert_user("auth0|b_admin", "b.admin@org-b.example", "OrgB Admin", db_path=self.db_path)
        self.u_b_analyst = upsert_user("auth0|b_analyst", "b.analyst@org-b.example", "OrgB Analyst", db_path=self.db_path)
        self.u_plat = upsert_user("auth0|plat_only", "plat@platform.example", "Platform Admin", is_platform_admin=True, db_path=self.db_path)
        self.u_inactive = upsert_user("auth0|inactive", "inactive@org-a.example", "Inactive User", db_path=self.db_path)

        assign_membership(self.org_a["id"], self.u_a_admin["id"], "organization_admin", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_a_analyst["id"], "analyst", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_a_viewer["id"], "viewer", db_path=self.db_path)
        assign_membership(self.org_b["id"], self.u_b_admin["id"], "organization_admin", db_path=self.db_path)
        assign_membership(self.org_b["id"], self.u_b_analyst["id"], "analyst", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_inactive["id"], "analyst", db_path=self.db_path)

        with _db_session(self.db_path) as db:
            db.execute("UPDATE users SET is_active = 0 WHERE id = ?", (self.u_inactive["id"],))

        self.report_a = {
            "header_analysis": {"sender": "alert@org-a-sender.example"},
            "risk_assessment": {"risk_score": 45, "priority": "MEDIUM", "verdict": "Pending analyst review", "reasons": ["SPF fail"]},
            "ioc_results": {
                "urls": ["https://shared-phish.example/auth"],
                "domains": ["shared-phish.example"],
                "email_addresses": ["alert@org-a-sender.example"],
                "ip_addresses": ["198.51.100.10"],
                "sha256_hashes": ["f" * 64],
            },
        }
        self.report_b = {
            "header_analysis": {"sender": "ceo@secret-org-b.example"},
            "risk_assessment": {"risk_score": 85, "priority": "CRITICAL", "verdict": "Pending analyst review", "reasons": ["Exe attachment"]},
            "ioc_results": {
                "urls": ["https://shared-phish.example/auth", "https://org-b-confidential.example/pay"],
                "domains": ["shared-phish.example", "org-b-confidential.example"],
                "email_addresses": ["ceo@secret-org-b.example"],
                "ip_addresses": ["203.0.113.88"],
                "sha256_hashes": ["f" * 64],
            },
        }

    def tearDown(self) -> None:
        logger = logging.getLogger("vphishing")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def _ctx(self, user: dict, org_id: str | None = None):
        claims = {
            "is_logged_in": True,
            "sub": user["auth0_sub"],
            "email": user["email"],
            "email_verified": True,
            "exp": int(time.time()) + 3600,
            "name": user["display_name"],
        }
        ctx, err = resolve_oidc_auth_context(claims, requested_organization_id=org_id, db_path=self.db_path)
        self.assertEqual(err, "")
        assert ctx is not None
        return ctx

    def test_cross_tenant_idor_matrix_all_vectors_denied(self) -> None:
        """Org A admin/analyst cannot read, mutate, correlate, or admin any Org B resource."""
        ctx_a_admin = self._ctx(self.u_a_admin)
        ctx_a_analyst = self._ctx(self.u_a_analyst)
        ctx_b_analyst = self._ctx(self.u_b_analyst)

        case_a = save_case(self.report_a, "a.eml", "1" * 64, ctx_a_analyst.email, False, db_path=self.db_path, auth_context=ctx_a_analyst)
        case_b = save_case(self.report_b, "b_secret.eml", "2" * 64, ctx_b_analyst.email, False, db_path=self.db_path, auth_context=ctx_b_analyst)
        case_b_rec = get_case(case_b, db_path=self.db_path, auth_context=ctx_b_analyst)
        assert case_b_rec is not None

        # 1. Guessed Case ID without target org returns None (no existence or content leakage)
        self.assertIsNone(get_case(case_b, db_path=self.db_path, auth_context=ctx_a_admin))
        # Explicit cross-org target raises AuthorizationError and mentions no Org B data
        with self.assertRaises(AuthorizationError) as ctx_err:
            get_case(case_b, db_path=self.db_path, organization_id=self.org_b["id"], auth_context=ctx_a_admin)
        self.assertNotIn("secret-org-b", str(ctx_err.exception))
        self.assertNotIn("b_secret.eml", str(ctx_err.exception))

        # 2. Modify Org B verdict: rejected or returns False (zero rows altered)
        self.assertFalse(
            update_case_verdict(case_b, "Benign", "IDOR attempt", ctx_a_analyst.email, db_path=self.db_path, auth_context=ctx_a_analyst)
        )
        with self.assertRaises(AuthorizationError):
            update_case_verdict(
                case_b, "Benign", "Forced org", ctx_a_analyst.email,
                db_path=self.db_path, organization_id=self.org_b["id"], auth_context=ctx_a_analyst,
            )
        reloaded_b = get_case(case_b, db_path=self.db_path, auth_context=ctx_b_analyst)
        assert reloaded_b is not None
        self.assertEqual(reloaded_b["verdict"], "Pending analyst review")

        # 3 & 4. IOC isolation and cross-org correlation isolation (shared URL in Org A & Org B)
        iocs_a = list_all_iocs(db_path=self.db_path, auth_context=ctx_a_analyst)
        self.assertFalse(any("org-b-confidential" in r["ioc_value"] for r in iocs_a))
        self.assertTrue(all(r["related_case_count"] == 1 for r in iocs_a))
        self.assertEqual(correlate_iocs(db_path=self.db_path, auth_context=ctx_a_analyst), [])
        with self.assertRaises(AuthorizationError):
            list_all_iocs(db_path=self.db_path, organization_id=self.org_b["id"], auth_context=ctx_a_admin)
        with self.assertRaises(AuthorizationError):
            correlate_iocs(db_path=self.db_path, organization_id=self.org_b["id"], auth_context=ctx_a_admin)

        # 5. Export Org B report denied
        with self.assertRaises(AuthorizationError):
            build_structured_report(case_b_rec, db_path=self.db_path, auth_context=ctx_a_admin)

        # 6, 7, 8. Org B audit logs, membership info, and settings inaccessible from Org A
        logs_a = list_audit_logs_authorized(ctx_a_admin, db_path=self.db_path)
        self.assertTrue(all(row["organization_id"] == self.org_a["id"] for row in logs_a))
        members_a = list_organization_members(ctx_a_admin, db_path=self.db_path)
        self.assertFalse(any(m["email"] == self.u_b_admin["email"] for m in members_a))

        # Org A admin changing settings ONLY touches Org A, never Org B
        update_organization_settings(ctx_a_admin, allow_external_intel=True, db_path=self.db_path)
        b_after = list_organization_members(self._ctx(self.u_b_admin), db_path=self.db_path)
        self.assertEqual(len(b_after), 2)
        self.assertEqual(len(list_cases(db_path=self.db_path, auth_context=ctx_a_admin)), 1)
        self.assertEqual(list_cases(db_path=self.db_path, auth_context=ctx_a_admin)[0]["case_id"], case_a)

    def test_rbac_bypass_and_production_missing_auth_denials(self) -> None:
        """Verify backend enforces RBAC, inactive user lockout, platform_admin tenant boundaries, and prod auth."""
        ctx_viewer = self._ctx(self.u_a_viewer)
        ctx_analyst = self._ctx(self.u_a_analyst)
        ctx_a_admin = self._ctx(self.u_a_admin)
        ctx_b_admin = self._ctx(self.u_b_admin)

        # platform_admin with NO Org B membership cannot access Org B tenant cases
        from src.auth import AuthContext
        plat_ctx_unscoped_b = AuthContext(
            authenticated=True,
            auth_mode="oidc",
            user_id=self.u_plat["id"],
            auth0_sub=self.u_plat["auth0_sub"],
            email=self.u_plat["email"],
            display_name=self.u_plat["display_name"],
            is_platform_admin=True,
            organization_id=self.org_b["id"],
            organization_name=self.org_b["name"],
            organization_slug=self.org_b["slug"],
            allow_external_intel=False,
            role="platform_admin",
            memberships=(),
        )
        # Platform org creation works for platform_admin, but tenant case read in unjoined Org B fails closed
        created = create_organization_as_platform_admin(plat_ctx_unscoped_b, "Delta SOC", "delta-soc", db_path=self.db_path)
        self.assertEqual(created["slug"], "delta-soc")
        with self.assertRaises(AuthorizationError):
            list_cases(db_path=self.db_path, auth_context=plat_ctx_unscoped_b)

        # Inactive user stale AuthContext rejected
        stale_inactive_ctx = AuthContext(
            authenticated=True,
            auth_mode="oidc",
            user_id=self.u_inactive["id"],
            auth0_sub=self.u_inactive["auth0_sub"],
            email=self.u_inactive["email"],
            display_name="Inactive",
            is_platform_admin=False,
            organization_id=self.org_a["id"],
            organization_name=self.org_a["name"],
            organization_slug=self.org_a["slug"],
            allow_external_intel=False,
            role="analyst",
            memberships=(),
        )
        with self.assertRaises(AuthorizationError):
            list_cases(db_path=self.db_path, auth_context=stale_inactive_ctx)

        # Removed analyst stale context rejected
        stale_analyst = self._ctx(self.u_a_analyst)
        remove_organization_member(ctx_a_admin, self.u_a_analyst["id"], db_path=self.db_path)
        with self.assertRaises(AuthorizationError):
            save_case(self.report_a, "x.eml", "9" * 64, "a", False, db_path=self.db_path, auth_context=stale_analyst)

        # Viewer cannot write; analyst cannot manage memberships; org_admin cannot assign platform_admin
        with self.assertRaises(AuthorizationError):
            save_case(self.report_a, "v.eml", "8" * 64, "v", False, db_path=self.db_path, auth_context=ctx_viewer)
        with self.assertRaises(AuthorizationError):
            add_organization_member(ctx_analyst, self.u_a_viewer["email"], "analyst", db_path=self.db_path)
        with self.assertRaises(ValueError):
            update_organization_member_role(ctx_b_admin, self.u_b_analyst["id"], "platform_admin", db_path=self.db_path)

        # Direct repository calls WITHOUT auth_context must fail closed in production
        prev_env = os.environ.get("VPHISHING_ENV")
        os.environ["VPHISHING_ENV"] = "production"
        try:
            for fn in (
                lambda: list_cases(db_path=self.db_path, organization_id=self.org_b["id"]),
                lambda: get_case("CASE-X", db_path=self.db_path, organization_id=self.org_b["id"]),
                lambda: list_all_iocs(db_path=self.db_path, organization_id=self.org_b["id"]),
                lambda: correlate_iocs(db_path=self.db_path, organization_id=self.org_b["id"]),
                lambda: list_audit_logs(self.org_b["id"], db_path=self.db_path),
            ):
                with self.assertRaises(AuthorizationError):
                    fn()
        finally:
            if prev_env is None:
                os.environ.pop("VPHISHING_ENV", None)
            else:
                os.environ["VPHISHING_ENV"] = prev_env

    def test_auth0_claims_and_identity_edge_cases_mocked(self) -> None:
        """[Mocked Claims] Verify malformed, unverified, expired, NaN exp, conflicting sub/org fail closed."""
        now = 1_750_000_000
        secrets_cfg = {
            "client_id": "auth0-client-123",
            "client_secret": "real-secret",
            "cookie_secret": "real-cookie-secret-long",
            "redirect_uri": "https://vphishing.onrender.com/oauth2callback",
            "server_metadata_url": "https://my-soc.us.auth0.com/.well-known/openid-configuration",
        }
        base_claims = {
            "is_logged_in": True,
            "sub": "auth0|valid",
            "email": "user@example.com",
            "email_verified": True,
            "exp": now + 600,
            "iss": "https://my-soc.us.auth0.com/",
            "aud": "auth0-client-123",
        }

        self.assertTrue(validate_oidc_claims(base_claims, now_ts=now, auth_secrets=secrets_cfg)[0])
        self.assertFalse(validate_oidc_claims("malformed-not-dict", now_ts=now)[0])  # type: ignore[arg-type]
        self.assertFalse(validate_oidc_claims({**base_claims, "sub": None}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "sub": "   "}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "email": ""}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "email_verified": False}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "exp": now - 1}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({k: v for k, v in base_claims.items() if k != "exp"}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "exp": "nan"}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "exp": float("inf")}, now_ts=now)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "iss": "https://evil.auth0.com/"}, now_ts=now, auth_secrets=secrets_cfg)[0])
        self.assertFalse(validate_oidc_claims({**base_claims, "aud": "other-client"}, now_ts=now, auth_secrets=secrets_cfg)[0])

        # Inactive DB user denied
        ctx_inact, err_inact = resolve_oidc_auth_context(
            {**base_claims, "sub": self.u_inactive["auth0_sub"], "email": self.u_inactive["email"], "exp": int(time.time()) + 300},
            db_path=self.db_path,
        )
        self.assertIsNone(ctx_inact)
        self.assertIn("disabled", err_inact)

        # Unknown Auth0 subject with no membership fails closed
        ctx_unk, err_unk = resolve_oidc_auth_context(
            {**base_claims, "sub": "auth0|unknown999", "email": "unknown@no-org.example", "exp": int(time.time()) + 300},
            db_path=self.db_path,
        )
        self.assertIsNone(ctx_unk)
        self.assertIn("membership", err_unk)

        # Email bound to existing sub cannot be claimed by another auth0_sub (fails closed cleanly)
        ctx_hijack, err_hijack = resolve_oidc_auth_context(
            {**base_claims, "sub": "auth0|attacker_new_sub", "email": self.u_a_admin["email"], "exp": int(time.time()) + 300},
            db_path=self.db_path,
        )
        self.assertIsNone(ctx_hijack)
        self.assertIn("different Auth0 identity", err_hijack)

        # Conflicting Auth0 org_id claim vs requested_organization_id fails closed
        assign_membership(self.org_b["id"], self.u_a_analyst["id"], "viewer", db_path=self.db_path)
        ctx_conflict, err_conflict = resolve_oidc_auth_context(
            {
                **base_claims,
                "sub": self.u_a_analyst["auth0_sub"],
                "email": self.u_a_analyst["email"],
                "org_id": "org_auth0_a",
                "exp": int(time.time()) + 300,
            },
            requested_organization_id=self.org_b["id"],
            db_path=self.db_path,
        )
        self.assertIsNone(ctx_conflict)
        self.assertIn("conflicts", err_conflict)

        # Multiple memberships resolve cleanly when requested org IS authorized
        ctx_multi, err_multi = resolve_oidc_auth_context(
            {**base_claims, "sub": self.u_a_analyst["auth0_sub"], "email": self.u_a_analyst["email"], "exp": int(time.time()) + 300},
            requested_organization_id=self.org_b["id"],
            db_path=self.db_path,
        )
        self.assertEqual(err_multi, "")
        assert ctx_multi is not None
        self.assertEqual(ctx_multi.organization_id, self.org_b["id"])
        self.assertEqual(ctx_multi.role, "viewer")

    def test_streamlit_session_logout_and_demotion_cache_isolation(self) -> None:
        """Verify cache isolation across roles/orgs, logout state clearing, and demotion freshness."""
        app_path = Path(__file__).resolve().parent.parent / "app.py"
        ctx_a_admin = self._ctx(self.u_a_admin)
        ctx_b_admin = self._ctx(self.u_b_admin)
        save_case(self.report_a, "alpha_vis.eml", "1" * 64, ctx_a_admin.email, False, db_path=self.db_path, auth_context=ctx_a_admin)
        save_case(self.report_b, "beta_hidden.eml", "2" * 64, ctx_b_admin.email, False, db_path=self.db_path, auth_context=ctx_b_admin)

        prev_db = os.environ.get("VPHISHING_DB_PATH")
        prev_log = os.environ.get("VPHISHING_LOG_PATH")
        prev_env = os.environ.get("VPHISHING_ENV")
        prev_url = os.environ.pop("DATABASE_URL", None)
        log_file = self.tmp_path / "sec_app.log"
        os.environ["VPHISHING_DB_PATH"] = str(self.db_path)
        os.environ["VPHISHING_LOG_PATH"] = str(log_file)
        os.environ["VPHISHING_ENV"] = "production"

        real_find_spec = importlib.util.find_spec
        fake_secrets = {
            "client_id": "cid",
            "client_secret": "csecret",
            "cookie_secret": "super-secret-cookie-key",
            "redirect_uri": "https://vphishing.onrender.com/oauth2callback",
            "server_metadata_url": "https://my-soc.us.auth0.com/.well-known/openid-configuration",
        }

        def fake_find_spec(name, *args, **kwargs):
            return MagicMock() if name == "authlib" else real_find_spec(name, *args, **kwargs)

        try:
            future_exp = int(time.time()) + 3600
            with (
                patch("importlib.util.find_spec", side_effect=fake_find_spec),
                patch("streamlit.runtime.secrets.Secrets.get", return_value=fake_secrets),
                patch("src.case_store.is_postgres_required", return_value=False),
            ):
                # Analyst in Org A cannot see Admin tabs or Org B cases
                at_an = AppTest.from_file(app_path, default_timeout=10)
                at_an.user = {
                    "is_logged_in": True,
                    "sub": self.u_a_analyst["auth0_sub"],
                    "email": self.u_a_analyst["email"],
                    "email_verified": True,
                    "exp": future_exp,
                    "name": "Analyst A",
                }
                at_an.run()
                self.assertFalse(at_an.exception)
                an_nav = [opt.split("  ", 1)[-1] for opt in at_an.sidebar.radio(key="nav_page").options]
                self.assertNotIn("Organization Admin", an_nav)
                self.assertNotIn("Audit Logs", an_nav)
                self.assertTrue(any("alpha_vis.eml" in opt for opt in at_an.selectbox(key="selected_case_id").options))
                self.assertFalse(any("beta_hidden.eml" in opt for opt in at_an.selectbox(key="selected_case_id").options))

                # Demote analyst -> viewer; same user next rerun sees read-only verdict panel (no stale write access)
                update_organization_member_role(ctx_a_admin, self.u_a_analyst["id"], "viewer", db_path=self.db_path)
                at_an.run()
                self.assertFalse(at_an.exception)
                demoted_nav = [opt.split("  ", 1)[-1] for opt in at_an.sidebar.radio(key="nav_page").options]
                self.assertNotIn("Email Investigation", demoted_nav)
                self.assertTrue(any("Read-only access" in i.value for i in at_an.info))

                # When unauthenticated (logged-out state), tenant session keys are cleared
                at_an.user = {"is_logged_in": False}
                at_an.run()
                self.assertNotIn("active_organization_id", at_an.session_state)
                self.assertNotIn("selected_case_id", at_an.session_state)
        finally:
            for key, prev in (("VPHISHING_DB_PATH", prev_db), ("VPHISHING_LOG_PATH", prev_log), ("VPHISHING_ENV", prev_env), ("DATABASE_URL", prev_url)):
                if prev is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = prev

    def test_external_intel_secret_hygiene_in_logs_and_audit(self) -> None:
        """Verify blocked lookups make zero HTTP calls and logs/audit_logs never expose secrets or bodies."""
        ctx_a = self._ctx(self.u_a_analyst)
        ctx_b = self._ctx(self.u_b_analyst)
        log_file = self.tmp_path / "hygiene.log"
        logger = get_logger(log_path=log_file)

        eml = self.tmp_path / "secret_body.eml"
        eml.write_text(
            "From: phish@example.com\nTo: target@example.com\nSubject: Secret Body Check\n\n"
            "CONFIDENTIAL_EMAIL_BODY_TOKEN_999 https://evil.example/login\n",
            encoding="utf-8",
        )

        with (
            patch.dict(os.environ, {"VT_API_KEY": "VT_SUPER_SECRET_123", "URLSCAN_API_KEY": "US_SUPER_SECRET_456"}),
            patch("src.url_analyzer.requests.get") as mock_get,
            patch("src.url_analyzer.requests.post") as mock_post,
            patch("src.attachment_analyzer.requests.get") as mock_att_get,
        ):
            self.assertEqual(analyze_url("https://evil.example/login", use_apis=True, allow_external_intel=False)["virustotal"]["status"], "blocked_by_policy")
            self.assertEqual(analyze_attachment("a.pdf", b"%PDF-1.4", use_api=True, allow_external_intel=False)["virustotal"]["status"], "blocked_by_policy")

            report_a = run_triage_authorized(str(eml), auth_context=ctx_a, use_apis=True, db_path=self.db_path)
            save_case(report_a, "secret_body.eml", "a" * 64, ctx_a.email, False, db_path=self.db_path, auth_context=ctx_a)
            submit_urlscan_authorized("https://evil.example/login", auth_context=ctx_a, confirm_submit=True, db_path=self.db_path)
            logger.info("Checked case without leaking secrets")

            mock_get.assert_not_called()
            mock_post.assert_not_called()
            mock_att_get.assert_not_called()

        # Permitted Org B flow executes cleanly (requests mocked)
        mock_resp = MagicMock(status_code=404)
        with patch("src.url_analyzer.requests.get", return_value=mock_resp), patch(
            "src.attachment_analyzer.requests.get", return_value=mock_resp
        ):
            run_triage_authorized(str(eml), auth_context=ctx_b, use_apis=True, db_path=self.db_path)

        log_text = log_file.read_text(encoding="utf-8")
        audit_text = str(list_audit_logs(self.org_a["id"], db_path=self.db_path) + list_audit_logs(self.org_b["id"], db_path=self.db_path))
        for sensitive in ("VT_SUPER_SECRET_123", "US_SUPER_SECRET_456", "CONFIDENTIAL_EMAIL_BODY_TOKEN_999"):
            self.assertNotIn(sensitive, log_text)
            self.assertNotIn(sensitive, audit_text)

    def test_migration_atomicity_idempotency_and_schema_consistency(self) -> None:
        """Verify failed migrations roll back cleanly, re-runs are idempotent, and SQLite/PG tables align."""
        mig_db = self.tmp_path / "mig_atomic.db"
        with closing(sqlite3.connect(mig_db)) as conn:
            conn.row_factory = sqlite3.Row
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
                    ioc_value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO cases VALUES ('CASE-KEEP-1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','a','f.eml',?,'s',10,'LOW','Benign','',0,'{}')",
                ("0" * 64,),
            )
            conn.execute("INSERT INTO case_iocs (case_id, ioc_type, ioc_value) VALUES ('CASE-KEEP-1','domains','keep.example')")
            conn.commit()

            # Inject failure mid-migration and assert full transactional rollback
            with patch("src.migrations._sqlite_columns", side_effect=RuntimeError("Simulated mid-migration failure")):
                with self.assertRaises(RuntimeError):
                    apply_sqlite_migrations(conn)

            # Table should NOT have partial organization_id column or schema_migrations table
            tables_after_fail = {
                r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            cols_after_fail = {r["name"] for r in conn.execute("PRAGMA table_info(cases)").fetchall()}
            self.assertNotIn("schema_migrations", tables_after_fail)
            self.assertNotIn("organization_id", cols_after_fail)

            # Successful migration preserves rows, re-run stays idempotent without duplicates
            apply_sqlite_migrations(conn)
            apply_sqlite_migrations(conn)
            conn.commit()

        kept_case = get_case("CASE-KEEP-1", db_path=mig_db)
        self.assertIsNotNone(kept_case)
        assert kept_case is not None
        self.assertEqual(kept_case["organization_id"], DEFAULT_LOCAL_ORG_ID)
        self.assertEqual(len(list_all_iocs(case_id="CASE-KEEP-1", db_path=mig_db)), 1)

        # Schema parity: every core table defined in SQLite also exists in PostgreSQL DDL
        sqlite_ddl = " ".join(SQLITE_SCHEMA_STATEMENTS)
        pg_ddl = " ".join(POSTGRES_SCHEMA_STATEMENTS)
        for tbl in ("schema_migrations", "organizations", "users", "memberships", "cases", "case_iocs", "audit_logs"):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", sqlite_ddl)
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", pg_ddl)

        # Readiness error sanitization: bad/missing DATABASE_URL never leaks credentials
        secret_dsn = "postgresql://pguser:SuperSecretPass999@db.example.com:5432/vphishing"
        mock_pg = MagicMock()
        mock_pg.connect.side_effect = RuntimeError(f"auth failed for {secret_dsn}")
        with patch.dict("sys.modules", {"psycopg": mock_pg}):
            ok_pg, msg_pg = verify_postgres_connection_and_schema(secret_dsn)
        self.assertFalse(ok_pg)
        self.assertNotIn("SuperSecretPass999", msg_pg)
        self.assertNotIn("pguser", msg_pg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
