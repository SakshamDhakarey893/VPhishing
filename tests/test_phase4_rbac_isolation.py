"""Phase 4 security tests: RBAC, tenant isolation, external-intel policy, audit logs, cache/session isolation, and CLI guardrails."""

from __future__ import annotations

import importlib.util
import logging
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from streamlit.testing.v1 import AppTest

import main as cli_main
from src.attachment_analyzer import analyze_attachment
from src.auth import resolve_oidc_auth_context
from src.case_store import (
    DEFAULT_LOCAL_ORG_ID,
    add_organization_member,
    assign_membership,
    build_structured_report,
    correlate_iocs,
    create_organization,
    create_organization_as_platform_admin,
    get_case,
    get_org_analyst_activity,
    get_platform_organizations_overview,
    init_case_db,
    list_all_iocs,
    list_audit_logs,
    list_audit_logs_authorized,
    list_cases,
    list_organization_members,
    list_unassigned_users_as_platform_admin,
    remove_organization_member,
    save_case,
    update_case_verdict,
    update_organization_as_platform_admin,
    update_organization_member_role,
    update_organization_settings,
    upsert_user,
)
from src.email_triage import run_triage_authorized, submit_urlscan_authorized
from src.permissions import AuthorizationError, has_permission
from src.url_analyzer import analyze_url, submit_urlscan


class TestPhase4RbacAndTenantIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)
        self.db_path = self.tmp_path / "phase4_test.db"
        init_case_db(self.db_path)

        self.org_a = create_organization(
            "Org Alpha",
            "org-alpha",
            allow_external_intel=False,
            db_path=self.db_path,
        )
        self.org_b = create_organization(
            "Org Beta",
            "org-beta",
            allow_external_intel=True,
            db_path=self.db_path,
        )

        self.u_plat = upsert_user(
            "auth0|plat", "plat@example.com", "Platform Op", is_platform_admin=True, db_path=self.db_path
        )
        self.u_admin_a = upsert_user(
            "auth0|admin_a", "admin.a@alpha.example", "Admin A", db_path=self.db_path
        )
        self.u_analyst_a = upsert_user(
            "auth0|analyst_a", "analyst.a@alpha.example", "Analyst A", db_path=self.db_path
        )
        self.u_viewer_a = upsert_user(
            "auth0|viewer_a", "viewer.a@alpha.example", "Viewer A", db_path=self.db_path
        )
        self.u_admin_b = upsert_user(
            "auth0|admin_b", "admin.b@beta.example", "Admin B", db_path=self.db_path
        )
        self.u_multi = upsert_user(
            "auth0|multi", "multi@soc.example", "Multi Org Analyst", db_path=self.db_path
        )

        assign_membership(self.org_a["id"], self.u_plat["id"], "organization_admin", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_admin_a["id"], "organization_admin", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_analyst_a["id"], "analyst", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_viewer_a["id"], "viewer", db_path=self.db_path)
        assign_membership(self.org_b["id"], self.u_admin_b["id"], "organization_admin", db_path=self.db_path)
        assign_membership(self.org_a["id"], self.u_multi["id"], "analyst", db_path=self.db_path)
        assign_membership(self.org_b["id"], self.u_multi["id"], "organization_admin", db_path=self.db_path)

        self.sample_report = {
            "header_analysis": {"sender": "phish@bad.example"},
            "risk_assessment": {
                "risk_score": 60,
                "priority": "HIGH",
                "verdict": "Pending analyst review",
                "reasons": ["SPF failure"],
            },
            "ioc_results": {
                "urls": ["https://bad.example/login"],
                "domains": ["bad.example"],
                "email_addresses": ["phish@bad.example"],
                "ip_addresses": [],
                "sha256_hashes": [],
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
        ctx, err = resolve_oidc_auth_context(
            claims,
            requested_organization_id=org_id,
            db_path=self.db_path,
        )
        self.assertEqual(err, "")
        assert ctx is not None
        return ctx

    def test_all_four_roles_and_permissions(self) -> None:
        self.assertTrue(has_permission("platform_admin", "manage_organizations"))
        self.assertTrue(has_permission("platform_admin", "manage_platform_settings"))
        self.assertFalse(has_permission("organization_admin", "manage_organizations"))
        self.assertTrue(has_permission("organization_admin", "manage_members"))
        self.assertTrue(has_permission("organization_admin", "manage_org_settings"))
        self.assertTrue(has_permission("organization_admin", "view_audit_logs"))
        self.assertTrue(has_permission("analyst", "investigate_email"))
        self.assertTrue(has_permission("analyst", "update_verdict"))
        self.assertFalse(has_permission("analyst", "view_audit_logs"))
        self.assertFalse(has_permission("analyst", "manage_members"))
        self.assertTrue(has_permission("viewer", "view_cases"))
        self.assertTrue(has_permission("viewer", "view_iocs"))
        self.assertTrue(has_permission("viewer", "export_reports"))
        self.assertFalse(has_permission("viewer", "investigate_email"))
        self.assertFalse(has_permission("viewer", "update_verdict"))
        self.assertFalse(has_permission("viewer", "run_external_intel"))

    def test_viewer_write_operations_denied_and_audited(self) -> None:
        ctx_analyst = self._ctx(self.u_analyst_a, self.org_a["id"])
        ctx_viewer = self._ctx(self.u_viewer_a, self.org_a["id"])

        case_id = save_case(
            report=self.sample_report,
            safe_filename="sample.eml",
            email_sha256="a" * 64,
            analyst=ctx_analyst.email,
            external_intel_enabled=False,
            db_path=self.db_path,
            auth_context=ctx_analyst,
        )

        with self.assertRaises(AuthorizationError):
            save_case(
                report=self.sample_report,
                safe_filename="blocked.eml",
                email_sha256="b" * 64,
                analyst=ctx_viewer.email,
                external_intel_enabled=False,
                db_path=self.db_path,
                auth_context=ctx_viewer,
            )

        with self.assertRaises(AuthorizationError):
            update_case_verdict(
                case_id=case_id,
                verdict="Malicious",
                analyst_notes="Viewer attempt",
                analyst=ctx_viewer.email,
                db_path=self.db_path,
                auth_context=ctx_viewer,
            )

        with self.assertRaises(AuthorizationError):
            run_triage_authorized(
                "samples/phishing/test_email.eml",
                auth_context=ctx_viewer,
                use_apis=False,
                db_path=self.db_path,
            )

        with self.assertRaises(AuthorizationError):
            submit_urlscan_authorized(
                "https://bad.example/login",
                auth_context=ctx_viewer,
                confirm_submit=True,
                db_path=self.db_path,
            )

        with self.assertRaises(AuthorizationError):
            list_audit_logs_authorized(ctx_viewer, db_path=self.db_path)

        # Viewer CAN read cases and export structured reports
        self.assertEqual(len(list_cases(db_path=self.db_path, auth_context=ctx_viewer)), 1)
        case_rec = get_case(case_id, db_path=self.db_path, auth_context=ctx_viewer)
        assert case_rec is not None
        self.assertEqual(
            build_structured_report(case_rec, db_path=self.db_path, auth_context=ctx_viewer)["case_id"],
            case_id,
        )

        denials = [
            row
            for row in list_audit_logs(self.org_a["id"], db_path=self.db_path)
            if row["action"] == "unauthorized_access" and row["actor_email"] == ctx_viewer.email
        ]
        self.assertGreaterEqual(len(denials), 5)

    def test_analyst_and_org_admin_and_platform_admin_boundaries(self) -> None:
        ctx_analyst = self._ctx(self.u_analyst_a, self.org_a["id"])
        ctx_admin_a = self._ctx(self.u_admin_a, self.org_a["id"])
        ctx_admin_b = self._ctx(self.u_admin_b, self.org_b["id"])
        ctx_plat = self._ctx(self.u_plat, self.org_a["id"])

        case_id = save_case(
            report=self.sample_report,
            safe_filename="analyst.eml",
            email_sha256="c" * 64,
            analyst=ctx_analyst.email,
            external_intel_enabled=False,
            db_path=self.db_path,
            auth_context=ctx_analyst,
        )
        self.assertTrue(
            update_case_verdict(
                case_id=case_id,
                verdict="Suspicious",
                analyst_notes="Reviewed by analyst",
                analyst=ctx_analyst.email,
                db_path=self.db_path,
                auth_context=ctx_analyst,
            )
        )

        # Analyst cannot manage members, change settings, or view audit logs
        with self.assertRaises(AuthorizationError):
            add_organization_member(ctx_analyst, "outsider@example.com", "viewer", db_path=self.db_path)
        with self.assertRaises(AuthorizationError):
            update_organization_settings(ctx_analyst, allow_external_intel=True, db_path=self.db_path)
        with self.assertRaises(AuthorizationError):
            list_audit_logs_authorized(ctx_analyst, db_path=self.db_path)

        # Organization admin can manage members & settings inside Org A, NOT platform org creation
        new_user = upsert_user("auth0|new_u", "new.u@alpha.example", "New User", db_path=self.db_path)
        add_organization_member(ctx_admin_a, new_user["email"], "viewer", db_path=self.db_path)
        update_organization_member_role(ctx_admin_a, new_user["id"], "analyst", db_path=self.db_path)
        with self.assertRaises(ValueError):
            update_organization_member_role(ctx_admin_a, new_user["id"], "platform_admin", db_path=self.db_path)
        self.assertTrue(remove_organization_member(ctx_admin_a, new_user["id"], db_path=self.db_path))

        # Cannot remove last organization_admin in an org (remove u_multi from Org B first, leaving only u_admin_b)
        remove_organization_member(ctx_admin_b, self.u_multi["id"], db_path=self.db_path)
        with self.assertRaisesRegex(ValueError, "last active organization administrator"):
            remove_organization_member(ctx_admin_b, self.u_admin_b["id"], db_path=self.db_path)

        # Org admin CANNOT create organizations (platform_admin only)
        with self.assertRaises(AuthorizationError):
            create_organization_as_platform_admin(
                ctx_admin_a, "Rogue Org", "rogue-org", db_path=self.db_path
            )

        # Platform admin CAN create a tenant organization
        created_org = create_organization_as_platform_admin(
            ctx_plat, "Gamma SOC", "gamma-soc", db_path=self.db_path
        )
        self.assertEqual(created_org["slug"], "gamma-soc")

        # Audit logs remain strictly isolated per org
        logs_a = list_audit_logs_authorized(ctx_admin_a, db_path=self.db_path)
        logs_b = list_audit_logs_authorized(ctx_admin_b, db_path=self.db_path)
        self.assertTrue(all(r["organization_id"] == self.org_a["id"] for r in logs_a))
        self.assertTrue(all(r["organization_id"] == self.org_b["id"] for r in logs_b))
        self.assertTrue(any(r["action"] == "member_removed" for r in logs_a))

    def test_cross_organization_access_report_and_live_demotion_denials(self) -> None:
        ctx_admin_a = self._ctx(self.u_admin_a, self.org_a["id"])
        ctx_admin_b = self._ctx(self.u_admin_b, self.org_b["id"])

        case_a = save_case(
            report=self.sample_report,
            safe_filename="a.eml",
            email_sha256="d" * 64,
            analyst=ctx_admin_a.email,
            external_intel_enabled=False,
            db_path=self.db_path,
            auth_context=ctx_admin_a,
        )
        case_b = save_case(
            report=self.sample_report,
            safe_filename="b.eml",
            email_sha256="e" * 64,
            analyst=ctx_admin_b.email,
            external_intel_enabled=False,
            db_path=self.db_path,
            auth_context=ctx_admin_b,
        )

        # Cross-org target_organization_id rejected with AuthorizationError
        with self.assertRaises(AuthorizationError):
            get_case(case_b, db_path=self.db_path, organization_id=self.org_b["id"], auth_context=ctx_admin_a)
        with self.assertRaises(AuthorizationError):
            correlate_iocs(db_path=self.db_path, organization_id=self.org_b["id"], auth_context=ctx_admin_a)

        # Passing Org B's case_record to Org A's report exporter raises AuthorizationError
        case_b_rec = get_case(case_b, db_path=self.db_path, auth_context=ctx_admin_b)
        assert case_b_rec is not None
        with self.assertRaises(AuthorizationError):
            build_structured_report(case_b_rec, db_path=self.db_path, auth_context=ctx_admin_a)

        # Live DB demotion blocks even an already-issued stale analyst AuthContext!
        stale_analyst_ctx = self._ctx(self.u_analyst_a, self.org_a["id"])
        update_organization_member_role(
            ctx_admin_a, self.u_analyst_a["id"], "viewer", db_path=self.db_path
        )
        with self.assertRaises(AuthorizationError):
            update_case_verdict(
                case_id=case_a,
                verdict="Malicious",
                analyst_notes="Stale session write",
                analyst=stale_analyst_ctx.email,
                db_path=self.db_path,
                auth_context=stale_analyst_ctx,
            )

    def test_external_intelligence_policy_enforced_in_backend_and_audited(self) -> None:
        ctx_analyst_a = self._ctx(self.u_analyst_a, self.org_a["id"])  # allow_external_intel=False
        ctx_admin_b = self._ctx(self.u_admin_b, self.org_b["id"])  # allow_external_intel=True

        # Direct analyzer policy enforcement makes zero outbound requests
        with patch("src.url_analyzer.requests.get") as mock_get, patch(
            "src.url_analyzer.requests.post"
        ) as mock_post, patch("src.attachment_analyzer.requests.get") as mock_att_get:
            url_res = analyze_url("https://bad.example/login", use_apis=True, allow_external_intel=False)
            self.assertEqual(url_res["virustotal"]["status"], "blocked_by_policy")
            self.assertEqual(url_res["urlscan"]["status"], "blocked_by_policy")
            self.assertEqual(
                submit_urlscan("https://bad.example/login", confirm_submit=True, allow_external_intel=False)["status"],
                "blocked_by_policy",
            )
            att_res = analyze_attachment("doc.pdf", b"%PDF-1.4", use_api=True, allow_external_intel=False)
            self.assertEqual(att_res["virustotal"]["status"], "blocked_by_policy")

            # Authorized triage with org policy disabled blocks VT/URLScan & records denied audit log
            report = run_triage_authorized(
                "samples/phishing/test_email.eml",
                auth_context=ctx_analyst_a,
                use_apis=True,
                db_path=self.db_path,
            )
            self.assertEqual(report["domain_intel"]["status"], "blocked_by_policy")
            self.assertTrue(any("disabled" in w.lower() for w in report["warnings"]))
            sub_res = submit_urlscan_authorized(
                "https://bad.example/login",
                auth_context=ctx_analyst_a,
                confirm_submit=True,
                db_path=self.db_path,
            )
            self.assertEqual(sub_res["status"], "blocked_by_policy")
            mock_get.assert_not_called()
            mock_post.assert_not_called()
            mock_att_get.assert_not_called()

        logs_a = list_audit_logs(self.org_a["id"], db_path=self.db_path)
        self.assertTrue(
            any(r["action"] == "external_intel_lookup" and r["outcome"] == "denied" for r in logs_a)
        )
        self.assertTrue(
            any(r["action"] == "urlscan_submission" and r["outcome"] == "denied" for r in logs_a)
        )

        # Enabling policy on Org B permits and logs external lookup execution
        run_triage_authorized(
            "samples/phishing/test_email.eml",
            auth_context=ctx_admin_b,
            use_apis=True,
            db_path=self.db_path,
        )
        logs_b = list_audit_logs(self.org_b["id"], db_path=self.db_path)
        self.assertTrue(
            any(r["action"] == "external_intel_lookup" and r["outcome"] == "success" for r in logs_b)
        )

    def test_streamlit_rbac_cache_isolation_and_org_switching(self) -> None:
        app_path = Path(__file__).resolve().parent.parent / "app.py"
        case_a = save_case(
            report=self.sample_report,
            safe_filename="alpha_only.eml",
            email_sha256="1" * 64,
            analyst="admin.a@alpha.example",
            external_intel_enabled=False,
            db_path=self.db_path,
        )
        # Re-scope case_a via org-scoped save and save distinct case in Org B
        ctx_admin_a = self._ctx(self.u_admin_a, self.org_a["id"])
        ctx_admin_b = self._ctx(self.u_admin_b, self.org_b["id"])
        case_a_scoped = save_case(
            report=self.sample_report,
            safe_filename="alpha_case.eml",
            email_sha256="2" * 64,
            analyst=ctx_admin_a.email,
            external_intel_enabled=False,
            db_path=self.db_path,
            auth_context=ctx_admin_a,
        )
        case_b_scoped = save_case(
            report=self.sample_report,
            safe_filename="beta_case.eml",
            email_sha256="3" * 64,
            analyst=ctx_admin_b.email,
            external_intel_enabled=False,
            db_path=self.db_path,
            auth_context=ctx_admin_b,
        )
        del case_a

        prev_db = os.environ.get("VPHISHING_DB_PATH")
        prev_log = os.environ.get("VPHISHING_LOG_PATH")
        prev_env = os.environ.get("VPHISHING_ENV")
        prev_url = os.environ.pop("DATABASE_URL", None)
        os.environ["VPHISHING_DB_PATH"] = str(self.db_path)
        os.environ["VPHISHING_LOG_PATH"] = str(self.tmp_path / "phase4_app.log")
        os.environ["VPHISHING_ENV"] = "production"

        real_find_spec = importlib.util.find_spec
        fake_auth_secrets = {
            "client_id": "real-client-id",
            "client_secret": "real-client-secret",
            "cookie_secret": "real-long-random-cookie-secret",
            "redirect_uri": "https://vphishing.onrender.com/oauth2callback",
            "server_metadata_url": "https://vphishing.us.auth0.com/.well-known/openid-configuration",
        }

        def fake_find_spec(name, *args, **kwargs):
            if name == "authlib":
                return MagicMock()
            return real_find_spec(name, *args, **kwargs)

        try:
            future_exp = int(time.time()) + 3600
            with (
                patch("importlib.util.find_spec", side_effect=fake_find_spec),
                patch("streamlit.runtime.secrets.Secrets.get", return_value=fake_auth_secrets),
                patch("src.case_store.is_postgres_required", return_value=False),
            ):
                # 1. Viewer in Org A sees ONLY Org A cases and no write/admin tabs
                at_v = AppTest.from_file(app_path, default_timeout=10)
                at_v.user = {
                    "is_logged_in": True,
                    "sub": self.u_viewer_a["auth0_sub"],
                    "email": self.u_viewer_a["email"],
                    "email_verified": True,
                    "exp": future_exp,
                    "name": "Viewer A",
                }
                at_v.run()
                self.assertFalse(at_v.exception)
                viewer_nav = [
                    opt.split("  ", 1)[-1] for opt in at_v.sidebar.radio(key="nav_page").options
                ]
                self.assertEqual(viewer_nav, ["Dashboard", "IOC Tracker", "Reports"])
                self.assertTrue(any("Read-only access" in i.value for i in at_v.info))
                self.assertTrue(
                    any(case_a_scoped in c.value for c in at_v.caption)
                )
                self.assertFalse(any(case_b_scoped in c.value for c in at_v.caption))

                # 2. Multi-org user starts in Org A, then switches to Org B:
                # cache is partitioned & session state resets to Org B case
                at_m = AppTest.from_file(app_path, default_timeout=10)
                at_m.user = {
                    "is_logged_in": True,
                    "sub": self.u_multi["auth0_sub"],
                    "email": self.u_multi["email"],
                    "email_verified": True,
                    "exp": future_exp,
                    "name": "Multi User",
                }
                at_m.run()
                self.assertFalse(at_m.exception)
                self.assertEqual(at_m.session_state["active_organization_id"], self.org_a["id"])
                opts_a = list(at_m.selectbox(key="selected_case_id").options)
                self.assertTrue(any(case_a_scoped in opt for opt in opts_a))
                self.assertFalse(any(case_b_scoped in opt for opt in opts_a))

                org_b_label = f"{self.org_b['name']} (organization_admin)"
                switcher = at_m.sidebar.selectbox(key="org_switcher_choice")
                target_opt = org_b_label if org_b_label in switcher.options else self.org_b["id"]
                switcher.select(target_opt).run()
                self.assertFalse(at_m.exception)
                self.assertEqual(at_m.session_state["active_organization_id"], self.org_b["id"])
                opts_b = list(at_m.selectbox(key="selected_case_id").options)
                self.assertTrue(any(case_b_scoped in opt for opt in opts_b))
                self.assertFalse(any(case_a_scoped in opt for opt in opts_b))

                # In Org B, multi-org user is organization_admin -> sees Admin & Audit tabs
                multi_b_nav = [
                    opt.split("  ", 1)[-1] for opt in at_m.sidebar.radio(key="nav_page").options
                ]
                self.assertIn("Organization Admin", multi_b_nav)
                self.assertIn("Audit Logs", multi_b_nav)
                at_m.sidebar.radio(key="nav_page").set_value("Audit Logs").run()
                self.assertFalse(at_m.exception)
                logs_b = list_audit_logs_authorized(ctx_admin_b, db_path=self.db_path)
                self.assertTrue(any(r["action"] == "organization_switched" for r in logs_b))
        finally:
            if prev_db is None:
                os.environ.pop("VPHISHING_DB_PATH", None)
            else:
                os.environ["VPHISHING_DB_PATH"] = prev_db
            if prev_log is None:
                os.environ.pop("VPHISHING_LOG_PATH", None)
            else:
                os.environ["VPHISHING_LOG_PATH"] = prev_log
            if prev_env is None:
                os.environ.pop("VPHISHING_ENV", None)
            else:
                os.environ["VPHISHING_ENV"] = prev_env
            if prev_url is not None:
                os.environ["DATABASE_URL"] = prev_url

    def test_cli_blocks_production_and_scopes_local_runs(self) -> None:
        prev_env = os.environ.get("VPHISHING_ENV")
        prev_url = os.environ.get("DATABASE_URL")
        try:
            os.environ["VPHISHING_ENV"] = "production"
            self.assertEqual(
                cli_main.main(["analyze", "samples/phishing/test_email.eml"]),
                1,
            )

            os.environ.pop("VPHISHING_ENV", None)
            os.environ["DATABASE_URL"] = "postgresql://u:p@localhost:5432/db"
            self.assertEqual(
                cli_main.main(["analyze", "samples/phishing/test_email.eml"]),
                1,
            )

            os.environ.pop("DATABASE_URL", None)
            cli_db = self.tmp_path / "cli_scoped.db"
            with patch("src.case_store.DEFAULT_DB_PATH", cli_db):
                rc = cli_main.main(
                    ["analyze", "samples/phishing/test_email.eml", "--analyst", "cli-dev"]
                )
            self.assertEqual(rc, 0)
            cases = list_cases(db_path=cli_db, organization_id=DEFAULT_LOCAL_ORG_ID)
            self.assertEqual(len(cases), 1)
            self.assertEqual(cases[0]["analyst"], "cli-dev")
            logs = list_audit_logs(DEFAULT_LOCAL_ORG_ID, db_path=cli_db)
            self.assertTrue(any(r["action"] == "case_created" for r in logs))
        finally:
            if prev_env is None:
                os.environ.pop("VPHISHING_ENV", None)
            else:
                os.environ["VPHISHING_ENV"] = prev_env
            if prev_url is not None:
                os.environ["DATABASE_URL"] = prev_url
            if prev_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_url

    def test_admin_dashboard_queries_rbac_and_tenant_isolation(self) -> None:
        """Verify pending queue, analyst activity, and multi-org platform queries enforce RBAC."""
        ctx_plat = self._ctx(self.u_plat, self.org_a["id"])
        ctx_admin_a = self._ctx(self.u_admin_a, self.org_a["id"])
        ctx_analyst = self._ctx(self.u_analyst_a, self.org_a["id"])

        pending_user = upsert_user(
            "auth0|pending-1", "pending.user@example.com", "Pending User", db_path=self.db_path
        )
        # Create one case in Org A created & reviewed by Org A analyst
        case_a = save_case(
            self.sample_report,
            "org_a_act.eml",
            "a" * 64,
            ctx_analyst.email,
            False,
            db_path=self.db_path,
            organization_id=self.org_a["id"],
            created_by_user_id=ctx_analyst.user_id,
            auth_context=ctx_analyst,
        )
        update_case_verdict(
            case_a,
            "Suspicious",
            "Reviewed",
            ctx_analyst.email,
            db_path=self.db_path,
            organization_id=self.org_a["id"],
            reviewer_user_id=ctx_analyst.user_id,
            auth_context=ctx_analyst,
        )

        # 1. Pending users queue: platform_admin allowed, org_admin/analyst denied
        pending = list_unassigned_users_as_platform_admin(ctx_plat, db_path=self.db_path)
        self.assertEqual([u["email"] for u in pending], [pending_user["email"]])
        with self.assertRaises(AuthorizationError):
            list_unassigned_users_as_platform_admin(ctx_admin_a, db_path=self.db_path)
        with self.assertRaises(AuthorizationError):
            list_unassigned_users_as_platform_admin(ctx_analyst, db_path=self.db_path)

        # 2. Analyst workload summary: scoped to active org and denies analyst/viewer
        activity = get_org_analyst_activity(ctx_admin_a, db_path=self.db_path)
        self.assertTrue(activity)
        self.assertNotIn("email", activity[0])
        by_name = {r["display_name"]: r for r in activity}
        self.assertEqual(by_name[ctx_analyst.display_name]["cases_investigated"], 1)
        self.assertEqual(by_name[ctx_analyst.display_name]["verdicts_reviewed"], 1)
        with self.assertRaises(AuthorizationError):
            get_org_analyst_activity(ctx_analyst, db_path=self.db_path)

        # 3. Platform multi-org overview and policy updates: platform_admin only
        overview = get_platform_organizations_overview(ctx_plat, db_path=self.db_path)
        ov_map = {o["id"]: o for o in overview}
        self.assertEqual(ov_map[self.org_a["id"]]["case_count"], 1)
        self.assertGreaterEqual(ov_map[self.org_a["id"]]["member_count"], 1)
        updated_org = update_organization_as_platform_admin(
            ctx_plat,
            self.org_b["id"],
            allow_external_intel=True,
            is_active=True,
            db_path=self.db_path,
        )
        self.assertTrue(bool(updated_org["allow_external_intel"]))
        with self.assertRaises(AuthorizationError):
            get_platform_organizations_overview(ctx_admin_a, db_path=self.db_path)
        with self.assertRaises(AuthorizationError):
            update_organization_as_platform_admin(
                ctx_admin_a, self.org_b["id"], allow_external_intel=False, db_path=self.db_path
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
