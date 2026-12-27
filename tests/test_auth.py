"""Unit tests for Auth0 OIDC validation and server-side tenant/membership resolution."""

from __future__ import annotations

import importlib.util
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.auth import (
    detect_oidc_provider,
    has_permission,
    resolve_oidc_auth_context,
    validate_oidc_claims,
)
from src.case_store import (
    assign_membership,
    create_organization,
    init_case_db,
    list_audit_logs,
    upsert_user,
)


class TestAuth0AndMembershipResolution(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "auth_test.db"
        init_case_db(self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_detect_oidc_provider_supports_flat_and_auth0_and_rejects_placeholders(self) -> None:
        real_find_spec = importlib.util.find_spec

        def fake_find_spec(name, *args, **kwargs):
            if name == "authlib":
                return MagicMock()
            return real_find_spec(name, *args, **kwargs)

        with patch("importlib.util.find_spec", side_effect=fake_find_spec):
            # Rejects Auth0 template placeholder tenant
            self.assertEqual(
                detect_oidc_provider(
                    {
                        "cookie_secret": "real-random-cookie-secret",
                        "redirect_uri": "https://app.onrender.com/oauth2callback",
                        "client_id": "real-id",
                        "client_secret": "real-secret",
                        "server_metadata_url": "https://your-tenant.us.auth0.com/.well-known/openid-configuration",
                    }
                ),
                (False, None),
            )
            # Supports flat [auth]
            self.assertEqual(
                detect_oidc_provider(
                    {
                        "cookie_secret": "real-random-cookie-secret",
                        "redirect_uri": "https://app.onrender.com/oauth2callback",
                        "client_id": "real-id",
                        "client_secret": "real-secret",
                        "server_metadata_url": "https://vphishing.us.auth0.com/.well-known/openid-configuration",
                    }
                ),
                (True, None),
            )
            # Supports named [auth.auth0]
            self.assertEqual(
                detect_oidc_provider(
                    {
                        "cookie_secret": "real-random-cookie-secret",
                        "redirect_uri": "https://app.onrender.com/oauth2callback",
                        "auth0": {
                            "client_id": "real-id",
                            "client_secret": "real-secret",
                            "server_metadata_url": "https://vphishing.us.auth0.com/.well-known/openid-configuration",
                        },
                    }
                ),
                (True, "auth0"),
            )

    def test_validate_oidc_claims_rejects_unverified_missing_sub_and_expired(self) -> None:
        now = 1_700_000_000
        self.assertFalse(validate_oidc_claims({"is_logged_in": False}, now_ts=now)[0])
        self.assertFalse(
            validate_oidc_claims(
                {"is_logged_in": True, "email": "a@b.com", "email_verified": True, "exp": now + 60},
                now_ts=now,
            )[0]
        )
        self.assertFalse(
            validate_oidc_claims(
                {
                    "is_logged_in": True,
                    "sub": "auth0|1",
                    "email": "a@b.com",
                    "email_verified": "true",
                    "exp": now + 60,
                },
                now_ts=now,
            )[0]
        )
        self.assertFalse(
            validate_oidc_claims(
                {
                    "is_logged_in": True,
                    "sub": "auth0|1",
                    "email": "a@b.com",
                    "email_verified": True,
                    "exp": now - 1,
                },
                now_ts=now,
            )[0]
        )
        self.assertTrue(
            validate_oidc_claims(
                {
                    "is_logged_in": True,
                    "sub": "auth0|1",
                    "email": "a@b.com",
                    "email_verified": True,
                    "exp": now + 600,
                },
                now_ts=now,
            )[0]
        )

    def test_resolve_oidc_auth_context_enforces_server_side_membership(self) -> None:
        org_alpha = create_organization(
            "Alpha SOC",
            "alpha-soc",
            auth0_org_id="org_auth0_alpha",
            allow_external_intel=True,
            db_path=self.db_path,
        )
        org_beta = create_organization(
            "Beta SOC",
            "beta-soc",
            auth0_org_id="org_auth0_beta",
            allow_external_intel=False,
            db_path=self.db_path,
        )
        usr = upsert_user(
            auth0_sub="auth0|user123",
            email="analyst@alpha.example",
            display_name="Alpha Analyst",
            db_path=self.db_path,
        )
        assign_membership(org_alpha["id"], usr["id"], "analyst", db_path=self.db_path)

        future_exp = int(time.time()) + 3600
        claims = {
            "is_logged_in": True,
            "sub": "auth0|user123",
            "email": "analyst@alpha.example",
            "email_verified": True,
            "exp": future_exp,
            "name": "Alpha Analyst",
        }

        # Safeguard #1: forged requested_organization_id (Org Beta) must be ignored
        ctx, err = resolve_oidc_auth_context(
            claims,
            requested_organization_id=org_beta["id"],
            db_path=self.db_path,
        )
        self.assertEqual(err, "")
        assert ctx is not None
        self.assertEqual(ctx.organization_id, org_alpha["id"])
        self.assertEqual(ctx.role, "analyst")

        # Auth0 org_id claim targeting Org Beta (where user has NO membership) must fail closed
        ctx_denied, deny_err = resolve_oidc_auth_context(
            {**claims, "org_id": "org_auth0_beta"},
            db_path=self.db_path,
        )
        self.assertIsNone(ctx_denied)
        self.assertIn("active membership", deny_err)
        beta_logs = list_audit_logs(org_beta["id"], db_path=self.db_path)
        self.assertEqual(len(beta_logs), 1)
        self.assertEqual(beta_logs[0]["action"], "login_denied")

        # Verified user with no DB memberships fails closed when not allowlisted
        ctx_nomem, nomem_err = resolve_oidc_auth_context(
            {
                "is_logged_in": True,
                "sub": "auth0|stranger",
                "email": "stranger@unknown.example",
                "email_verified": True,
                "exp": future_exp,
            },
            db_path=self.db_path,
        )
        self.assertIsNone(ctx_nomem)
        self.assertIn("active organization membership", nomem_err)

    def test_role_permission_matrix(self) -> None:
        self.assertTrue(has_permission("viewer", "view_cases"))
        self.assertFalse(has_permission("viewer", "investigate_email"))
        self.assertFalse(has_permission("viewer", "update_verdict"))
        self.assertTrue(has_permission("analyst", "update_verdict"))
        self.assertFalse(has_permission("analyst", "manage_members"))
        self.assertTrue(has_permission("organization_admin", "manage_members"))
        self.assertFalse(has_permission("organization_admin", "manage_organizations"))
        self.assertTrue(has_permission("platform_admin", "manage_organizations"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
