"""Unit and Streamlit AppTest verification for case_store and app.py."""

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

from src import auth as app_auth
from src import case_store
from src.permissions import AuthorizationError


class TestStreamlitApp(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        logger = logging.getLogger("vphishing")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
        self.temp_dir.cleanup()

    def test_validate_uploaded_eml_checks(self) -> None:
        valid_bytes = Path("samples/phishing/test_email.eml").read_bytes()
        meta = case_store.validate_uploaded_eml("test_email.eml", valid_bytes, "message/rfc822")
        self.assertEqual(meta["safe_filename"], "test_email.eml")
        self.assertEqual(len(meta["email_sha256"]), 64)

        with self.assertRaisesRegex(ValueError, "Only .eml"):
            case_store.validate_uploaded_eml("payload.exe", b"MZ123", "application/octet-stream")

        with self.assertRaisesRegex(ValueError, "empty"):
            case_store.validate_uploaded_eml("empty.eml", b"", "message/rfc822")

        with self.assertRaisesRegex(ValueError, "size limit"):
            case_store.validate_uploaded_eml(
                "big.eml", b"A" * 2048, "message/rfc822", max_size_bytes=1024
            )

        with self.assertRaisesRegex(ValueError, "Malformed email"):
            case_store.validate_uploaded_eml(
                "bad.eml", b"not-an-email-without-headers", "text/plain"
            )

    def test_streamlit_apptest_navigation_and_upload_flow(self) -> None:
        db_file = self.tmp_path / "app_cases.db"
        log_file = self.tmp_path / "app.log"
        sample_bytes = Path("samples/phishing/test_email.eml").read_bytes()
        app_path = Path(__file__).resolve().parent.parent / "app.py"

        prev_db = os.environ.get("VPHISHING_DB_PATH")
        prev_log = os.environ.get("VPHISHING_LOG_PATH")
        prev_url = os.environ.pop("DATABASE_URL", None)
        os.environ["VPHISHING_DB_PATH"] = str(db_file)
        os.environ["VPHISHING_LOG_PATH"] = str(log_file)
        try:
            with (
                patch("dotenv.load_dotenv"),
                patch("streamlit.runtime.secrets.Secrets.get", return_value={}),
            ):
                os.environ.pop("DATABASE_URL", None)
                at = AppTest.from_file(app_path, default_timeout=10).run()
                self.assertFalse(at.exception)
                self.assertTrue(at.info[0].value.startswith("No persisted investigations yet"))

                at.sidebar.radio(key="nav_page").set_value("Email Investigation").run()
                self.assertFalse(at.exception)

                at.checkbox(key="enable_external_apis").check().run()
                self.assertTrue(any("third-party APIs" in w.value for w in at.warning))
                self.assertTrue(at.button(key="start_investigation_btn").disabled)

                at.checkbox(key="confirm_external_disclosure").check().run()
                at.checkbox(key="enable_external_apis").uncheck().run()
                at.get("file_uploader")[0].upload("test_email.eml", sample_bytes).run()
                at.button(key="start_investigation_btn").click().run()
                self.assertFalse(at.exception)
                self.assertTrue(any("Investigation saved under CASE-" in s.value for s in at.success))
                self.assertTrue(any("Review in Dashboard" in b.label for b in at.button))

                # Jump directly from Email Investigation to Dashboard via the button callback
                at.button(key="jump_to_dashboard_btn").click().run()
                self.assertFalse(at.exception)
                self.assertEqual(at.sidebar.radio(key="nav_page").value, "Dashboard")
                self.assertGreaterEqual(len(at.echarts_chart), 3)
                self.assertGreaterEqual(len(at.tabs), 5)
                at.selectbox(key="verdict_select").select("Suspicious")
                at.text_area(key="verdict_notes_input").set_value("Verified synthetic phishing sample")
                at.form_submit_button[0].click().run()
                self.assertFalse(at.exception)

                cases = case_store.list_cases(db_path=db_file)
                self.assertEqual(len(cases), 1)
                self.assertEqual(cases[0]["verdict"], "Suspicious")

                at.sidebar.radio(key="nav_page").set_value("IOC Tracker").run()
                self.assertFalse(at.exception)
                self.assertGreaterEqual(len(at.dataframe), 1)
                self.assertGreaterEqual(len(at.metric), 4)

                at.sidebar.radio(key="nav_page").set_value("Reports").run()
                self.assertFalse(at.exception)
                self.assertEqual(len(at.get("download_button")), 4)
                self.assertEqual(len(at.json), 1)
        finally:
            if prev_db is None:
                os.environ.pop("VPHISHING_DB_PATH", None)
            else:
                os.environ["VPHISHING_DB_PATH"] = prev_db
            if prev_log is None:
                os.environ.pop("VPHISHING_LOG_PATH", None)
            else:
                os.environ["VPHISHING_LOG_PATH"] = prev_log
            if prev_url is not None:
                os.environ["DATABASE_URL"] = prev_url

    def test_production_authentication_is_mandatory(self) -> None:
        db_file = self.tmp_path / "prod_cases.db"
        log_file = self.tmp_path / "prod.log"
        app_path = Path(__file__).resolve().parent.parent / "app.py"

        prev_db = os.environ.get("VPHISHING_DB_PATH")
        prev_log = os.environ.get("VPHISHING_LOG_PATH")
        prev_env = os.environ.get("VPHISHING_ENV")
        prev_url = os.environ.pop("DATABASE_URL", None)
        os.environ["VPHISHING_DB_PATH"] = str(db_file)
        os.environ["VPHISHING_LOG_PATH"] = str(log_file)
        os.environ["VPHISHING_ENV"] = "production"
        try:
            case_store.init_case_db(db_file)

            # 1. Missing OIDC secrets in production must fail closed (no dashboard access)
            with (
                patch("dotenv.load_dotenv"),
                patch("streamlit.runtime.secrets.Secrets.get", return_value={}),
            ):
                os.environ.pop("DATABASE_URL", None)
                at_missing = AppTest.from_file(app_path, default_timeout=10).run()
            self.assertFalse(at_missing.exception)
            self.assertTrue(
                any("Authentication is mandatory in production" in e.value for e in at_missing.error)
            )
            self.assertEqual(len(at_missing.sidebar.radio), 0)

            # 2. OIDC configured without DATABASE_URL in production must fail closed on PostgreSQL check
            real_find_spec = importlib.util.find_spec
            fake_auth_secrets = {
                "client_id": "real-client-id",
                "client_secret": "real-client-secret",
                "cookie_secret": "real-long-random-cookie-secret",
                "redirect_uri": "https://vphishing.onrender.com/oauth2callback",
                "server_metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
                "allowed_analysts": ["soc.lead@example.com"],
            }

            def fake_find_spec(name, *args, **kwargs):
                if name == "authlib":
                    return MagicMock()
                return real_find_spec(name, *args, **kwargs)

            with (
                patch("dotenv.load_dotenv"),
                patch("importlib.util.find_spec", side_effect=fake_find_spec),
                patch("streamlit.runtime.secrets.Secrets.get", return_value=fake_auth_secrets),
            ):
                os.environ.pop("DATABASE_URL", None)
                at_nopg = AppTest.from_file(app_path, default_timeout=10)
                at_nopg.user = {"is_logged_in": False}
                at_nopg.run()
                self.assertFalse(at_nopg.exception)
                self.assertTrue(
                    any("PostgreSQL DATABASE_URL is required in production" in e.value for e in at_nopg.error)
                )
                self.assertEqual(len(at_nopg.sidebar.radio), 0)

            # 3. With PostgreSQL requirement mocked to SQLite for headless UI tests:
            #    valid OIDC config with unauthenticated user must stay on sign-in gate
            with (
                patch("importlib.util.find_spec", side_effect=fake_find_spec),
                patch("streamlit.runtime.secrets.Secrets.get", return_value=fake_auth_secrets),
                patch("src.case_store.is_postgres_required", return_value=False),
            ):
                at_unauth = AppTest.from_file(app_path, default_timeout=10)
                at_unauth.user = {"is_logged_in": False}
                at_unauth.run()
                self.assertFalse(at_unauth.exception)
                self.assertTrue(any("Continue with Auth0" in b.label for b in at_unauth.button))
                self.assertEqual(len(at_unauth.sidebar.radio), 0)

                # 3. Unverified email rejected
                future_exp = int(time.time()) + 3600
                at_unverified = AppTest.from_file(app_path, default_timeout=10)
                at_unverified.user = {
                    "is_logged_in": True,
                    "sub": "auth0|unverified",
                    "email": "soc.lead@example.com",
                    "email_verified": False,
                    "exp": future_exp,
                    "name": "Unverified",
                }
                at_unverified.run()
                self.assertFalse(at_unverified.exception)
                self.assertTrue(any("verified" in e.value for e in at_unverified.error))
                self.assertEqual(len(at_unverified.sidebar.radio), 0)

                # 4. Expired token rejected
                at_expired = AppTest.from_file(app_path, default_timeout=10)
                at_expired.user = {
                    "is_logged_in": True,
                    "sub": "auth0|expired",
                    "email": "soc.lead@example.com",
                    "email_verified": True,
                    "exp": int(time.time()) - 60,
                    "name": "Expired",
                }
                at_expired.run()
                self.assertFalse(at_expired.exception)
                self.assertTrue(any("expired" in e.value for e in at_expired.error))
                self.assertEqual(len(at_expired.sidebar.radio), 0)

                # 5. Unauthorized email rejected by allowlist
                at_denied = AppTest.from_file(app_path, default_timeout=10)
                at_denied.user = {
                    "is_logged_in": True,
                    "sub": "auth0|outsider",
                    "email": "outsider@example.com",
                    "email_verified": True,
                    "exp": future_exp,
                    "name": "Outsider",
                }
                at_denied.run()
                self.assertFalse(at_denied.exception)
                self.assertTrue(any("allowlist" in e.value for e in at_denied.error))
                self.assertEqual(len(at_denied.sidebar.radio), 0)

                # 6. Authorized SOC analyst granted access and identity recorded
                sample_bytes = Path("samples/phishing/test_email.eml").read_bytes()
                at_ok = AppTest.from_file(app_path, default_timeout=10)
                at_ok.user = {
                    "is_logged_in": True,
                    "sub": "auth0|soc-lead",
                    "email": "soc.lead@example.com",
                    "email_verified": True,
                    "exp": future_exp,
                    "name": "SOC Lead",
                }
                at_ok.run()
                self.assertFalse(at_ok.exception)
                at_ok.sidebar.radio(key="nav_page").set_value("Email Investigation").run()
                at_ok.get("file_uploader")[0].upload("test_email.eml", sample_bytes).run()
                at_ok.button(key="start_investigation_btn").click().run()
                self.assertFalse(at_ok.exception)

                # Calling backend store without auth_context in production must fail closed
                with self.assertRaises(AuthorizationError):
                    case_store.list_cases(db_path=db_file)

                ctx_ok, err_ok = app_auth.resolve_oidc_auth_context(
                    dict(at_ok.user), auth_secrets=fake_auth_secrets, db_path=db_file
                )
                self.assertEqual(err_ok, "")
                cases = case_store.list_cases(db_path=db_file, auth_context=ctx_ok)
                self.assertEqual(len(cases), 1)
                self.assertEqual(cases[0]["analyst"], "soc.lead@example.com")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
