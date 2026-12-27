"""Unit and Streamlit AppTest verification for case_store and app.py."""

from __future__ import annotations

import logging
import os
import tempfile
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

from src import case_store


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

        prev_db = os.environ.get("VPHISHING_CASE_DB_PATH")
        prev_log = os.environ.get("VPHISHING_LOG_PATH")
        os.environ["VPHISHING_CASE_DB_PATH"] = str(db_file)
        os.environ["VPHISHING_LOG_PATH"] = str(log_file)
        try:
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

            at.sidebar.radio(key="nav_page").set_value("Dashboard").run()
            self.assertFalse(at.exception)
            self.assertGreaterEqual(len(at.echarts_chart), 3)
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

            at.sidebar.radio(key="nav_page").set_value("Reports").run()
            self.assertFalse(at.exception)
            self.assertEqual(len(at.get("download_button")), 2)
            self.assertEqual(len(at.json), 1)
        finally:
            if prev_db is None:
                os.environ.pop("VPHISHING_CASE_DB_PATH", None)
            else:
                os.environ["VPHISHING_CASE_DB_PATH"] = prev_db
            if prev_log is None:
                os.environ.pop("VPHISHING_LOG_PATH", None)
            else:
                os.environ["VPHISHING_LOG_PATH"] = prev_log


if __name__ == "__main__":
    unittest.main(verbosity=2)
