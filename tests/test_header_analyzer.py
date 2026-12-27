"""Unit tests for src/header_analyzer.py."""

from __future__ import annotations

import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from src.header_analyzer import (
    analyze_headers,
    extract_authentication_results,
    get_domain,
)


class TestHeaderAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_eml(self, filename: str, msg: EmailMessage) -> Path:
        path = self.tmp_path / filename
        path.write_bytes(msg.as_bytes())
        return path

    def test_get_domain(self) -> None:
        self.assertEqual(get_domain("Security <alert@Example.COM>"), "example.com")
        self.assertIsNone(get_domain("invalid-address"))

    def test_extract_authentication_results(self) -> None:
        headers = [
            {
                "name": "Authentication-Results",
                "value": "mx.example.org; spf=fail; dkim=pass; dmarc=softfail",
            }
        ]
        auth = extract_authentication_results(headers)
        self.assertEqual(auth["spf"], ["fail"])
        self.assertEqual(auth["dkim"], ["pass"])
        self.assertEqual(auth["dmarc"], ["softfail"])

    def test_analyze_headers_missing_authentication_and_missing_fields(self) -> None:
        msg = EmailMessage()
        msg["To"] = "analyst@example.com"
        msg.set_content("No From, Message-ID, or Auth headers.")
        eml_path = self._write_eml("missing_auth.eml", msg)

        res = analyze_headers(eml_path)
        self.assertEqual(res["authentication"], {"spf": [], "dkim": [], "dmarc": []})
        self.assertIn(
            "No SPF, DKIM or DMARC results found in Authentication-Results headers.",
            res["observations"],
        )
        self.assertIn("Missing From header.", res["observations"])
        self.assertIn("Missing Message-ID header.", res["observations"])

    def test_analyze_headers_spf_failure_and_return_path_mismatch(self) -> None:
        msg = EmailMessage()
        msg["From"] = "Security <security@bank.example.com>"
        msg["To"] = "victim@example.com"
        msg["Return-Path"] = "<bounce@attacker.xyz>"
        msg["Message-ID"] = "<id01@bank.example.com>"
        msg["Authentication-Results"] = (
            "mx.example.org; spf=fail smtp.mailfrom=attacker.xyz; dkim=fail; dmarc=fail"
        )
        msg["Received"] = "from mail.attacker.xyz ([203.0.113.55]) by mx.example.org"
        msg.set_content("Test body")
        eml_path = self._write_eml("spoof.eml", msg)

        res = analyze_headers(eml_path)
        self.assertEqual(res["from_domain"], "bank.example.com")
        self.assertEqual(res["return_path_domain"], "attacker.xyz")
        self.assertEqual(len(res["received_headers"]), 1)
        self.assertIn(
            "From and Return-Path domains differ. Investigate whether this is expected.",
            res["observations"],
        )
        self.assertIn("SPF authentication failure detected.", res["observations"])
        self.assertIn("DKIM authentication failure detected.", res["observations"])
        self.assertIn("DMARC authentication failure detected.", res["observations"])

    def test_missing_email_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            analyze_headers(self.tmp_path / "does_not_exist.eml")


if __name__ == "__main__":
    unittest.main(verbosity=2)
