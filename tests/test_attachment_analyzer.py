"""Unit tests for src/attachment_analyzer.py."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from src.attachment_analyzer import (
    analyze_attachment,
    analyze_attachments,
    calculate_sha256,
    identify_file_type,
)


class TestAttachmentAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_identify_file_type_and_sha256(self) -> None:
        pdf_bytes = b"%PDF-1.7 sample"
        exe_bytes = b"MZ\x90\x00pe"
        zip_bytes = b"PK\x03\x04zip"
        unknown_bytes = b"plain text bytes"

        self.assertEqual(identify_file_type(pdf_bytes), "PDF")
        self.assertEqual(identify_file_type(exe_bytes), "EXE/DLL")
        self.assertEqual(identify_file_type(zip_bytes), "ZIP")
        self.assertEqual(identify_file_type(unknown_bytes), "UNKNOWN")
        self.assertEqual(
            calculate_sha256(pdf_bytes),
            hashlib.sha256(pdf_bytes).hexdigest(),
        )

    def test_analyze_attachment_suspicious_mismatch_and_double_extension(self) -> None:
        res = analyze_attachment("invoice.pdf.exe", b"MZ\x90\x00fake")
        self.assertEqual(res["actual_file_type"], "EXE/DLL")
        self.assertIn("Multiple filename extensions detected", res["findings"])
        self.assertIn("Windows executable file detected", res["findings"])

        disguised_pdf = analyze_attachment("statement.pdf", b"MZ\x90\x00fake")
        self.assertIn(
            "Filename extension does not match detected file signature",
            disguised_pdf["findings"],
        )

        clean_pdf = analyze_attachment("receipt.pdf", b"%PDF-1.7 clean")
        self.assertEqual(clean_pdf["findings"], [])
        self.assertEqual(clean_pdf["virustotal"]["status"], "not_requested")

    def test_analyze_attachments_multiple_and_none(self) -> None:
        no_att = EmailMessage()
        no_att["From"] = "alice@example.com"
        no_att["To"] = "bob@example.com"
        no_att["Subject"] = "Plain text"
        no_att.set_content("No attachments here.")
        no_att_path = self.tmp_path / "no_att.eml"
        no_att_path.write_bytes(no_att.as_bytes())

        res_none = analyze_attachments(no_att_path)
        self.assertEqual(res_none["total_attachments"], 0)
        self.assertEqual(res_none["attachments"], [])

        multi = EmailMessage()
        multi["From"] = "alice@example.com"
        multi["To"] = "bob@example.com"
        multi["Subject"] = "Two attachments"
        multi.set_content("See attached.")
        multi.add_attachment(b"%PDF-1.4 doc", maintype="application", subtype="pdf", filename="doc.pdf")
        multi.add_attachment(b"MZ\x90\x00exe", maintype="application", subtype="octet-stream", filename="run.exe")
        multi_path = self.tmp_path / "multi.eml"
        multi_path.write_bytes(multi.as_bytes())

        with patch("src.attachment_analyzer.check_virustotal", return_value={"status": "not_found"}):
            res_multi = analyze_attachments(multi_path, use_api=True)

        self.assertEqual(res_multi["total_attachments"], 2)
        self.assertEqual(res_multi["attachments"][0]["filename"], "doc.pdf")
        self.assertEqual(res_multi["attachments"][1]["filename"], "run.exe")
        self.assertEqual(res_multi["attachments"][1]["virustotal"]["status"], "not_found")

    def test_missing_email_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            analyze_attachments(self.tmp_path / "missing.eml")

    def test_attachment_vt_rate_limit_timeout_and_invalid_hash(self) -> None:
        from unittest.mock import MagicMock
        import requests as req
        from src.attachment_analyzer import check_virustotal

        with patch("src.attachment_analyzer.VT_API_KEY", "mock-vt"):
            self.assertEqual(check_virustotal("not-a-sha256")["status"], "invalid_input")

            resp_429 = MagicMock(status_code=429)
            with patch("src.attachment_analyzer.requests.get", return_value=resp_429):
                self.assertEqual(check_virustotal("a" * 64)["status"], "rate_limited")

            with patch("src.attachment_analyzer.requests.get", side_effect=req.Timeout("t")):
                self.assertEqual(check_virustotal("a" * 64)["status"], "timeout")


if __name__ == "__main__":
    unittest.main(verbosity=2)
