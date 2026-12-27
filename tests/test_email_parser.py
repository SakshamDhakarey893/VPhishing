"""Unit tests for src/email_parser.py."""

from __future__ import annotations

import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from src.email_parser import EmailParseError, parse_email_bytes, parse_email_file


def _build_basic_eml(
    sender: str = "Alice <alice@example.com>",
    recipient: str = "bob@example.com",
    subject: str = "Monthly Status",
    plain_body: str = "Hello Bob, see https://example.com/report",
    html_body: str | None = None,
    attachments: list[tuple[str, bytes, str, str]] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = "Wed, 16 Dec 2026 10:00:00 +0000"
    msg["Message-ID"] = "<msg001@example.com>"
    msg.set_content(plain_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    for fname, data, maintype, subtype in attachments or []:
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    return msg.as_bytes()


class TestEmailParser(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_valid_email_parsing(self) -> None:
        eml_path = self.tmp_path / "valid.eml"
        eml_path.write_bytes(_build_basic_eml())

        parsed = parse_email_file(eml_path)
        self.assertEqual(parsed["sender_address"], "alice@example.com")
        self.assertEqual(parsed["recipients"], ["bob@example.com"])
        self.assertEqual(parsed["subject"], "Monthly Status")
        self.assertEqual(parsed["message_id"], "<msg001@example.com>")
        self.assertIn("https://example.com/report", parsed["urls"])

    def test_missing_email_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            parse_email_file(self.tmp_path / "does_not_exist.eml")

    def test_email_without_attachments(self) -> None:
        parsed = parse_email_bytes(_build_basic_eml(), "no_att.eml")
        self.assertEqual(parsed["attachments"], [])

    def test_email_containing_multiple_urls(self) -> None:
        body = (
            "Check https://portal.example.com/login and http://192.0.2.10/auth. "
            "Also visit https://bit.ly/3xyz."
        )
        parsed = parse_email_bytes(_build_basic_eml(plain_body=body))
        self.assertEqual(len(parsed["urls"]), 3)

    def test_email_containing_multiple_attachments(self) -> None:
        raw = _build_basic_eml(
            attachments=[
                ("report.pdf", b"%PDF-1.4 sample", "application", "pdf"),
                ("notes.txt", b"hello notes", "text", "plain"),
            ]
        )
        parsed = parse_email_bytes(raw)
        self.assertEqual(len(parsed["attachments"]), 2)
        self.assertEqual([a["filename"] for a in parsed["attachments"]], ["report.pdf", "notes.txt"])

    def test_malformed_email_raises_parse_error(self) -> None:
        with self.assertRaises(EmailParseError):
            parse_email_bytes(b"   \n\t  ")
        with self.assertRaises(EmailParseError):
            parse_email_bytes(b"NotAnEmailHeaderWithoutColon")

    def test_html_email_and_nested_rfc822_isolation(self) -> None:
        html = (
            '<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><body>'
            '<form action="https://phish.example.xyz/submit?a=1&amp;b=2"></form>'
            '<a href="https://evil-login.example.xyz/verify">https://trusted.example.com</a>'
            "</body></html>"
        )
        parsed = parse_email_bytes(_build_basic_eml(plain_body="", html_body=html))
        self.assertNotIn("http://www.w3.org/1999/xhtml", parsed["urls"])
        self.assertIn("https://phish.example.xyz/submit?a=1&b=2", parsed["urls"])
        self.assertIn("https://evil-login.example.xyz/verify", parsed["urls"])

        inner = EmailMessage()
        inner["From"] = "inner@evil.xyz"
        inner["To"] = "someone@example.com"
        inner["Subject"] = "Forwarded Phish"
        inner.set_content("Inner link https://inner-only.evil.xyz/steal")

        outer = EmailMessage()
        outer["From"] = "reporter@company.example.com"
        outer["To"] = "soc@company.example.com"
        outer["Subject"] = "Suspicious email attached"
        outer.set_content("Please inspect the attached email.")
        outer.add_attachment(inner)

        parsed_outer = parse_email_bytes(outer.as_bytes(), "outer.eml")
        self.assertNotIn("https://inner-only.evil.xyz/steal", parsed_outer["urls"])
        self.assertEqual(parsed_outer["attachments"][0]["content_type"], "message/rfc822")


if __name__ == "__main__":
    unittest.main(verbosity=2)
