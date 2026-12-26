"""Unit tests for src/email_parser.py."""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

import pytest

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


def test_valid_email_parsing(tmp_path: Path) -> None:
    eml_path = tmp_path / "valid.eml"
    eml_path.write_bytes(_build_basic_eml())

    parsed = parse_email_file(eml_path)
    assert parsed["sender_address"] == "alice@example.com"
    assert parsed["recipients"] == ["bob@example.com"]
    assert parsed["subject"] == "Monthly Status"
    assert parsed["message_id"] == "<msg001@example.com>"
    assert "https://example.com/report" in parsed["urls"]


def test_missing_email_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        parse_email_file(tmp_path / "does_not_exist.eml")


def test_email_without_attachments() -> None:
    raw = _build_basic_eml()
    parsed = parse_email_bytes(raw, "no_att.eml")
    assert parsed["attachments"] == []


def test_email_containing_multiple_urls() -> None:
    body = (
        "Check https://portal.example.com/login and http://192.0.2.10/auth. "
        "Also visit https://bit.ly/3xyz."
    )
    parsed = parse_email_bytes(_build_basic_eml(plain_body=body))
    assert len(parsed["urls"]) == 3
    assert "https://portal.example.com/login" in parsed["urls"]
    assert "http://192.0.2.10/auth" in parsed["urls"]
    assert "https://bit.ly/3xyz" in parsed["urls"]


def test_email_containing_multiple_attachments() -> None:
    raw = _build_basic_eml(
        attachments=[
            ("report.pdf", b"%PDF-1.4 sample", "application", "pdf"),
            ("notes.txt", b"hello notes", "text", "plain"),
        ]
    )
    parsed = parse_email_bytes(raw)
    assert len(parsed["attachments"]) == 2
    assert [a["filename"] for a in parsed["attachments"]] == ["report.pdf", "notes.txt"]
    assert all(len(a["sha256"]) == 64 for a in parsed["attachments"])


def test_malformed_email_raises_parse_error() -> None:
    with pytest.raises(EmailParseError):
        parse_email_bytes(b"   \n\t  ")

    with pytest.raises(EmailParseError):
        parse_email_bytes(b"NotAnEmailHeaderWithoutColon")


def test_html_email_content_extraction() -> None:
    html = (
        '<html><body><p>Urgent action:</p>'
        '<a href="https://evil-login.example.xyz/verify">https://trusted.example.com</a>'
        "</body></html>"
    )
    parsed = parse_email_bytes(_build_basic_eml(html_body=html))
    assert parsed["html_body"]
    assert "https://evil-login.example.xyz/verify" in parsed["urls"]
    assert len(parsed["html_links"]) == 1
    assert parsed["html_links"][0]["text"] == "https://trusted.example.com"


def test_nested_rfc822_attachment_does_not_leak_urls() -> None:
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

    parsed = parse_email_bytes(outer.as_bytes(), "outer.eml")
    assert "https://inner-only.evil.xyz/steal" not in parsed["urls"]
    assert "Inner link" not in parsed["plain_body"]
    assert len(parsed["attachments"]) == 1
    assert parsed["attachments"][0]["content_type"] == "message/rfc822"


def test_html_namespace_ignored_and_form_action_unescaped() -> None:
    html = (
        '<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><body>'
        '<form action="https://phish.example.xyz/submit?a=1&amp;b=2"></form>'
        "<p>Visit https://visible.example.com/help</p>"
        "</body></html>"
    )
    parsed = parse_email_bytes(_build_basic_eml(plain_body="", html_body=html))
    assert "http://www.w3.org/1999/xhtml" not in parsed["urls"]
    assert "https://phish.example.xyz/submit?a=1&b=2" in parsed["urls"]
    assert "https://visible.example.com/help" in parsed["urls"]
