"""Unit tests for src/header_analyzer.py."""

from __future__ import annotations

from src.header_analyzer import analyze_headers


def test_missing_authentication_headers() -> None:
    parsed = {
        "sender": "sender@example.com",
        "sender_name": "",
        "sender_address": "sender@example.com",
        "reply_to": "",
        "return_path": "",
        "authentication_results": [],
        "received_spf": [],
        "received_headers": [],
    }
    res = analyze_headers(parsed)
    assert res["spf"] == "missing"
    assert res["dkim"] == "missing"
    assert res["dmarc"] == "missing"
    assert res["reply_to_mismatch"] is False
    assert any("missing" in f["indicator"] for f in res["findings"])


def test_spf_failure() -> None:
    parsed = {
        "sender": "spoofed@bank.example.com",
        "sender_address": "spoofed@bank.example.com",
        "reply_to": "",
        "return_path": "<bounce@attacker.xyz>",
        "authentication_results": [
            "mx.example.org; spf=fail smtp.mailfrom=attacker.xyz; dkim=pass; dmarc=fail"
        ],
        "received_spf": [],
        "received_headers": ["from mail.attacker.xyz ([203.0.113.55]) by mx.example.org"],
    }
    res = analyze_headers(parsed)
    assert res["spf"] == "fail"
    assert res["dkim"] == "pass"
    assert res["dmarc"] == "fail"
    assert res["return_path_mismatch"] is True
    assert "203.0.113.55" in res["relay_ips"]


def test_reply_to_mismatch_and_display_spoof() -> None:
    parsed = {
        "sender": "PayPal Support <notice@evil-domain.xyz>",
        "sender_name": "PayPal Support",
        "sender_address": "notice@evil-domain.xyz",
        "reply_to": "collector@dropmail.top",
        "return_path": "",
        "authentication_results": ["mx.example.org; spf=pass; dkim=pass; dmarc=pass"],
        "received_spf": [],
        "received_headers": [],
    }
    res = analyze_headers(parsed)
    assert res["reply_to_mismatch"] is True
    assert res["display_name_spoof"] is True
    assert any(f["indicator"] == "reply_to_mismatch" for f in res["findings"])
    assert any(f["indicator"] == "display_name_spoof" for f in res["findings"])


def test_ipv6_and_private_relay_ip_separation() -> None:
    parsed = {
        "sender": "sender@example.com",
        "sender_address": "sender@example.com",
        "reply_to": "",
        "return_path": "",
        "authentication_results": [],
        "received_spf": [],
        "received_headers": [
            "from internal (127.0.0.1) by relay (10.0.0.5)",
            "from mail.external.org ([93.184.216.34]) by mx.example.com",
            "from ipv6.external.org ([2606:4700:4700::1111]) by mx.example.com",
        ],
    }
    res = analyze_headers(parsed)
    assert "127.0.0.1" in res["relay_ips"]
    assert "10.0.0.5" in res["relay_ips"]
    assert "127.0.0.1" not in res["public_relay_ips"]
    assert "10.0.0.5" not in res["public_relay_ips"]
    assert "93.184.216.34" in res["public_relay_ips"]
    assert "2606:4700:4700::1111" in res["public_relay_ips"]


def test_conflicting_auth_results_flagged() -> None:
    parsed = {
        "sender": "user@example.com",
        "sender_address": "user@example.com",
        "reply_to": "",
        "return_path": "",
        "authentication_results": [
            "real-mx.example.com; spf=fail; dkim=pass; dmarc=fail",
            "spoofed-header; spf=pass",
        ],
        "received_spf": [],
        "received_headers": [],
    }
    res = analyze_headers(parsed)
    assert res["spf"] == "fail"
    assert any(f["indicator"] == "spf_conflicting_headers" for f in res["findings"])


def test_dns_lookup_mocked(monkeypatch) -> None:
    import dns.resolver
    from unittest.mock import MagicMock

    mock_mx = MagicMock()
    mock_mx.exchange = "mail.example.com."
    mock_spf = MagicMock()
    mock_spf.strings = [b"v=spf1 include:_spf.example.com -all"]
    mock_dmarc = MagicMock()
    mock_dmarc.strings = [b"v=DMARC1; p=reject"]

    def fake_resolve(qname, rdtype):
        if rdtype == "MX":
            return [mock_mx]
        if qname.startswith("_dmarc."):
            return [mock_dmarc]
        return [mock_spf]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", lambda self, q, r: fake_resolve(q, r))

    parsed = {
        "sender": "user@example.com",
        "sender_address": "user@example.com",
        "reply_to": "",
        "return_path": "",
        "authentication_results": [],
        "received_spf": [],
        "received_headers": [],
    }
    res = analyze_headers(parsed, perform_dns_lookup=True)
    assert res["dns_lookup"]["mx"] == ["mail.example.com"]
    assert res["dns_lookup"]["spf_record"].startswith("v=spf1")
    assert res["dns_lookup"]["dmarc_record"].startswith("v=DMARC1")
