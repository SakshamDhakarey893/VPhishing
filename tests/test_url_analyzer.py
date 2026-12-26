"""Unit tests for src/url_analyzer.py."""

from __future__ import annotations

from src.url_analyzer import analyze_urls, defang_url


def test_defang_url() -> None:
    assert defang_url("https://evil.example.com/login") == "hxxps://evil[.]example[.]com/login"
    assert defang_url("http://192.0.2.1/phish") == "hxxp://192[.]0[.]2[.]1/phish"


def test_suspicious_url_indicators() -> None:
    urls = [
        "http://198.51.100.42/login",
        "https://paypa1-secure.xyz/verify/account",
        "https://bit.ly/3phish",
        "https://trusted-portal.example.com/docs",
    ]
    html_links = [
        {"text": "https://paypal.com", "href": "https://paypa1-secure.xyz/verify/account"}
    ]

    res = analyze_urls(urls, html_links=html_links)
    assert res["total_urls"] == 4
    assert len(res["suspicious_urls"]) == 3

    by_url = {item["url"]: item for item in res["analyzed_urls"]}
    assert "ip_based_url" in by_url["http://198.51.100.42/login"]["flags"]
    assert "non_https" in by_url["http://198.51.100.42/login"]["flags"]
    assert "suspicious_tld" in by_url["https://paypa1-secure.xyz/verify/account"]["flags"]
    assert "anchor_text_mismatch" in by_url["https://paypa1-secure.xyz/verify/account"]["flags"]
    assert "url_shortener" in by_url["https://bit.ly/3phish"]["flags"]
    assert by_url["https://trusted-portal.example.com/docs"]["is_suspicious"] is False


def test_defang_url_case_insensitive() -> None:
    assert defang_url("HTTPS://Evil.COM/Login") == "hxxps://Evil[.]COM/Login"


def test_punycode_userinfo_subdomain_spoof_and_official_domains() -> None:
    urls = [
        "https://xn--pple-43d.com/signin",
        "https://trusted.com@attacker.xyz:8443/login",
        "https://paypal.com.evil-host.top/verify",
        "https://amazon.co.uk/orders",
    ]
    res = analyze_urls(urls)
    by_url = {u["url"]: u for u in res["analyzed_urls"]}

    assert "punycode_idn" in by_url["https://xn--pple-43d.com/signin"]["flags"]
    assert "userinfo_obfuscation" in by_url["https://trusted.com@attacker.xyz:8443/login"]["flags"]
    assert "non_standard_port" in by_url["https://trusted.com@attacker.xyz:8443/login"]["flags"]
    assert "lookalike_domain:paypal" in by_url["https://paypal.com.evil-host.top/verify"]["flags"]
    assert by_url["https://amazon.co.uk/orders"]["is_suspicious"] is False
