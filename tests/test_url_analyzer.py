"""Unit tests for src/url_analyzer.py."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from src.url_analyzer import analyze_url, defang_url, extract_urls, inspect_url


class TestUrlAnalyzer(unittest.TestCase):
    def test_extract_urls_deduplicates_and_strips_punctuation(self) -> None:
        text = (
            "Visit https://portal.example.com/login, "
            "or http://192.0.2.10/auth. Duplicate: https://portal.example.com/login)"
        )
        urls = extract_urls(text)
        self.assertEqual(len(urls), 2)
        self.assertIn("https://portal.example.com/login", urls)
        self.assertIn("http://192.0.2.10/auth", urls)

    def test_defang_url_neutralizes_scheme_and_hostname(self) -> None:
        self.assertEqual(
            defang_url("https://evil.example.com/login"),
            "hxxps://evil[.]example[.]com/login",
        )
        self.assertEqual(
            defang_url("HTTPS://Upper.Example.COM/Path"),
            "hxxps://Upper[.]Example[.]COM/Path",
        )
        self.assertEqual(
            defang_url("http://198.51.100.5/phish"),
            "hxxp://198[.]51[.]100[.]5/phish",
        )

    def test_inspect_url_flags_suspicious_indicators(self) -> None:
        ip_res = inspect_url("http://198.51.100.42/login")
        self.assertEqual(ip_res["hostname"], "198.51.100.42")
        self.assertIn("URL uses an IP address instead of a domain", ip_res["findings"])
        self.assertIn("URL does not use HTTPS", ip_res["findings"])
        self.assertIn("Potentially sensitive keyword found: login", ip_res["findings"])
        self.assertEqual(ip_res["defanged_url"], "hxxp://198[.]51[.]100[.]42/login")

        puny_res = inspect_url("https://user:pass@xn--pple-43d.com/verify")
        self.assertIn("URL contains embedded user information", puny_res["findings"])
        self.assertIn("Punycode domain detected", puny_res["findings"])
        self.assertIn("Potentially sensitive keyword found: verify", puny_res["findings"])

        long_url = "https://sub.example.com/" + ("a" * 210)
        long_res = inspect_url(long_url)
        self.assertEqual(long_res["registered_domain"], "example.com")
        self.assertIn("Unusually long URL", long_res["findings"])

    def test_inspect_url_handles_empty_or_invalid_url(self) -> None:
        empty_res = inspect_url("")
        self.assertIn("Invalid or missing hostname", empty_res["findings"])

    def test_analyze_url_offline_and_mocked_apis(self) -> None:
        offline = analyze_url("https://example.com/docs", use_apis=False)
        self.assertEqual(offline["virustotal"]["status"], "not_requested")
        self.assertEqual(offline["urlscan"]["status"], "not_requested")

        mock_vt = {"status": "success", "reputation": -10, "analysis_stats": {"malicious": 3}}
        mock_us = {"status": "success", "total_results": 1, "historical_scans": []}
        with (
            patch("src.url_analyzer.check_virustotal", return_value=mock_vt),
            patch("src.url_analyzer.check_urlscan", return_value=mock_us),
        ):
            online = analyze_url("https://example.com/login", use_apis=True)

        self.assertEqual(online["virustotal"]["status"], "success")
        self.assertEqual(online["virustotal"]["analysis_stats"]["malicious"], 3)
        self.assertEqual(online["urlscan"]["total_results"], 1)

    def test_check_virustotal_handles_missing_key_and_404(self) -> None:
        with patch("src.url_analyzer.VT_API_KEY", ""):
            from src.url_analyzer import check_virustotal

            res = check_virustotal("https://example.com")
            self.assertEqual(res["status"], "skipped")

        mock_resp = MagicMock(status_code=404)
        with (
            patch("src.url_analyzer.VT_API_KEY", "mock-key"),
            patch("src.url_analyzer.requests.get", return_value=mock_resp),
        ):
            from src.url_analyzer import check_virustotal

            res_404 = check_virustotal("https://example.com")
            self.assertEqual(res_404["status"], "not_found")

    def test_vt_domain_and_urlscan_submission_guard_and_rate_limit(self) -> None:
        from src.url_analyzer import check_virustotal_domain, get_urlscan_result, submit_urlscan
        import requests as req

        # Submission blocked without explicit confirmation
        blocked = submit_urlscan("https://example.com/login", confirm_submit=False)
        self.assertEqual(blocked["status"], "blocked_requires_confirmation")

        # Domain lookup success + rate limit handling
        ok_resp = MagicMock(status_code=200)
        ok_resp.json.return_value = {
            "data": {
                "attributes": {
                    "reputation": -15,
                    "last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 50, "undetected": 10},
                }
            }
        }
        rl_resp = MagicMock(status_code=429)

        with (
            patch("src.url_analyzer.VT_API_KEY", "mock-vt"),
            patch("src.url_analyzer.URLSCAN_API_KEY", "mock-us"),
            patch("src.url_analyzer.requests.get", side_effect=[ok_resp, rl_resp, req.Timeout("t")]),
        ):
            dom_res = check_virustotal_domain("evil-login.example")
            self.assertEqual(dom_res["status"], "success")
            self.assertEqual(dom_res["analysis_stats"]["malicious"], 4)

            rl_res = check_virustotal_domain("evil-login.example")
            self.assertEqual(rl_res["status"], "rate_limited")

            to_res = get_urlscan_result("12345678-1234-1234-1234-1234567890ab")
            self.assertEqual(to_res["status"], "timeout")

        # Confirmed URLScan private submission
        sub_resp = MagicMock(status_code=200)
        sub_resp.json.return_value = {
            "uuid": "12345678-1234-1234-1234-1234567890ab",
            "result": "https://urlscan.io/result/12345678/",
            "visibility": "private",
        }
        with (
            patch("src.url_analyzer.URLSCAN_API_KEY", "mock-us"),
            patch("src.url_analyzer.requests.post", return_value=sub_resp),
        ):
            sub_res = submit_urlscan("https://example.com/login", confirm_submit=True)
            self.assertEqual(sub_res["status"], "submitted")
            self.assertEqual(sub_res["visibility"], "private")


if __name__ == "__main__":
    unittest.main(verbosity=2)
