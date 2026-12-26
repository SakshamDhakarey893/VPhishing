"""Unit and integration tests for classifier, threat intel mocks, IOCs, CLI, and Flask app."""

from __future__ import annotations

import csv
import json
import re
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import MagicMock

import requests

import main as cli_main
from app import create_app
from src.classifier import classify_email
from src.database import get_dashboard_stats, list_iocs, save_investigation
from src.ioc_extractor import extract_iocs
from src.report_generator import (
    export_report_csv,
    export_report_html,
    export_report_json,
    run_investigation_pipeline,
)
from src.threat_intel import ThreatIntelClient


def _extract_csrf_token(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert match, "Expected csrf_token hidden input in HTML form"
    return match.group(1)


def test_benign_classification_with_valid_auth() -> None:
    parsed = {"subject": "Weekly Newsletter", "plain_body": "Read our notes.", "html_text_preview": ""}
    headers = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "reply_to_mismatch": False, "return_path_mismatch": False, "display_name_spoof": False}
    urls = {"analyzed_urls": [{"url": "https://company.example.com/news", "defanged_url": "hxxps://company[.]example[.]com/news", "flags": []}]}
    atts = {"attachments": []}

    res = classify_email(parsed, headers, urls, atts)
    assert res["verdict"] == "Benign"
    assert res["risk_score"] < 15


def test_none_auth_not_marked_benign() -> None:
    parsed = {"subject": "Hello", "plain_body": "Plain text only.", "html_text_preview": ""}
    headers = {"spf": "none", "dkim": "none", "dmarc": "none", "reply_to_mismatch": False, "return_path_mismatch": False, "display_name_spoof": False}
    urls = {"analyzed_urls": []}
    atts = {"attachments": []}

    res = classify_email(parsed, headers, urls, atts)
    assert res["verdict"] == "Inconclusive"


def test_inconclusive_when_auth_missing_and_weak_signal_only() -> None:
    parsed = {"subject": "Account Verification", "plain_body": "Visit http://example.com", "html_text_preview": ""}
    headers = {"spf": "missing", "dkim": "missing", "dmarc": "missing", "reply_to_mismatch": False, "return_path_mismatch": False, "display_name_spoof": False}
    urls = {"analyzed_urls": [{"url": "http://example.com", "defanged_url": "hxxp://example[.]com", "flags": ["non_https"]}]}
    atts = {"attachments": []}

    res = classify_email(parsed, headers, urls, atts)
    assert res["verdict"] == "Inconclusive"
    assert res["verdict"] != "Malicious"


def test_malicious_classification_with_mocked_vt_and_heuristics() -> None:
    parsed = {"subject": "Urgent Password Reset", "plain_body": "Reset now", "html_text_preview": ""}
    headers = {"spf": "fail", "dkim": "missing", "dmarc": "fail", "reply_to_mismatch": True, "return_path_mismatch": False, "display_name_spoof": True}
    urls = {"analyzed_urls": [{"url": "https://paypa1.xyz/login", "defanged_url": "hxxps://paypa1[.]xyz/login", "flags": ["lookalike_domain:paypal", "suspicious_tld"]}]}
    atts = {"attachments": []}
    intel = {
        "url_results": [
            {"provider": "virustotal", "indicator_type": "url", "indicator": "https://paypa1.xyz/login", "status": "ok", "stats": {"malicious": 9, "suspicious": 1}}
        ]
    }

    res = classify_email(parsed, headers, urls, atts, threat_intel=intel)
    assert res["verdict"] == "Malicious"
    assert res["confirmed_intel_count"] == 1
    assert res["risk_score"] >= 80


def test_duplicate_ioc_extraction_db_dedup_and_csv_formula_sanitization(tmp_path: Path) -> None:
    parsed = {
        "subject": "=cmd|' /C calc'!A0",
        "sender": "attacker@evil.example.xyz",
        "reply_to": "attacker@evil.example.xyz",
        "return_path": "attacker@evil.example.xyz",
        "plain_body": "Contact attacker@evil.example.xyz at https://evil.example.xyz/login",
        "html_text_preview": "",
    }
    headers = {
        "sender_domain": "evil.example.xyz",
        "reply_to_domain": "evil.example.xyz",
        "return_path_domain": "evil.example.xyz",
        "public_relay_ips": ["203.0.113.10"],
    }
    urls = {
        "analyzed_urls": [
            {"url": "https://evil.example.xyz/login", "host": "evil.example.xyz", "is_ip": False, "is_suspicious": True, "flags": ["suspicious_tld"]},
            {"url": "https://evil.example.xyz/login", "host": "evil.example.xyz", "is_ip": False, "is_suspicious": True, "flags": ["suspicious_tld"]},
        ]
    }
    atts = {
        "attachments": [
            {"safe_filename": "a.pdf", "sha256": "a" * 64, "flags": [], "is_suspicious": False},
            {"safe_filename": "b.pdf", "sha256": "a" * 64, "flags": [], "is_suspicious": False},
        ]
    }

    iocs = extract_iocs(parsed, headers, urls, atts)
    keys = [(i["ioc_type"], i["ioc_value"]) for i in iocs]
    assert len(keys) == len(set(keys))

    db_file = tmp_path / "test.db"
    csv_file = tmp_path / "iocs.csv"
    report = {
        "investigation_timestamp": "2026-12-17T00:00:00Z",
        "email_metadata": {"source_file": "dup.eml", "subject": "=cmd|' /C calc'!A0", "sender": "attacker@evil.example.xyz", "recipient": "user@example.com"},
        "classification": {"verdict": "Suspicious", "risk_score": 30, "confidence": "medium", "reasons": ["+formula"]},
        "iocs": iocs,
    }
    save_investigation(report, db_path=db_file, csv_path=csv_file)
    save_investigation(report, db_path=db_file, csv_path=csv_file)
    stored = list_iocs(db_path=db_file)
    assert len(stored) == len(iocs)

    # Verify search, filtering, and dashboard stats
    assert len(list_iocs(ioc_type="ip", db_path=db_file)) == 1
    assert len(list_iocs(search="evil.example.xyz", db_path=db_file)) >= 2
    stats = get_dashboard_stats(db_path=db_file)
    assert stats["total_emails"] == 2
    assert stats["suspicious_emails"] == 2

    # Verify CSV formula neutralization in ioc_tracker.csv
    with csv_file.open("r", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["email_subject"].startswith("'=")


def test_threat_intel_errors_rate_limits_and_submission_guard() -> None:
    offline_client = ThreatIntelClient(vt_api_key="", urlscan_api_key="your_urlscan_api_key")
    res_offline = offline_client.enrich_investigation(
        urls=["https://example.com"],
        domains=["example.com"],
        hashes=["0" * 64],
        allow_external_lookup=True,
    )
    assert res_offline["mode"] == "offline"
    assert res_offline["hash_results"][0]["status"] == "not_configured"
    assert res_offline["urlscan_results"][0]["status"] == "not_configured"

    # Blocked URLScan submission without explicit approval
    blocked = offline_client.urlscan_submit_url("https://example.com", allow_submission=False)
    assert blocked["status"] == "blocked_requires_approval"

    mock_session = MagicMock()
    client = ThreatIntelClient(vt_api_key="real-key-mock", urlscan_api_key="real-us-key", timeout=1, session=mock_session)

    # Timeout
    mock_session.get.side_effect = requests.Timeout("timed out")
    assert client.vt_lookup_file_hash("b" * 64)["status"] == "timeout"

    # Rate limit (429), auth error (401), not found (404), and OK responses
    resp_429 = MagicMock(status_code=429)
    resp_401 = MagicMock(status_code=401)
    resp_404 = MagicMock(status_code=404)
    resp_ok_domain = MagicMock(status_code=200)
    resp_ok_domain.json.return_value = {"data": {"attributes": {"last_analysis_stats": {"malicious": 4}, "reputation": -40}}}
    resp_ok_urlscan = MagicMock(status_code=200)
    resp_ok_urlscan.json.return_value = {"results": [{"result": "https://urlscan.io/result/mock/", "verdicts": {"overall": {"malicious": True}}}]}

    mock_session.get.side_effect = [resp_429, resp_401, resp_404, resp_ok_domain, resp_ok_urlscan]
    assert client.vt_lookup_url("https://bad.example.com")["status"] == "rate_limited"
    assert client.vt_lookup_domain("bad.example.com")["status"] == "auth_error"
    assert client.vt_lookup_file_hash("d" * 64)["status"] == "not_found"
    dom_res = client.vt_lookup_domain("bad.example.com")
    assert dom_res["status"] == "ok" and dom_res["reputation"] == -40
    us_res = client.urlscan_search_url('https://bad.example.com/?q="test"')
    assert us_res["status"] == "ok" and us_res["malicious"] is True


def test_flask_dashboard_csrf_upload_cleanup_and_xss_escaping(tmp_path: Path) -> None:
    uploads_dir = tmp_path / "uploads"
    app = create_app(
        {
            "TESTING": True,
            "UPLOAD_FOLDER": uploads_dir,
            "REPORTS_FOLDER": tmp_path / "reports",
            "DATA_FOLDER": tmp_path / "data",
            "DB_PATH": tmp_path / "data" / "vphishing.db",
            "IOC_CSV_PATH": tmp_path / "data" / "ioc_tracker.csv",
            "VT_API_KEY": "super-secret-vt-key-should-never-leak",
            "URLSCAN_API_KEY": "",
            "MAX_CONTENT_LENGTH": 1024 * 1024,
        }
    )
    client = app.test_client()

    # POST without CSRF token must fail with 403
    no_csrf_resp = client.post("/iocs", data={"ioc_type": "domain", "ioc_value": "evil.xyz"})
    assert no_csrf_resp.status_code == 403

    # Fetch CSRF token from /analyze
    analyze_get = client.get("/analyze")
    assert analyze_get.status_code == 200
    assert "Content-Security-Policy" in analyze_get.headers
    csrf = _extract_csrf_token(analyze_get.get_data(as_text=True))

    # Create synthetic phishing .eml containing <script> XSS attempt
    msg = EmailMessage()
    msg["From"] = "PayPal Security <alert@evil-paypa1.xyz>"
    msg["To"] = "victim@example.com"
    msg["Reply-To"] = "harvest@drop.top"
    msg["Subject"] = "<script>alert('xss')</script> Urgent Verify"
    msg["Authentication-Results"] = "mx.example.com; spf=fail; dkim=fail; dmarc=fail"
    msg.set_content("Verify now at https://paypa1-login.xyz/verify <script>alert(1)</script>")

    eml_file = tmp_path / "xss_phish.eml"
    eml_file.write_bytes(msg.as_bytes())

    with eml_file.open("rb") as f:
        resp = client.post(
            "/analyze",
            data={"csrf_token": csrf, "email_file": (f, "xss_phish.eml")},
            content_type="multipart/form-data",
        )

    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Malicious" in body
    assert "<script>alert('xss')</script>" not in body
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in body
    assert "super-secret-vt-key-should-never-leak" not in body
    # Uploaded raw .eml file must be cleaned up after parsing
    assert list(uploads_dir.iterdir()) == []

    # Reject non-.eml upload
    bad_file = tmp_path / "malware.exe"
    bad_file.write_bytes(b"MZtest")
    with bad_file.open("rb") as f:
        bad_resp = client.post(
            "/analyze",
            data={"csrf_token": csrf, "email_file": (f, "malware.exe")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
    assert "Only .eml email files are supported" in bad_resp.get_data(as_text=True)

    # Reject oversized upload (>1 MB test limit)
    huge_file = tmp_path / "huge.eml"
    huge_file.write_bytes(b"A" * (1024 * 1024 + 100))
    with huge_file.open("rb") as f:
        huge_resp = client.post(
            "/analyze",
            data={"csrf_token": csrf, "email_file": (f, "huge.eml")},
            content_type="multipart/form-data",
        )
    assert huge_resp.status_code == 413

    # Manual IOC validation + duplicate handling
    iocs_get = client.get("/iocs")
    iocs_csrf = _extract_csrf_token(iocs_get.get_data(as_text=True))
    bad_ioc = client.post(
        "/iocs",
        data={"csrf_token": iocs_csrf, "ioc_type": "invalid_type", "ioc_value": "foo"},
        follow_redirects=True,
    )
    assert "Invalid IOC type selected" in bad_ioc.get_data(as_text=True)

    # Check dashboard, history, settings, and report exports
    assert client.get("/dashboard").status_code == 200
    assert client.get("/history").status_code == 200
    settings_html = client.get("/settings").get_data(as_text=True)
    assert "super-secret-vt-key-should-never-leak" not in settings_html
    assert client.get("/report/1/export/json").status_code == 200
    assert client.get("/report/1/export/csv").status_code == 200
    assert client.get("/report/1/export/html").status_code == 200

    # Pipeline + report exporter direct verification
    report = run_investigation_pipeline(eml_file)
    j_out = export_report_json(report, tmp_path / "out.json")
    c_out = export_report_csv(report, tmp_path / "out.csv")
    h_out = export_report_html(report, tmp_path / "out.html")
    assert json.loads(j_out.read_text(encoding="utf-8"))["verdict"] == "Malicious"
    assert "IOC" in c_out.read_text(encoding="utf-8")
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in h_out.read_text(encoding="utf-8")


def test_cli_analyze_and_missing_file_exit_code(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(cli_main.Config, "DB_PATH", tmp_path / "cli.db")
    monkeypatch.setattr(cli_main.Config, "IOC_CSV_PATH", tmp_path / "cli.csv")
    monkeypatch.setattr(cli_main.Config, "REPORTS_FOLDER", tmp_path / "reports")

    # Missing file returns non-zero cleanly without uncaught traceback
    assert cli_main.main(["analyze", str(tmp_path / "missing.eml")]) == 1

    # Valid sample runs and exports all formats
    rc = cli_main.main(["analyze", "samples/phishing/test_email.eml", "--export", "all"])
    assert rc == 0
    assert (tmp_path / "reports" / "report_1_test_email.json").exists()
    assert (tmp_path / "reports" / "report_1_test_email.csv").exists()
    assert (tmp_path / "reports" / "report_1_test_email.html").exists()
