"""Unit tests for src/email_triage.py, src/ioc_extractor.py, and main.py."""

from __future__ import annotations

import csv
import json
import os
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

import main as cli_main
from src.email_triage import calculate_risk, run_triage, save_report
from src.ioc_extractor import extract_iocs, save_csv, save_json


class TestTriageAndIocExtractor(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_calculate_risk_scoring_and_priority(self) -> None:
        headers = {
            "observations": [
                "SPF authentication failure detected.",
                "DMARC authentication failure detected.",
                "From and Return-Path domains differ. Investigate whether this is expected.",
            ]
        }
        urls = [
            {
                "static_analysis": {"findings": ["Potentially sensitive keyword found: login"]},
                "virustotal": {"analysis_stats": {"malicious": 4}},
            }
        ]
        attachments = {
            "attachments": [
                {
                    "findings": [
                        "Filename extension does not match detected file signature",
                        "Multiple filename extensions detected",
                    ],
                    "virustotal": {"analysis_stats": {"malicious": 2}},
                }
            ]
        }

        risk = calculate_risk(headers, urls, attachments)
        self.assertGreaterEqual(risk["risk_score"], 75)
        self.assertLessEqual(risk["risk_score"], 100)
        self.assertEqual(risk["priority"], "CRITICAL")
        self.assertEqual(risk["verdict"], "Pending analyst review")

        clean = calculate_risk({"observations": []}, [], {"attachments": []})
        self.assertEqual(clean["risk_score"], 0)
        self.assertEqual(clean["priority"], "LOW")

    def test_extract_iocs_deduplication_and_exports(self) -> None:
        msg = EmailMessage()
        msg["From"] = "attacker@evil.example.xyz"
        msg["To"] = "analyst@example.com"
        msg["Subject"] = "IOC extraction test"
        msg.set_content(
            "Links: https://evil.example.xyz/login https://evil.example.xyz/login "
            "IP: 203.0.113.55 Email: attacker@evil.example.xyz "
            "Hash: " + ("a" * 64)
        )
        msg.add_attachment(b"%PDF-1.4 payload", maintype="application", subtype="pdf", filename="a.pdf")
        eml_path = self.tmp_path / "ioc.eml"
        eml_path.write_bytes(msg.as_bytes())

        iocs = extract_iocs(eml_path)
        self.assertEqual(iocs["urls"], ["https://evil.example.xyz/login"])
        self.assertIn("203.0.113.55", iocs["ip_addresses"])
        self.assertIn("evil.example.xyz", iocs["domains"])
        self.assertEqual(len(iocs["sha256_hashes"]), 2)

        json_path = self.tmp_path / "out" / "iocs.json"
        csv_path = self.tmp_path / "out" / "iocs.csv"
        save_json(iocs, json_path)
        save_csv(iocs, csv_path)
        self.assertEqual(json.loads(json_path.read_text(encoding="utf-8"))["urls"], iocs["urls"])
        with csv_path.open("r", encoding="utf-8") as handle:
            rows = list(csv.reader(handle))
        self.assertEqual(rows[0], ["IOC Type", "IOC Value"])

    def test_run_triage_end_to_end_and_save_report(self) -> None:
        report = run_triage("samples/phishing/test_email.eml", use_apis=False)
        self.assertIn("risk_assessment", report)
        self.assertIn("ioc_results", report)

        out = self.tmp_path / "report.json"
        save_report(report, out)
        loaded = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(loaded["email_file"], "test_email.eml")

    def test_run_triage_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            run_triage(self.tmp_path / "nonexistent.eml", use_apis=False)

    def test_cli_main_missing_and_valid_file(self) -> None:
        self.assertEqual(cli_main.main(["analyze", str(self.tmp_path / "missing.eml")]), 1)

        prev_url = os.environ.pop("DATABASE_URL", None)
        prev_env = os.environ.pop("VPHISHING_ENV", None)
        try:
            with patch("src.case_store.DEFAULT_DB_PATH", self.tmp_path / "cli_cases.db"):
                rc = cli_main.main(["analyze", "samples/phishing/test_email.eml"])
            self.assertEqual(rc, 0)
        finally:
            if prev_url is not None:
                os.environ["DATABASE_URL"] = prev_url
            if prev_env is not None:
                os.environ["VPHISHING_ENV"] = prev_env


if __name__ == "__main__":
    unittest.main(verbosity=2)
