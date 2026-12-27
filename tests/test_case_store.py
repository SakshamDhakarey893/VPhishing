
from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest

from contextlib import closing
from pathlib import Path

# Allow tests to import modules from src/
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_PATH = PROJECT_ROOT / "src"

if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from case_store import (
    VALID_VERDICTS,
    build_structured_report,
    correlate_iocs,
    init_case_db,
    is_valid_domain,
    is_valid_ipv4,
    is_valid_sha256,
    is_valid_url,
    list_cases,
    get_case,
    list_all_iocs,
    save_case,
    update_case_verdict,
    validate_uploaded_eml,
    sanitize_csv_cell,
)


class TestVPhishingCaseStore(unittest.TestCase):

    def setUp(self):
        """Create an isolated temporary database for each test."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_vphishing.db"

        init_case_db(self.db_path)

        self.sample_report = {
            "header_analysis": {
                "sender": "security@example.com"
            },
            "risk_assessment": {
                "risk_score": 55,
                "priority": "HIGH",
                "verdict": "Pending analyst review",
                "reasons": ["SPF failure", "Suspicious URL"]
            },
            "ioc_results": {
                "urls": ["https://example.com/verify"],
                "domains": ["example.com"],
                "email_addresses": ["security@example.com"],
                "ip_addresses": [],
                "sha256_hashes": []
            }
        }

    def tearDown(self):
        """Remove the temporary database after each test."""
        self.temp_dir.cleanup()

    def create_case(self):
        return save_case(
            report=self.sample_report,
            safe_filename="test_email.eml",
            email_sha256="a" * 64,
            analyst="test-analyst",
            external_intel_enabled=False,
            db_path=self.db_path
        )

    def test_database_initialization(self):
        """Verify that required tables are created."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }

        self.assertIn("cases", tables)
        self.assertIn("case_iocs", tables)

    def test_save_and_retrieve_case(self):
        """Verify that a case can be saved and retrieved."""
        case_id = self.create_case()

        case = get_case(case_id, self.db_path)

        self.assertIsNotNone(case)
        self.assertEqual(case["filename"], "test_email.eml")
        self.assertEqual(case["risk_score"], 55)
        self.assertEqual(case["priority"], "HIGH")
        self.assertIn("report", case)

    def test_case_history(self):
        """Verify that saved cases appear in investigation history."""
        self.create_case()

        cases = list_cases(db_path=self.db_path)

        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["analyst"], "test-analyst")

    def test_ioc_storage(self):
        """Verify that extracted IOCs are stored with their case."""
        case_id = self.create_case()

        iocs = list_all_iocs(
            case_id=case_id,
            db_path=self.db_path
        )

        values = [item["ioc_value"] for item in iocs]

        self.assertIn("example.com", values)
        self.assertIn("https://example.com/verify", values)

    def test_update_analyst_verdict(self):
        """Verify that analyst verdicts and notes are saved."""
        case_id = self.create_case()

        result = update_case_verdict(
            case_id=case_id,
            verdict="Malicious",
            analyst_notes="Confirmed malicious during testing.",
            analyst="test-analyst",
            db_path=self.db_path
        )

        case = get_case(case_id, self.db_path)

        self.assertTrue(result)
        self.assertEqual(case["verdict"], "Malicious")
        self.assertEqual(
            case["analyst_notes"],
            "Confirmed malicious during testing."
        )

    def test_invalid_verdict_rejected(self):
        """Verify that unsupported analyst verdicts are rejected."""
        case_id = self.create_case()

        with self.assertRaises(ValueError):
            update_case_verdict(
                case_id=case_id,
                verdict="Unknown",
                analyst_notes="Invalid test",
                analyst="test-analyst",
                db_path=self.db_path
            )

        self.assertEqual(len(VALID_VERDICTS), 5)

    def test_valid_email_upload(self):
        """Verify that a valid .eml upload is accepted."""
        email_bytes = (
            b"From: sender@example.com\r\n"
            b"To: analyst@example.com\r\n"
            b"Subject: Test Email\r\n"
            b"\r\n"
            b"This is a harmless test email."
        )

        result = validate_uploaded_eml(
            filename="test_email.eml",
            raw_bytes=email_bytes
        )

        self.assertEqual(result["safe_filename"], "test_email.eml")
        self.assertEqual(len(result["email_sha256"]), 64)

    def test_invalid_file_extension_rejected(self):
        """Verify that non-EML uploads are rejected."""
        with self.assertRaises(ValueError):
            validate_uploaded_eml(
                filename="malware.exe",
                raw_bytes=b"harmless test data"
            )

    def test_csv_formula_injection_protection(self):
        """Verify that dangerous spreadsheet formulas are neutralized."""
        dangerous_value = "=SUM(1+1)"
        safe_value = sanitize_csv_cell(dangerous_value)

        self.assertEqual(safe_value, "'=SUM(1+1)")

    def test_missing_case_returns_none(self):
        """Verify that an unknown case ID returns None."""
        result = get_case("CASE-DOES-NOT-EXIST", self.db_path)

        self.assertIsNone(result)

    def test_path_traversal_and_ioc_validators(self):
        """Verify path traversal rejection and URL/domain/IP/SHA-256 validators."""
        with self.assertRaises(ValueError):
            validate_uploaded_eml("../evil.eml", b"From: a@b.com\r\n\r\nhi")

        self.assertTrue(is_valid_url("https://example.com/path"))
        self.assertFalse(is_valid_url("javascript:alert(1)"))
        self.assertTrue(is_valid_domain("sub.example.com"))
        self.assertFalse(is_valid_domain("not_a_domain"))
        self.assertTrue(is_valid_ipv4("203.0.113.10"))
        self.assertFalse(is_valid_ipv4("999.999.999.999"))
        self.assertTrue(is_valid_sha256("a" * 64))
        self.assertFalse(is_valid_sha256("short"))

    def test_ioc_correlation_and_structured_report(self):
        """Verify cross-case IOC correlation and structured report generation."""
        cid1 = self.create_case()
        cid2 = save_case(
            report=self.sample_report,
            safe_filename="second_email.eml",
            email_sha256="b" * 64,
            analyst="analyst-two",
            external_intel_enabled=False,
            db_path=self.db_path,
        )

        correlations = correlate_iocs(case_id=cid1, db_path=self.db_path)
        shared_values = {c["ioc_value"] for c in correlations}
        self.assertIn("https://example.com/verify", shared_values)
        self.assertTrue(all(cid2 in c["related_case_ids"] for c in correlations))
        self.assertTrue(
            all("supporting correlation" in c["correlation_note"] for c in correlations)
        )

        case_rec = get_case(cid1, self.db_path)
        structured = build_structured_report(case_rec, db_path=self.db_path)
        self.assertEqual(structured["case_id"], cid1)
        self.assertEqual(structured["email_sender"], "security@example.com")
        self.assertEqual(structured["risk_score"], 55)
        self.assertTrue(structured["correlated_iocs"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
