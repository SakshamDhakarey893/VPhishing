"""Unit and Streamlit AppTest verification for case_store and app.py."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from src import case_store


def test_validate_uploaded_eml_checks(tmp_path: Path) -> None:
    valid_bytes = Path("samples/phishing/test_email.eml").read_bytes()
    meta = case_store.validate_uploaded_eml("test_email.eml", valid_bytes, "message/rfc822")
    assert meta["safe_filename"] == "test_email.eml"
    assert len(meta["email_sha256"]) == 64

    with pytest.raises(ValueError, match="Only .eml"):
        case_store.validate_uploaded_eml("payload.exe", b"MZ123", "application/octet-stream")

    with pytest.raises(ValueError, match="empty"):
        case_store.validate_uploaded_eml("empty.eml", b"", "message/rfc822")

    with pytest.raises(ValueError, match="size limit"):
        case_store.validate_uploaded_eml("big.eml", b"A" * 2048, "message/rfc822", max_size_bytes=1024)

    with pytest.raises(ValueError, match="Malformed email"):
        case_store.validate_uploaded_eml("bad.eml", b"not-an-email-without-headers", "text/plain")


def test_case_persistence_separate_case_ids_and_verdicts(tmp_path: Path) -> None:
    db_file = tmp_path / "cases.db"
    sample_report = {
        "email_file": "sample.eml",
        "header_analysis": {"sender": "alert@example.com"},
        "url_analysis": [],
        "attachment_analysis": {"total_attachments": 0, "attachments": []},
        "ioc_results": {
            "urls": ["https://example.com/verify"],
            "domains": ["example.com"],
            "ip_addresses": [],
            "email_addresses": ["alert@example.com"],
            "sha256_hashes": [],
        },
        "risk_assessment": {
            "risk_score": 20,
            "priority": "MEDIUM",
            "reasons": ["Suspicious URL characteristics: +10"],
            "verdict": "Pending analyst review",
        },
    }

    cid_1 = case_store.save_case(
        sample_report, "sample1.eml", "1" * 64, analyst="alice", external_intel_enabled=False, db_path=db_file
    )
    cid_2 = case_store.save_case(
        sample_report, "sample2.eml", "2" * 64, analyst="bob", external_intel_enabled=True, db_path=db_file
    )

    assert cid_1 != cid_2
    assert cid_1.startswith("CASE-")
    assert len(case_store.list_cases(db_path=db_file)) == 2

    updated = case_store.update_case_verdict(
        cid_1, verdict="Suspicious", analyst_notes="Confirmed lure text", analyst="alice", db_path=db_file
    )
    assert updated is True
    rec = case_store.get_case(cid_1, db_path=db_file)
    assert rec["verdict"] == "Suspicious"
    assert rec["analyst_notes"] == "Confirmed lure text"
    assert case_store.get_case(cid_2, db_path=db_file)["verdict"] == "Pending analyst review"

    assert len(case_store.list_all_iocs(case_id=cid_1, ioc_type="urls", db_path=db_file)) == 1
    assert case_store.sanitize_csv_cell("=cmd|' /C calc'!A0").startswith("'=")


def test_streamlit_apptest_navigation_and_upload_flow(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "app_cases.db"
    log_file = tmp_path / "app.log"
    sample_bytes = Path("samples/phishing/test_email.eml").read_bytes()
    app_path = Path(__file__).resolve().parent.parent / "app.py"

    monkeypatch.setenv("VPHISHING_CASE_DB_PATH", str(db_file))
    monkeypatch.setenv("VPHISHING_LOG_PATH", str(log_file))

    at = AppTest.from_file(app_path, default_timeout=10).run()
    assert not at.exception
    assert at.info[0].value.startswith("No persisted investigations yet")

    # Navigate to Email Investigation and verify external disclosure warning + upload
    at.sidebar.radio(key="nav_page").set_value("Email Investigation").run()
    assert not at.exception

    at.checkbox(key="enable_external_apis").check().run()
    assert any("third-party APIs" in w.value for w in at.warning)
    assert at.button(key="start_investigation_btn").disabled is True

    at.checkbox(key="confirm_external_disclosure").check().run()
    # Upload valid sample .eml (disable external lookup for offline test)
    at.checkbox(key="enable_external_apis").uncheck().run()
    at.get("file_uploader")[0].upload("test_email.eml", sample_bytes).run()
    at.button(key="start_investigation_btn").click().run()
    assert not at.exception
    assert any("Investigation saved under CASE-" in s.value for s in at.success)

    # Navigate back to Dashboard and assign analyst verdict
    at.sidebar.radio(key="nav_page").set_value("Dashboard").run()
    assert not at.exception
    at.selectbox(key="verdict_select").select("Suspicious")
    at.text_area(key="verdict_notes_input").set_value("Verified synthetic phishing sample")
    at.form_submit_button[0].click().run()
    assert not at.exception

    cases = case_store.list_cases(db_path=db_file)
    assert len(cases) == 1
    assert cases[0]["verdict"] == "Suspicious"

    # Navigate to IOC Tracker and Reports
    at.sidebar.radio(key="nav_page").set_value("IOC Tracker").run()
    assert not at.exception
    assert len(at.dataframe) >= 1

    at.sidebar.radio(key="nav_page").set_value("Reports").run()
    assert not at.exception
    assert any("Report is ready for export" in s.value for s in at.success)
