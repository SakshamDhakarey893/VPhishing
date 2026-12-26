"""Unit tests for src/attachment_analyzer.py."""

from __future__ import annotations

from src.attachment_analyzer import analyze_attachments


def test_suspicious_file_extensions_and_magic_mismatch() -> None:
    attachments = [
        {
            "filename": "invoice.pdf.exe",
            "content_type": "application/octet-stream",
            "size_bytes": 16,
            "payload_bytes": b"MZ\x90\x00fakepeheader",
        },
        {
            "filename": "statement.pdf",
            "content_type": "application/pdf",
            "size_bytes": 24,
            "payload_bytes": b"MZ\x90\x00disguised_executable",
        },
        {
            "filename": "login.html",
            "content_type": "text/html",
            "size_bytes": 48,
            "payload_bytes": b"<html><script>atob('abc')</script></html>",
        },
    ]

    res = analyze_attachments(attachments)
    assert res["total_attachments"] == 3
    assert len(res["suspicious_attachments"]) == 3

    first, second, third = res["attachments"]
    assert "double_extension" in first["flags"]
    assert "high_risk_extension:.exe" in first["flags"]
    assert "magic_pe_mismatch" in second["flags"]
    assert "fake_pdf_extension" in second["flags"]
    assert "html_smuggling_or_script_indicators" in third["flags"]


def test_clean_pdf_attachment() -> None:
    attachments = [
        {
            "filename": "receipt.pdf",
            "content_type": "application/pdf",
            "size_bytes": 15,
            "payload_bytes": b"%PDF-1.7\n1 0 obj",
        }
    ]
    res = analyze_attachments(attachments)
    assert res["total_attachments"] == 1
    assert res["suspicious_attachments"] == []
    assert res["attachments"][0]["magic_type"] == "pdf"
    assert len(res["hashes"][0]) == 64


def test_zip_and_ooxml_macro_inspection_past_256kb() -> None:
    import io
    import zipfile

    # Build a valid ZIP/DOCM > 262 KB where vbaProject.bin sits past 256 KB
    buf_docm = io.BytesIO()
    with zipfile.ZipFile(buf_docm, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("word/document.xml", b"A" * 280000)
        zf.writestr("word/vbaProject.bin", b"macrobytes")

    buf_zip = io.BytesIO()
    with zipfile.ZipFile(buf_zip, "w") as zf:
        zf.writestr("invoice.pdf.exe", b"MZtest")

    attachments = [
        {
            "filename": "contract.docm",
            "content_type": "application/vnd.ms-word.document.macroEnabled.12",
            "payload_bytes": buf_docm.getvalue(),
        },
        {
            "filename": "bundle.zip",
            "content_type": "application/zip",
            "payload_bytes": buf_zip.getvalue(),
        },
    ]

    res = analyze_attachments(attachments)
    assert res["total_attachments"] == 2
    assert "office_macro_vbaproject" in res["attachments"][0]["flags"]
    assert "archive_contains_high_risk_file" in res["attachments"][1]["flags"]
