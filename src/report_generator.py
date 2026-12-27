"""Investigation report assembly and export (JSON, CSV, escaped HTML)."""

from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.attachment_analyzer import analyze_attachments
from src.classifier import classify_email
from src.case_store import sanitize_csv_cell
from src.email_parser import parse_email_file
from src.header_analyzer import analyze_headers
from src.ioc_extractor import extract_iocs
from src.threat_intel import ThreatIntelClient
from src.url_analyzer import analyze_urls


def _sanitized_metadata(parsed_email: dict[str, Any]) -> dict[str, Any]:
    """Extract serializable email metadata without raw attachment bytes."""
    plain_body = parsed_email.get("plain_body", "") or ""
    html_preview = parsed_email.get("html_text_preview", "") or ""
    return {
        "source_file": parsed_email.get("source_file", "unknown.eml"),
        "sender": parsed_email.get("sender", ""),
        "sender_address": parsed_email.get("sender_address", ""),
        "recipient": parsed_email.get("recipient", ""),
        "recipients": parsed_email.get("recipients", []),
        "cc": parsed_email.get("cc", ""),
        "subject": parsed_email.get("subject", ""),
        "date": parsed_email.get("date", ""),
        "message_id": parsed_email.get("message_id", ""),
        "reply_to": parsed_email.get("reply_to", ""),
        "return_path": parsed_email.get("return_path", ""),
        "plain_body_preview": plain_body[:2000],
        "html_text_preview": html_preview[:2000],
        "has_html_body": bool(parsed_email.get("html_body")),
        "parsing_warnings": parsed_email.get("parsing_warnings", []),
        "headers": parsed_email.get("headers", {}),
    }


def build_report(
    parsed_email: dict[str, Any],
    header_analysis: dict[str, Any],
    url_analysis: dict[str, Any],
    attachment_analysis: dict[str, Any],
    threat_intel: dict[str, Any],
    iocs: list[dict[str, Any]],
    classification: dict[str, Any],
) -> dict[str, Any]:
    """Assemble a complete JSON-serializable investigation report."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "investigation_timestamp": timestamp,
        "email_metadata": _sanitized_metadata(parsed_email),
        "header_analysis": header_analysis,
        "url_analysis": url_analysis,
        "attachment_analysis": attachment_analysis,
        "threat_intel": threat_intel,
        "iocs": iocs,
        "classification": classification,
        "risk_score": classification.get("risk_score", 0),
        "verdict": classification.get("verdict", "Inconclusive"),
        "explanation": classification.get("reasons", []),
    }


def run_investigation_pipeline(
    file_path: str | Path,
    vt_api_key: str = "",
    urlscan_api_key: str = "",
    allow_external_lookup: bool = False,
    allow_urlscan_submission: bool = False,
    perform_dns_lookup: bool = False,
    timeout: int = 10,
) -> dict[str, Any]:
    """Run the full static analysis and optional threat intel pipeline on an .eml file."""
    parsed = parse_email_file(file_path)
    headers = analyze_headers(parsed, perform_dns_lookup=perform_dns_lookup)
    urls = analyze_urls(parsed.get("urls", []), parsed.get("html_links", []))
    attachments = analyze_attachments(parsed.get("attachments", []))

    client = ThreatIntelClient(
        vt_api_key=vt_api_key,
        urlscan_api_key=urlscan_api_key,
        timeout=timeout,
    )
    intel = client.enrich_investigation(
        urls=parsed.get("urls", []),
        domains=urls.get("domains", []),
        hashes=attachments.get("hashes", []),
        allow_external_lookup=allow_external_lookup,
        allow_urlscan_submission=allow_urlscan_submission,
    )

    classification = classify_email(parsed, headers, urls, attachments, intel)
    iocs = extract_iocs(parsed, headers, urls, attachments, intel)
    return build_report(parsed, headers, urls, attachments, intel, iocs, classification)


def export_report_json(report: dict[str, Any], output_path: str | Path) -> Path:
    """Write report dictionary to a formatted JSON file."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return target


def export_report_csv(report: dict[str, Any], output_path: str | Path) -> Path:
    """Export investigation summary, findings, and IOCs into a structured CSV report."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    meta = report.get("email_metadata", {})

    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Section", "Key", "Value", "Extra"])
        rows = [
            ["Summary", "Timestamp", report.get("investigation_timestamp", ""), ""],
            ["Summary", "Verdict", report.get("verdict", ""), f"Score: {report.get('risk_score', 0)}"],
            ["Metadata", "Subject", meta.get("subject", ""), ""],
            ["Metadata", "Sender", meta.get("sender", ""), ""],
            ["Metadata", "Recipient", meta.get("recipient", ""), ""],
        ]
        hdr = report.get("header_analysis", {})
        rows.append(["Headers", "SPF/DKIM/DMARC", f"{hdr.get('spf')}/{hdr.get('dkim')}/{hdr.get('dmarc')}", ""])

        for reason in report.get("explanation", []):
            rows.append(["Explanation", "Finding", reason, ""])

        for ioc in report.get("iocs", []):
            rows.append(
                [
                    "IOC",
                    ioc.get("ioc_type", ""),
                    ioc.get("ioc_value", ""),
                    f"{ioc.get('reputation', '')} | {ioc.get('source', '')}",
                ]
            )

        for row in rows:
            writer.writerow([sanitize_csv_cell(cell) for cell in row])
    return target


def export_report_html(report: dict[str, Any], output_path: str | Path) -> Path:
    """Render an escaped standalone HTML investigation report."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    meta = report.get("email_metadata", {})
    hdr = report.get("header_analysis", {})
    url_info = report.get("url_analysis", {})
    att_info = report.get("attachment_analysis", {})
    verdict = str(report.get("verdict", "Inconclusive"))
    score = int(report.get("risk_score", 0))

    esc = html.escape
    reasons_html = "".join(f"<li>{esc(str(r))}</li>" for r in report.get("explanation", []))
    urls_html = "".join(
        f"<tr><td><code>{esc(u.get('defanged_url', ''))}</code></td>"
        f"<td>{esc(', '.join(u.get('flags', [])) or 'none')}</td></tr>"
        for u in url_info.get("analyzed_urls", [])
    ) or "<tr><td colspan='2'>No URLs extracted.</td></tr>"
    atts_html = "".join(
        f"<tr><td>{esc(a.get('safe_filename', ''))}</td>"
        f"<td>{esc(a.get('declared_mime', ''))}</td>"
        f"<td><code>{esc(a.get('sha256', ''))}</code></td>"
        f"<td>{esc(', '.join(a.get('flags', [])) or 'none')}</td></tr>"
        for a in att_info.get("attachments", [])
    ) or "<tr><td colspan='4'>No attachments found.</td></tr>"
    iocs_html = "".join(
        f"<tr><td>{esc(i.get('ioc_type', ''))}</td>"
        f"<td><code>{esc(i.get('ioc_value', ''))}</code></td>"
        f"<td>{esc(i.get('reputation', ''))}</td>"
        f"<td>{esc(i.get('source', ''))}</td></tr>"
        for i in report.get("iocs", [])
    ) or "<tr><td colspan='4'>No IOCs extracted.</td></tr>"

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>VPhishing Report - {esc(meta.get('subject', ''))}</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; background: #0b1120; color: #e2e8f0; margin: 2rem; }}
    .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 1.25rem; margin-bottom: 1.25rem; }}
    h1, h2 {{ color: #38bdf8; margin-top: 0; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.5rem; }}
    th, td {{ border: 1px solid #1f2937; padding: 0.5rem; text-align: left; font-size: 0.9rem; }}
    th {{ background: #1e293b; }}
    code {{ color: #93c5fd; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>VPhishing Investigation Report</h1>
    <p><strong>Timestamp:</strong> {esc(str(report.get('investigation_timestamp', '')))}</p>
    <p><strong>Verdict:</strong> {esc(verdict)} (Risk Score: {score}/100)</p>
  </div>
  <div class="card">
    <h2>Email Metadata</h2>
    <p><strong>Subject:</strong> {esc(meta.get('subject', ''))}</p>
    <p><strong>From:</strong> {esc(meta.get('sender', ''))}</p>
    <p><strong>To:</strong> {esc(meta.get('recipient', ''))}</p>
    <p><strong>Reply-To:</strong> {esc(meta.get('reply_to', '') or 'N/A')}</p>
    <p><strong>Return-Path:</strong> {esc(meta.get('return_path', '') or 'N/A')}</p>
  </div>
  <div class="card">
    <h2>Header Authentication</h2>
    <p><strong>SPF:</strong> {esc(str(hdr.get('spf')))} | <strong>DKIM:</strong> {esc(str(hdr.get('dkim')))} | <strong>DMARC:</strong> {esc(str(hdr.get('dmarc')))}</p>
    <p><strong>Reply-To Mismatch:</strong> {esc(str(hdr.get('reply_to_mismatch')))}</p>
  </div>
  <div class="card">
    <h2>Explanation of Findings</h2>
    <ul>{reasons_html}</ul>
  </div>
  <div class="card">
    <h2>Extracted URLs (Defanged)</h2>
    <table><thead><tr><th>URL</th><th>Flags</th></tr></thead><tbody>{urls_html}</tbody></table>
  </div>
  <div class="card">
    <h2>Attachments (Static Analysis)</h2>
    <table><thead><tr><th>Filename</th><th>MIME</th><th>SHA-256</th><th>Flags</th></tr></thead><tbody>{atts_html}</tbody></table>
  </div>
  <div class="card">
    <h2>Indicators of Compromise (IOCs)</h2>
    <table><thead><tr><th>Type</th><th>Value</th><th>Reputation</th><th>Source</th></tr></thead><tbody>{iocs_html}</tbody></table>
  </div>
</body>
</html>
"""
    target.write_text(document, encoding="utf-8")
    return target
