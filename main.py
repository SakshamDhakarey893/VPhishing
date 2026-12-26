"""Command-line interface for running VPhishing email triage pipelines."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from config import Config
from src.database import save_investigation
from src.email_parser import EmailParseError
from src.report_generator import (
    export_report_csv,
    export_report_html,
    export_report_json,
    run_investigation_pipeline,
)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vphishing",
        description="VPhishing - Phishing Email Analysis & Threat Intelligence CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = subparsers.add_parser("analyze", help="Analyze a local .eml file")
    analyze_cmd.add_argument("eml_path", help="Path to the .eml file to investigate")
    analyze_cmd.add_argument(
        "--external-intel",
        action="store_true",
        help="Explicitly allow passive VirusTotal / URLScan lookups using configured API keys",
    )
    analyze_cmd.add_argument(
        "--submit-urlscan",
        action="store_true",
        help="Explicitly allow private URLScan.io submission if no prior scan exists",
    )
    analyze_cmd.add_argument(
        "--dns-lookup",
        action="store_true",
        help="Perform live DNS lookup for sender domain MX/SPF/DMARC records",
    )
    analyze_cmd.add_argument(
        "--export",
        choices=["json", "csv", "html", "all"],
        default=None,
        help="Export report into the reports/ directory",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    Config.ensure_directories()

    if args.command == "analyze":
        eml_path = Path(args.eml_path)
        try:
            report = run_investigation_pipeline(
                file_path=eml_path,
                vt_api_key=Config.VT_API_KEY,
                urlscan_api_key=Config.URLSCAN_API_KEY,
                allow_external_lookup=args.external_intel,
                allow_urlscan_submission=args.submit_urlscan,
                perform_dns_lookup=args.dns_lookup,
                timeout=Config.API_TIMEOUT_SECONDS,
            )
        except (FileNotFoundError, EmailParseError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        inv_id = save_investigation(report, db_path=Config.DB_PATH, csv_path=Config.IOC_CSV_PATH)
        meta = report["email_metadata"]
        hdr = report["header_analysis"]

        print("=" * 60)
        print(f"Investigation #{inv_id}: {meta.get('subject')}")
        print(f"From: {meta.get('sender')} | To: {meta.get('recipient')}")
        print(f"Auth: SPF={hdr.get('spf')} DKIM={hdr.get('dkim')} DMARC={hdr.get('dmarc')}")
        print(f"Verdict: {report['verdict']} (Risk Score: {report['risk_score']}/100)")
        print("Reasons:")
        for reason in report.get("explanation", []):
            print(f"  - {reason}")
        print(f"IOCs extracted: {len(report.get('iocs', []))}")

        stem = eml_path.stem
        if args.export in {"json", "all"}:
            out = export_report_json(report, Config.REPORTS_FOLDER / f"report_{inv_id}_{stem}.json")
            print(f"Exported JSON: {out}")
        if args.export in {"csv", "all"}:
            out = export_report_csv(report, Config.REPORTS_FOLDER / f"report_{inv_id}_{stem}.csv")
            print(f"Exported CSV:  {out}")
        if args.export in {"html", "all"}:
            out = export_report_html(report, Config.REPORTS_FOLDER / f"report_{inv_id}_{stem}.html")
            print(f"Exported HTML: {out}")
        print("=" * 60)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
