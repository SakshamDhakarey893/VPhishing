"""Command-line interface for running VPhishing email triage pipelines."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.case_store import save_case, validate_uploaded_eml
from src.email_triage import run_triage, save_report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vphishing",
        description="VPhishing - Phishing Email Analysis & Threat Intelligence CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = subparsers.add_parser("analyze", help="Analyze a local .eml file")
    analyze_cmd.add_argument("eml_path", help="Path to the .eml file to investigate")
    analyze_cmd.add_argument(
        "--online",
        action="store_true",
        help="Explicitly allow external VirusTotal / URLScan lookups using .env keys",
    )
    analyze_cmd.add_argument(
        "--analyst",
        default="cli-analyst",
        help="Analyst handle recorded on the SQLite case",
    )
    analyze_cmd.add_argument(
        "--export-json",
        action="store_true",
        help="Export JSON triage report into reports/",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        eml_path = Path(args.eml_path)
        if not eml_path.is_file():
            print(f"Error: Email file not found: {eml_path}", file=sys.stderr)
            return 1

        try:
            validation = validate_uploaded_eml(eml_path.name, eml_path.read_bytes())
            report = run_triage(str(eml_path), use_apis=args.online)
            case_id = save_case(
                report=report,
                safe_filename=validation["safe_filename"],
                email_sha256=validation["email_sha256"],
                analyst=args.analyst,
                external_intel_enabled=args.online,
            )
        except (FileNotFoundError, OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        risk = report.get("risk_assessment", {})
        print("=" * 60)
        print(f"Case ID: {case_id}")
        print(f"File:    {validation['safe_filename']}")
        print(f"Score:   {risk.get('risk_score', 0)}/100 ({risk.get('priority', 'LOW')})")
        print(f"Verdict: {risk.get('verdict', 'Pending analyst review')}")
        print("Reasons:")
        for reason in risk.get("reasons", []):
            print(f"  - {reason}")

        if args.export_json:
            out_path = Path("reports") / f"{case_id}_{eml_path.stem}_report.json"
            save_report(report, out_path)
        print("=" * 60)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
