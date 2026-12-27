"""Command-line interface for running VPhishing email triage pipelines."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.auth import build_local_dev_context
from src.case_store import (
    init_case_db,
    is_production_environment,
    resolve_database_url,
    save_case,
    validate_uploaded_eml,
)
from src.email_triage import run_triage_authorized, save_report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vphishing",
        description="VPhishing - Phishing Email Analysis & Threat Intelligence CLI (Local Dev Only)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = subparsers.add_parser("analyze", help="Analyze a local .eml file")
    analyze_cmd.add_argument("eml_path", help="Path to the .eml file to investigate")
    analyze_cmd.add_argument(
        "--online",
        action="store_true",
        help="Explicitly allow external VirusTotal / URLScan lookups using .env keys (subject to org policy)",
    )
    analyze_cmd.add_argument(
        "--analyst",
        default="cli-analyst",
        help="Local analyst handle recorded on the local SQLite case",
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
        # Safeguard #2: Prevent unauthenticated CLI execution in production / multi-tenant PG mode
        if is_production_environment() or resolve_database_url():
            print(
                "Error: Unauthenticated CLI triage is restricted to local development. "
                "Production multi-tenant deployments require Auth0 authentication via the web dashboard.",
                file=sys.stderr,
            )
            return 1

        eml_path = Path(args.eml_path)
        if not eml_path.is_file():
            print(f"Error: Email file not found: {eml_path}", file=sys.stderr)
            return 1

        try:
            init_case_db()
            local_ctx = build_local_dev_context(args.analyst)
            validation = validate_uploaded_eml(eml_path.name, eml_path.read_bytes())
            report = run_triage_authorized(
                str(eml_path),
                auth_context=local_ctx,
                use_apis=args.online,
            )
            case_id = save_case(
                report=report,
                safe_filename=validation["safe_filename"],
                email_sha256=validation["email_sha256"],
                analyst=local_ctx.email,
                external_intel_enabled=bool(
                    args.online and local_ctx.allow_external_intel
                ),
                organization_id=local_ctx.organization_id,
                auth_context=local_ctx,
            )
        except (FileNotFoundError, OSError, ValueError, PermissionError) as exc:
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
