
import json
import argparse

from pathlib import Path

from header_analyzer import analyze_headers
from url_analyzer import analyze_url
from attachment_analyzer import analyze_attachments
from ioc_extractor import extract_iocs


def calculate_risk(headers, urls, attachments):
    """Calculate a simple evidence-based risk score."""

    score = 0
    reasons = []

    # Header analysis
    observations = headers.get("observations", [])

    for observation in observations:

        if "SPF authentication failure" in observation:
            score += 10
            reasons.append("SPF failure: +10")

        elif "DKIM authentication failure" in observation:
            score += 10
            reasons.append("DKIM failure: +10")

        elif "DMARC authentication failure" in observation:
            score += 15
            reasons.append("DMARC failure: +15")

        elif "From and Return-Path domains differ" in observation:
            score += 10
            reasons.append("Sender domain mismatch: +10")

    # URL analysis
    suspicious_url_count = 0

    for item in urls:

        findings = item.get(
            "static_analysis", {}
        ).get("findings", [])

        if findings:
            suspicious_url_count += 1

        vt = item.get("virustotal", {})
        stats = vt.get("analysis_stats", {})

        if stats.get("malicious", 0) > 0:
            score += 25
            reasons.append("VirusTotal reported malicious URL detections: +25")

    if suspicious_url_count:
        points = min(suspicious_url_count * 10, 20)
        score += points
        reasons.append(
            f"Suspicious URL characteristics: +{points}"
        )

    # Attachment analysis
    suspicious_attachment_count = 0

    for attachment in attachments.get("attachments", []):

        findings = attachment.get("findings", [])

        if findings:
            suspicious_attachment_count += 1

        if any(
            "extension does not match" in finding.lower()
            for finding in findings
        ):
            score += 20
            reasons.append("Attachment signature mismatch: +20")

        if any(
            "multiple filename extensions" in finding.lower()
            for finding in findings
        ):
            score += 15
            reasons.append("Double extension detected: +15")

        if any(
            "executable file detected" in finding.lower()
            for finding in findings
        ):
            score += 15
            reasons.append("Executable attachment detected: +15")

        vt = attachment.get("virustotal", {})
        stats = vt.get("analysis_stats", {})

        if stats.get("malicious", 0) > 0:
            score += 25
            reasons.append(
                "VirusTotal reported malicious attachment detections: +25"
            )

    score = min(score, 100)

    # Classification
    if score >= 75:
        priority = "CRITICAL"
    elif score >= 50:
        priority = "HIGH"
    elif score >= 20:
        priority = "MEDIUM"
    else:
        priority = "LOW"

    return {
        "risk_score": score,
        "priority": priority,
        "reasons": reasons,
        "verdict": "Pending analyst review"
    }


def run_triage(email_file, use_apis=False):
    """Run all VPhishing analysis modules."""

    print("[+] Starting VPhishing email triage...")

    # 1. Header analysis
    print("[+] Analysing email headers...")

    headers = analyze_headers(email_file)

    # 2. IOC extraction
    print("[+] Extracting IOCs...")

    iocs = extract_iocs(email_file)

    # 3. URL analysis
    print("[+] Analysing URLs...")

    url_results = []

    for url in iocs["urls"]:

        result = analyze_url(
            url,
            use_apis=use_apis
        )

        url_results.append(result)

    # 4. Attachment analysis
    print("[+] Analysing attachments...")

    attachments = analyze_attachments(
        email_file,
        use_api=use_apis
    )

    # 5. Risk calculation
    print("[+] Calculating risk score...")

    risk = calculate_risk(
        headers,
        url_results,
        attachments
    )

    # 6. Consolidated report
    report = {
        "email_file": Path(email_file).name,
        "header_analysis": headers,
        "url_analysis": url_results,
        "attachment_analysis": attachments,
        "ioc_results": iocs,
        "risk_assessment": risk
    }

    return report


def save_report(report, output_path):

    output = Path(output_path)

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with output.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )

    print(f"[+] Report saved: {output}")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="VPhishing Automated Email Triage"
    )

    parser.add_argument(
        "email_file",
        help="Path to EML email"
    )

    parser.add_argument(
        "--online",
        action="store_true",
        help="Enable external threat intelligence lookups"
    )

    args = parser.parse_args()

    try:

        report = run_triage(
            args.email_file,
            use_apis=args.online
        )

        output_name = (
            Path(args.email_file).stem
            + "_triage_report.json"
        )

        save_report(
            report,
            Path("reports") / output_name
        )

        print("\n========== TRIAGE SUMMARY ==========")

        print(
            "Risk Score:",
            report["risk_assessment"]["risk_score"]
        )

        print(
            "Priority:",
            report["risk_assessment"]["priority"]
        )

        print(
            "Verdict:",
            report["risk_assessment"]["verdict"]
        )

        print("\nRisk Reasons:")

        for reason in report["risk_assessment"]["reasons"]:
            print("-", reason)

    except (FileNotFoundError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")
