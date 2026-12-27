"""Automated email triage pipeline combining header, URL, attachment, and IOC analysis."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

try:
    from src.attachment_analyzer import analyze_attachments
    from src.case_store import _authorize_backend_operation, authorize_external_intel_request
    from src.header_analyzer import analyze_headers
    from src.ioc_extractor import extract_iocs
    from src.url_analyzer import analyze_url, check_virustotal_domain, submit_urlscan
except ImportError:
    from attachment_analyzer import analyze_attachments
    from case_store import _authorize_backend_operation, authorize_external_intel_request
    from header_analyzer import analyze_headers
    from ioc_extractor import extract_iocs
    from url_analyzer import analyze_url, check_virustotal_domain, submit_urlscan


def _classify_vt_reputation(vt_result):
    """Derive a conservative reputation label from VirusTotal detection stats."""
    if not vt_result or vt_result.get("status") in {"skipped", "not_requested", None}:
        return "unknown", "offline", ""

    status = vt_result.get("status")
    if status != "success":
        return "unknown", "virustotal", f"status={status}"

    stats = vt_result.get("analysis_stats", {}) or {}
    mal = int(stats.get("malicious", 0) or 0)
    susp = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    summary = f"malicious={mal}, suspicious={susp}, harmless={harmless}, undetected={undetected}"

    if mal >= 3:
        return "malicious", "virustotal", summary
    if mal >= 1 or susp >= 1:
        return "suspicious", "virustotal", summary
    return "clean", "virustotal", summary


def _build_ioc_enrichment(iocs, headers, url_results, attachments, domain_intel, use_apis):
    """Create structured per-IOC enrichment entries with provider and detection details."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = []

    url_map = {
        item.get("static_analysis", {}).get("url"): item
        for item in url_results
    }
    hash_map = {
        att.get("sha256"): att
        for att in attachments.get("attachments", [])
    }

    for url in iocs.get("urls", []):
        item = url_map.get(url, {})
        static_findings = item.get("static_analysis", {}).get("findings", [])
        rep, provider, det = _classify_vt_reputation(item.get("virustotal"))
        if rep == "unknown" and static_findings:
            rep = "suspicious"
            det = "; ".join(static_findings[:2])
        us = item.get("urlscan", {})
        if us.get("status") == "success":
            det = f"{det} | urlscan_hits={us.get('total_results', 0)}".strip(" |")
            if provider == "offline":
                provider = "urlscan"
        entries.append(
            {
                "ioc_type": "urls",
                "ioc_value": url,
                "source": "Email Body / URL Extractor",
                "reputation": rep,
                "provider": provider if use_apis else "offline",
                "detection_info": det,
                "investigated_at": now_iso,
            }
        )

    sender_domain = (headers.get("from_domain") or "").lower()
    for domain in iocs.get("domains", []):
        rep, provider, det = "unknown", ("virustotal" if use_apis else "offline"), ""
        if domain == sender_domain and domain_intel:
            rep, provider, det = _classify_vt_reputation(domain_intel)
        entries.append(
            {
                "ioc_type": "domains",
                "ioc_value": domain,
                "source": "Sender Header" if domain == sender_domain else "Email / URL Domain",
                "reputation": rep,
                "provider": provider if use_apis else "offline",
                "detection_info": det,
                "investigated_at": now_iso,
            }
        )

    for ip in iocs.get("ip_addresses", []):
        entries.append(
            {
                "ioc_type": "ip_addresses",
                "ioc_value": ip,
                "source": "Email Text / Headers",
                "reputation": "unknown",
                "provider": "offline",
                "detection_info": "",
                "investigated_at": now_iso,
            }
        )

    for email_addr in iocs.get("email_addresses", []):
        entries.append(
            {
                "ioc_type": "email_addresses",
                "ioc_value": email_addr,
                "source": "Email Headers / Body",
                "reputation": "unknown",
                "provider": "offline",
                "detection_info": "",
                "investigated_at": now_iso,
            }
        )

    for file_hash in iocs.get("sha256_hashes", []):
        att = hash_map.get(file_hash, {})
        rep, provider, det = _classify_vt_reputation(att.get("virustotal"))
        if rep == "unknown" and att.get("findings"):
            rep = "suspicious"
            det = "; ".join(att["findings"][:2])
        entries.append(
            {
                "ioc_type": "sha256_hashes",
                "ioc_value": file_hash,
                "source": f"Attachment ({att.get('filename', 'body')})" if att else "Email Body Hash",
                "reputation": rep,
                "provider": provider if use_apis else "offline",
                "detection_info": det,
                "investigated_at": now_iso,
            }
        )

    return entries


def calculate_risk(headers, urls, attachments, domain_intel=None):
    """Calculate an evidence-based risk score (external intel is supporting evidence)."""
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

    # Domain threat intelligence (supporting signal)
    if domain_intel and domain_intel.get("status") == "success":
        d_mal = int((domain_intel.get("analysis_stats") or {}).get("malicious", 0) or 0)
        if d_mal > 0:
            score += 15
            reasons.append("VirusTotal reported malicious sender domain detections: +15")

    # URL analysis
    suspicious_url_count = 0
    for item in urls:
        findings = item.get("static_analysis", {}).get("findings", [])
        if findings:
            suspicious_url_count += 1

        vt = item.get("virustotal", {})
        stats = vt.get("analysis_stats", {}) or {}
        if int(stats.get("malicious", 0) or 0) > 0:
            score += 25
            reasons.append("VirusTotal reported malicious URL detections: +25")

    if suspicious_url_count:
        points = min(suspicious_url_count * 10, 20)
        score += points
        reasons.append(f"Suspicious URL characteristics: +{points}")

    # Attachment analysis
    for attachment in attachments.get("attachments", []):
        findings = attachment.get("findings", [])
        if any("extension does not match" in finding.lower() for finding in findings):
            score += 20
            reasons.append("Attachment signature mismatch: +20")
        if any("multiple filename extensions" in finding.lower() for finding in findings):
            score += 15
            reasons.append("Double extension detected: +15")
        if any("executable file detected" in finding.lower() for finding in findings):
            score += 15
            reasons.append("Executable attachment detected: +15")

        vt = attachment.get("virustotal", {})
        stats = vt.get("analysis_stats", {}) or {}
        if int(stats.get("malicious", 0) or 0) > 0:
            score += 25
            reasons.append("VirusTotal reported malicious attachment detections: +25")

    score = min(score, 100)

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
        "verdict": "Pending analyst review",
    }


def run_triage(email_file, use_apis=False, allow_external_intel=True):
    """Run all VPhishing analysis modules with per-module fault isolation and org intel policy."""
    print("[+] Starting VPhishing email triage...")
    warnings = []

    effective_use_apis = bool(use_apis and allow_external_intel)
    if use_apis and not allow_external_intel:
        warnings.append(
            "External threat intelligence lookups were blocked because external intelligence "
            "is disabled by organization policy."
        )

    # 1. Header analysis (also validates email_file exists)
    print("[+] Analysing email headers...")
    headers = analyze_headers(email_file)

    # 2. IOC extraction
    print("[+] Extracting IOCs...")
    try:
        iocs = extract_iocs(email_file)
    except Exception as exc:
        warnings.append(f"IOC extraction partial failure: {exc.__class__.__name__}")
        iocs = {
            "urls": [],
            "domains": [],
            "ip_addresses": [],
            "email_addresses": [],
            "sha256_hashes": [],
        }

    # 3. Sender domain intel (passive VT domain lookup when online & permitted)
    if use_apis and not allow_external_intel:
        domain_intel = {
            "status": "blocked_by_policy",
            "reason": "External intelligence lookups are disabled by organization policy.",
        }
    else:
        domain_intel = {"status": "not_requested"}
        sender_domain = headers.get("from_domain")
        if effective_use_apis and sender_domain:
            try:
                domain_intel = check_virustotal_domain(
                    sender_domain, allow_external_intel=True
                )
            except Exception as exc:
                warnings.append(f"Domain threat intel error: {exc.__class__.__name__}")
                domain_intel = {"status": "error", "message": exc.__class__.__name__}

    # 4. URL analysis
    print("[+] Analysing URLs...")
    url_results = []
    for url in iocs.get("urls", []):
        try:
            result = analyze_url(
                url,
                use_apis=use_apis,
                allow_external_intel=allow_external_intel,
            )
            url_results.append(result)
        except Exception as exc:
            warnings.append(f"URL analysis skipped for one indicator: {exc.__class__.__name__}")

    # 5. Attachment analysis
    print("[+] Analysing attachments...")
    try:
        attachments = analyze_attachments(
            email_file,
            use_api=use_apis,
            allow_external_intel=allow_external_intel,
        )
    except Exception as exc:
        warnings.append(f"Attachment analysis failed: {exc.__class__.__name__}")
        attachments = {"email_file": Path(email_file).name, "total_attachments": 0, "attachments": []}

    # 6. Risk calculation and IOC enrichment
    print("[+] Calculating risk score...")
    risk = calculate_risk(headers, url_results, attachments, domain_intel=domain_intel)
    ioc_enrichment = _build_ioc_enrichment(
        iocs, headers, url_results, attachments, domain_intel, effective_use_apis
    )

    return {
        "email_file": Path(email_file).name,
        "header_analysis": headers,
        "domain_intel": domain_intel,
        "url_analysis": url_results,
        "attachment_analysis": attachments,
        "ioc_results": iocs,
        "ioc_enrichment": ioc_enrichment,
        "risk_assessment": risk,
        "warnings": warnings,
    }


def run_triage_authorized(
    email_file,
    auth_context,
    use_apis=False,
    db_path=None,
):
    """Run email triage enforcing RBAC permission and active organization external-intel policy."""
    _authorize_backend_operation(
        auth_context,
        "investigate_email",
        resource_type="email_triage",
        resource_id=Path(email_file).name,
        db_path=db_path,
    )

    if use_apis:
        intel_allowed, policy_reason = authorize_external_intel_request(
            auth_context,
            action="external_intel_lookup",
            resource_type="email_triage",
            resource_id=Path(email_file).name,
            db_path=db_path,
        )
        report = run_triage(
            email_file,
            use_apis=True,
            allow_external_intel=intel_allowed,
        )
        if not intel_allowed and policy_reason and policy_reason not in report["warnings"]:
            report["warnings"].append(policy_reason)
        return report

    return run_triage(email_file, use_apis=False, allow_external_intel=False)


def submit_urlscan_authorized(
    url,
    auth_context,
    confirm_submit=False,
    db_path=None,
):
    """Enforce RBAC and org external-intel policy before explicit single-URL URLScan submission."""
    intel_allowed, policy_reason = authorize_external_intel_request(
        auth_context,
        action="urlscan_submission",
        resource_type="urlscan",
        resource_id=str(url or "")[:120],
        db_path=db_path,
    )
    if not intel_allowed:
        return {"status": "blocked_by_policy", "message": policy_reason}
    return submit_urlscan(url, confirm_submit=confirm_submit, allow_external_intel=True)


def save_report(report, output_path):
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)
    print(f"[+] Report saved: {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VPhishing Automated Email Triage")
    parser.add_argument("email_file", help="Path to EML email")
    parser.add_argument("--online", action="store_true", help="Enable external threat intelligence lookups")
    args = parser.parse_args()

    try:
        report = run_triage(args.email_file, use_apis=args.online)
        output_name = Path(args.email_file).stem + "_triage_report.json"
        save_report(report, Path("reports") / output_name)
        print("\n========== TRIAGE SUMMARY ==========")
        print("Risk Score:", report["risk_assessment"]["risk_score"])
        print("Priority:", report["risk_assessment"]["priority"])
        print("Verdict:", report["risk_assessment"]["verdict"])
        print("\nRisk Reasons:")
        for reason in report["risk_assessment"]["reasons"]:
            print("-", reason)
    except (FileNotFoundError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")
