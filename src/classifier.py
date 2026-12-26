"""Explainable rule-based threat classification engine.

Separates confirmed malicious threat intelligence from heuristic suspicion,
avoids classifying an email as malicious from a single weak indicator, and
supports an Inconclusive verdict when evidence is insufficient.
"""

from __future__ import annotations

import re
from typing import Any

URGENCY_REGEX = re.compile(
    r"\b(urgent|immediate(?:ly)?|suspend(?:ed)?|verify your account|password expir|"
    r"unauthorized|action required|wire transfer|gift card|account restriction)\b",
    re.IGNORECASE,
)


def classify_email(
    parsed_email: dict[str, Any],
    header_analysis: dict[str, Any],
    url_analysis: dict[str, Any],
    attachment_analysis: dict[str, Any],
    threat_intel: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute an evidence-based risk score and classification verdict."""
    raw_score = 0
    strong_signal_count = 0
    confirmed_intel_findings: list[dict[str, Any]] = []
    heuristic_findings: list[dict[str, Any]] = []
    positive_indicators: list[str] = []
    score_breakdown: list[dict[str, Any]] = []

    def add_signal(
        category: str,
        label: str,
        points: int,
        detail: str,
        strong: bool = False,
        confirmed: bool = False,
    ) -> None:
        nonlocal raw_score, strong_signal_count
        raw_score += points
        if strong:
            strong_signal_count += 1
        entry = {
            "category": category,
            "label": label,
            "points": points,
            "detail": detail,
            "strong": strong,
            "confirmed": confirmed,
        }
        score_breakdown.append(entry)
        if confirmed:
            confirmed_intel_findings.append(entry)
        else:
            heuristic_findings.append(entry)

    # 1. Threat intelligence findings (confirmed malicious vs low detections)
    if threat_intel:
        for bucket in ("hash_results", "url_results", "domain_results"):
            for item in threat_intel.get(bucket, []) or []:
                if item.get("status") != "ok" or not item.get("stats"):
                    continue
                stats = item["stats"]
                mal = int(stats.get("malicious", 0) or 0)
                susp = int(stats.get("suspicious", 0) or 0)
                ind = item.get("indicator", "")
                if mal >= 3:
                    add_signal(
                        "Threat Intel",
                        "vt_confirmed_malicious",
                        50,
                        f"VirusTotal reported {mal} malicious detections for {item.get('indicator_type')} '{ind}'.",
                        strong=True,
                        confirmed=True,
                    )
                elif mal >= 1 or susp >= 2:
                    add_signal(
                        "Threat Intel",
                        "vt_low_detection",
                        20,
                        f"VirusTotal reported {mal} malicious / {susp} suspicious detections for '{ind}'.",
                        strong=False,
                        confirmed=False,
                    )

        for item in threat_intel.get("urlscan_results", []) or []:
            if item.get("status") == "ok" and item.get("malicious") is True:
                add_signal(
                    "Threat Intel",
                    "urlscan_malicious",
                    50,
                    f"URLScan.io verdict flagged '{item.get('indicator')}' as malicious.",
                    strong=True,
                    confirmed=True,
                )

    # 2. Header authentication and spoofing checks
    spf = header_analysis.get("spf", "missing")
    dkim = header_analysis.get("dkim", "missing")
    dmarc = header_analysis.get("dmarc", "missing")

    for mech, val, pts in (("SPF", spf, 15), ("DKIM", dkim, 15), ("DMARC", dmarc, 20)):
        if val == "fail":
            add_signal(
                "Header Auth",
                f"{mech.lower()}_fail",
                pts,
                f"{mech} authentication failed.",
                strong=True,
            )
        elif val in {"softfail", "permerror"}:
            add_signal(
                "Header Auth",
                f"{mech.lower()}_{val}",
                8,
                f"{mech} authentication returned '{val}'.",
                strong=False,
            )
        elif val == "pass":
            positive_indicators.append(f"{mech} passed")

    if header_analysis.get("reply_to_mismatch"):
        add_signal(
            "Header Alignment",
            "reply_to_mismatch",
            15,
            "Reply-To address differs from the From sender address.",
            strong=True,
        )
    if header_analysis.get("return_path_mismatch"):
        add_signal(
            "Header Alignment",
            "return_path_mismatch",
            10,
            "Return-Path domain differs from the From sender domain.",
            strong=False,
        )
    if header_analysis.get("display_name_spoof"):
        add_signal(
            "Header Spoofing",
            "display_name_spoof",
            20,
            "Display name spoofing indicator detected in From header.",
            strong=True,
        )

    # 3. URL heuristics (deduplicated per strong pattern type to keep scoring balanced)
    seen_url_flags: set[str] = set()
    for url_item in url_analysis.get("analyzed_urls", []) or []:
        flags = url_item.get("flags", [])
        defanged = url_item.get("defanged_url", url_item.get("url", ""))
        for flag in flags:
            base_flag = flag.split(":", 1)[0]
            if base_flag in seen_url_flags:
                continue
            seen_url_flags.add(base_flag)

            if base_flag == "lookalike_domain":
                add_signal("URL Analysis", flag, 25, f"Lookalike domain detected in {defanged}.", strong=True)
            elif base_flag == "anchor_text_mismatch":
                add_signal("URL Analysis", flag, 25, f"HTML anchor text mismatches destination {defanged}.", strong=True)
            elif base_flag == "ip_based_url":
                add_signal("URL Analysis", flag, 20, f"IP-based URL detected: {defanged}.", strong=True)
            elif base_flag == "userinfo_obfuscation":
                add_signal("URL Analysis", flag, 20, f"'@' userinfo obfuscation in URL: {defanged}.", strong=True)
            elif base_flag == "punycode_idn":
                add_signal("URL Analysis", flag, 15, f"Punycode IDN domain in URL: {defanged}.", strong=True)
            elif base_flag == "url_shortener":
                add_signal("URL Analysis", flag, 10, f"URL shortener obscures destination: {defanged}.", strong=False)
            elif base_flag == "suspicious_tld":
                add_signal("URL Analysis", flag, 10, f"High-abuse TLD detected in {defanged}.", strong=False)
            elif base_flag == "suspicious_keywords":
                add_signal("URL Analysis", flag, 10, f"Credential/lure keywords in URL path: {defanged}.", strong=False)
            elif base_flag == "non_https":
                add_signal("URL Analysis", flag, 5, f"Unencrypted HTTP link: {defanged}.", strong=False)

    # 4. Static attachment analysis
    for att in attachment_analysis.get("attachments", []) or []:
        flags = att.get("flags", [])
        name = att.get("safe_filename", "attachment")
        if "double_extension" in flags:
            add_signal("Attachment", "double_extension", 30, f"Deceptive double extension on '{name}'.", strong=True)
        if any(f.startswith("high_risk_extension:") for f in flags):
            add_signal("Attachment", "high_risk_extension", 25, f"High-risk attachment extension on '{name}'.", strong=True)
        if any(f in {"magic_pe_mismatch", "magic_html_mismatch", "magic_pdf_mismatch", "fake_pdf_extension", "mime_extension_mismatch"} for f in flags):
            add_signal("Attachment", "type_mismatch", 25, f"File header/MIME mismatch on '{name}'.", strong=True)
        if any(f in {"office_macro_vbaproject", "html_smuggling_or_script_indicators"} for f in flags):
            add_signal("Attachment", "macro_or_smuggling", 25, f"Macro or HTML smuggling marker inside '{name}'.", strong=True)
        if "archive_contains_high_risk_file" in flags:
            add_signal("Attachment", "archive_high_risk_member", 25, f"Archive '{name}' contains a high-risk executable/script entry.", strong=True)
        if "encrypted_archive" in flags:
            add_signal("Attachment", "encrypted_archive", 15, f"Encrypted archive '{name}' prevents static inspection.", strong=False)

    # 5. Mild content lure / urgency check (weak indicator alone)
    combined_text = f"{parsed_email.get('subject', '')}\n{parsed_email.get('plain_body', '')}\n{parsed_email.get('html_text_preview', '')}"
    urgency_matches = sorted({m.group(0).lower() for m in URGENCY_REGEX.finditer(combined_text)})
    if urgency_matches:
        add_signal(
            "Content Heuristics",
            "urgency_language",
            8,
            f"Urgency/account-pressure phrasing detected ({', '.join(urgency_matches[:3])}).",
            strong=False,
        )

    risk_score = min(100, raw_score)
    all_auth_missing = spf == "missing" and dkim == "missing" and dmarc == "missing"
    no_auth_passed = len(positive_indicators) == 0
    has_warnings = bool(parsed_email.get("parsing_warnings"))

    # Verdict assignment
    if confirmed_intel_findings or (risk_score >= 65 and strong_signal_count >= 2):
        verdict = "Malicious"
        confidence = "high" if confirmed_intel_findings or risk_score >= 80 else "medium"
    elif risk_score >= 25 or strong_signal_count >= 1:
        verdict = "Suspicious"
        confidence = "medium" if risk_score >= 40 else "low"
    elif all_auth_missing or no_auth_passed or has_warnings or risk_score >= 10:
        verdict = "Inconclusive"
        confidence = "low"
    else:
        verdict = "Benign"
        confidence = "high" if len(positive_indicators) >= 2 else "medium"

    reasons: list[str] = []
    if confirmed_intel_findings:
        reasons.extend(item["detail"] for item in confirmed_intel_findings)
    if heuristic_findings:
        reasons.extend(item["detail"] for item in heuristic_findings[:5])
    if (all_auth_missing or no_auth_passed) and verdict == "Inconclusive":
        reasons.append(
            "No SPF/DKIM/DMARC authentication passed and no strong malicious indicators were found; evidence is insufficient for a definitive Benign/Malicious verdict."
        )
    if positive_indicators and verdict == "Benign":
        reasons.append(f"Authentication checks passed ({', '.join(positive_indicators)}) with no malicious indicators.")
    if not reasons:
        reasons.append("No high-risk phishing indicators were observed.")

    return {
        "verdict": verdict,
        "risk_score": risk_score,
        "confidence": confidence,
        "strong_signal_count": strong_signal_count,
        "confirmed_intel_count": len(confirmed_intel_findings),
        "all_auth_missing": all_auth_missing,
        "confirmed_intel_findings": confirmed_intel_findings,
        "heuristic_findings": heuristic_findings,
        "positive_indicators": positive_indicators,
        "score_breakdown": score_breakdown,
        "reasons": reasons,
    }
