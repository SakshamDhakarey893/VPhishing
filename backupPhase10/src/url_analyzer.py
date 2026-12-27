
import os
import re
import json
import base64
import ipaddress
from urllib.parse import urlsplit
from pathlib import Path

import requests
import tldextract
from dotenv import load_dotenv


load_dotenv(Path(__file__).resolve().parent.parent / ".env")

VT_API_KEY = os.getenv("VT_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY")
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY")

VT_URL = "https://www.virustotal.com/api/v3/urls"
URLSCAN_URL = "https://urlscan.io/api/v1/search/"

extractor = tldextract.TLDExtract(suffix_list_urls=())


def extract_urls(text):
    """Extract HTTP and HTTPS URLs."""

    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(pattern, text, re.IGNORECASE)

    return list(set(
        url.rstrip(".,;:!?)")
        for url in urls
    ))


def inspect_url(url):
    """Perform basic static URL inspection."""

    parsed = urlsplit(url)
    hostname = parsed.hostname or ""

    findings = []

    if not hostname:
        findings.append("Invalid or missing hostname")

    # Check whether the hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        findings.append("URL uses an IP address instead of a domain")
    except ValueError:
        pass

    # Check for non-HTTPS connection
    if parsed.scheme.lower() != "https":
        findings.append("URL does not use HTTPS")

    # Check for username/password in URL
    if parsed.username or parsed.password:
        findings.append("URL contains embedded user information")

    # Check for punycode
    if "xn--" in hostname.lower():
        findings.append("Punycode domain detected")

    # Extract registered domain
    extracted = extractor(hostname)

    registered_domain = extracted.top_domain_under_public_suffix

    if not registered_domain:
        registered_domain = hostname

    # Identify suspicious URL keywords
    suspicious_keywords = [
        "login",
        "verify",
        "password",
        "account",
        "secure",
        "update",
        "confirm"
    ]

    for keyword in suspicious_keywords:
        if keyword in url.lower():
            findings.append(
                f"Potentially sensitive keyword found: {keyword}"
            )

    # Identify excessive URL length
    if len(url) > 200:
        findings.append("Unusually long URL")

    return {
        "url": url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "path": parsed.path,
        "findings": findings
    }


def check_virustotal(url):
    """Retrieve an existing VirusTotal URL report."""

    if not VT_API_KEY:
        return {
            "status": "skipped",
            "reason": "VirusTotal API key not configured"
        }

    # VirusTotal accepts unpadded URL-safe Base64 identifiers
    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")

    headers = {
        "x-apikey": VT_API_KEY,
        "accept": "application/json"
    }

    try:
        response = requests.get(
            f"{VT_URL}/{url_id}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "No existing URL report found"
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]

        stats = data.get("last_analysis_stats", {})

        return {
            "status": "success",
            "reputation": data.get("reputation"),
            "analysis_stats": stats,
            "last_analysis_date": data.get(
                "last_analysis_date"
            )
        }

    except requests.RequestException as error:
        return {
            "status": "error",
            "message": str(error)
        }


def check_urlscan(domain):
    """Search historical URLScan records for a domain."""

    if not URLSCAN_API_KEY:
        return {
            "status": "skipped",
            "reason": "URLScan API key not configured"
        }

    headers = {
        "api-key": URLSCAN_API_KEY
    }

    params = {
        "q": f"page.domain:{domain}",
        "size": 5
    }

    try:
        response = requests.get(
            URLSCAN_URL,
            headers=headers,
            params=params,
            timeout=20
        )

        response.raise_for_status()

        data = response.json()

        results = []

        for item in data.get("results", []):

            page = item.get("page", {})
            task = item.get("task", {})

            results.append({
                "scan_url": task.get("url"),
                "result_url": task.get("reportURL"),
                "scan_date": task.get("time"),
                "domain": page.get("domain")
            })

        return {
            "status": "success",
            "total_results": data.get("total", 0),
            "historical_scans": results
        }

    except requests.RequestException as error:
        return {
            "status": "error",
            "message": str(error)
        }


def analyze_url(url, use_apis=False):
    """Combine static analysis and threat intelligence."""

    static_result = inspect_url(url)

    result = {
        "static_analysis": static_result,
        "virustotal": {
            "status": "not_requested"
        },
        "urlscan": {
            "status": "not_requested"
        }
    }

    if use_apis:
        result["virustotal"] = check_virustotal(url)

        result["urlscan"] = check_urlscan(
            static_result["registered_domain"]
        )

    return result


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description="VPhishing URL Analyzer"
    )

    parser.add_argument(
        "url",
        help="URL to investigate"
    )

    parser.add_argument(
        "--online",
        action="store_true",
        help="Query external threat intelligence APIs"
    )

    args = parser.parse_args()

    try:
        results = analyze_url(
            args.url,
            use_apis=args.online
        )

        print(json.dumps(
            results,
            indent=4
        ))

    except ValueError as error:
        print(f"[ERROR] {error}")
