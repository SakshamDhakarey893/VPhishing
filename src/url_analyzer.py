"""URL extraction, static inspection, defanging, and threat intelligence lookups."""

import base64
import ipaddress
import os
import re
import json
from pathlib import Path
from urllib.parse import urlsplit

import requests
import tldextract
from dotenv import load_dotenv

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=ENV_PATH)

VT_API_KEY = os.getenv("VT_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY")
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY")

VT_URL = "https://www.virustotal.com/api/v3/urls"
VT_DOMAIN_URL = "https://www.virustotal.com/api/v3/domains"
URLSCAN_URL = "https://urlscan.io/api/v1/search/"
URLSCAN_SCAN_URL = "https://urlscan.io/api/v1/scan/"
URLSCAN_RESULT_URL = "https://urlscan.io/api/v1/result"

_PLACEHOLDER_KEYS = frozenset(
    {"", "your_virustotal_api_key", "your_urlscan_api_key", "changeme", "none"}
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$"
)

extractor = tldextract.TLDExtract(suffix_list_urls=())


def _is_configured_key(key):
    """Return True if an API key is configured and not a placeholder value."""
    return bool(key and str(key).strip().lower() not in _PLACEHOLDER_KEYS)


def _is_valid_http_url(url):
    """Validate that a string is a well-formed HTTP/HTTPS URL within safe length bounds."""
    if not url or not isinstance(url, str) or len(url) > 2048:
        return False
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname)


def _is_valid_domain(domain):
    """Validate domain syntax before external lookup."""
    if not domain or not isinstance(domain, str):
        return False
    return bool(_DOMAIN_RE.fullmatch(domain.strip().rstrip(".")))


def _normalize_vt_stats(raw_stats):
    """Normalize VirusTotal last_analysis_stats into integer counts."""
    stats = raw_stats or {}
    return {
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
    }


def _safe_get_json(url, headers, params=None, timeout=20):
    """Execute a GET request with timeout, rate-limit, auth, and JSON error handling."""
    try:
        response = requests.get(url, headers=headers, params=params, timeout=timeout)
    except requests.Timeout:
        return "timeout", None, "External API request timed out."
    except requests.RequestException as exc:
        return "error", None, f"Network request error: {exc.__class__.__name__}"

    if response.status_code == 404:
        return "not_found", None, "No existing report found."
    if response.status_code == 429:
        return "rate_limited", None, "API rate limit exceeded (HTTP 429)."
    if response.status_code in {401, 403}:
        return "auth_error", None, f"API authentication failed (HTTP {response.status_code})."
    if response.status_code >= 400:
        return "error", None, f"Unexpected API status HTTP {response.status_code}."

    try:
        return "success", response.json(), "Lookup succeeded."
    except ValueError:
        return "error", None, "Invalid JSON payload returned by API."


def defang_url(url):
    """Convert a URL into a non-clickable defanged string for safe SOC reporting."""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    hostname = urlsplit(url).hostname
    if hostname:
        defanged = re.sub(
            re.escape(hostname),
            lambda match: match.group(0).replace(".", "[.]"),
            defanged,
            count=1,
            flags=re.IGNORECASE,
        )
    return defanged


def extract_urls(text):
    """Extract HTTP and HTTPS URLs."""
    pattern = r'https?://[^\s<>"\']+'
    urls = re.findall(pattern, text or "", re.IGNORECASE)
    return list(set(url.rstrip(".,;:!?)") for url in urls))


def inspect_url(url):
    """Perform basic static URL inspection without contacting external hosts."""
    parsed = urlsplit(url or "")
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

    # Extract registered domain using offline TLD extractor
    extracted = extractor(hostname)
    registered_domain = extracted.top_domain_under_public_suffix or hostname

    # Identify suspicious URL keywords
    suspicious_keywords = [
        "login",
        "verify",
        "password",
        "account",
        "secure",
        "update",
        "confirm",
    ]
    for keyword in suspicious_keywords:
        if keyword in (url or "").lower():
            findings.append(f"Potentially sensitive keyword found: {keyword}")

    # Identify excessive URL length
    if len(url or "") > 200:
        findings.append("Unusually long URL")

    return {
        "url": url,
        "defanged_url": defang_url(url or ""),
        "scheme": parsed.scheme,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "path": parsed.path,
        "findings": findings,
    }


def check_virustotal(url, allow_external_intel=True):
    """Retrieve an existing VirusTotal URL report without submitting private URLs."""
    if not allow_external_intel:
        return {
            "status": "blocked_by_policy",
            "reason": "External intelligence lookups are disabled by organization policy.",
        }

    if not _is_configured_key(VT_API_KEY):
        return {"status": "skipped", "reason": "VirusTotal API key not configured"}

    if not _is_valid_http_url(url):
        return {"status": "invalid_input", "message": "Invalid HTTP/HTTPS URL."}

    # VirusTotal accepts unpadded URL-safe Base64 identifiers
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    headers = {"x-apikey": str(VT_API_KEY).strip(), "accept": "application/json"}

    status, payload, message = _safe_get_json(f"{VT_URL}/{url_id}", headers=headers)
    if status != "success" or not payload:
        return {"status": status, "message": message}

    attrs = payload.get("data", {}).get("attributes", {})
    return {
        "status": "success",
        "reputation": attrs.get("reputation"),
        "analysis_stats": _normalize_vt_stats(attrs.get("last_analysis_stats")),
        "last_analysis_date": attrs.get("last_analysis_date"),
    }


def check_virustotal_domain(domain, allow_external_intel=True):
    """Retrieve VirusTotal domain reputation and detection statistics."""
    if not allow_external_intel:
        return {
            "status": "blocked_by_policy",
            "reason": "External intelligence lookups are disabled by organization policy.",
        }

    if not _is_configured_key(VT_API_KEY):
        return {"status": "skipped", "reason": "VirusTotal API key not configured"}

    if not _is_valid_domain(domain):
        return {"status": "invalid_input", "message": "Invalid domain name."}

    clean_domain = domain.strip().rstrip(".").lower()
    headers = {"x-apikey": str(VT_API_KEY).strip(), "accept": "application/json"}

    status, payload, message = _safe_get_json(f"{VT_DOMAIN_URL}/{clean_domain}", headers=headers)
    if status != "success" or not payload:
        return {"status": status, "message": message, "domain": clean_domain}

    attrs = payload.get("data", {}).get("attributes", {})
    return {
        "status": "success",
        "domain": clean_domain,
        "reputation": attrs.get("reputation"),
        "analysis_stats": _normalize_vt_stats(attrs.get("last_analysis_stats")),
        "categories": attrs.get("categories", {}),
    }


def check_urlscan(domain, allow_external_intel=True):
    """Search historical URLScan.io records for a domain."""
    if not allow_external_intel:
        return {
            "status": "blocked_by_policy",
            "reason": "External intelligence lookups are disabled by organization policy.",
        }

    if not _is_configured_key(URLSCAN_API_KEY):
        return {"status": "skipped", "reason": "URLScan API key not configured"}

    if not _is_valid_domain(domain):
        return {"status": "invalid_input", "message": "Invalid domain name."}

    clean_domain = domain.strip().rstrip(".").lower()
    escaped_domain = clean_domain.replace("\\", "\\\\").replace('"', '\\"')
    headers = {"api-key": str(URLSCAN_API_KEY).strip()}
    params = {"q": f'page.domain:"{escaped_domain}"', "size": 5}

    status, data, message = _safe_get_json(URLSCAN_URL, headers=headers, params=params)
    if status != "success" or not data:
        return {"status": status, "message": message}

    results = []
    malicious_hits = 0
    for item in data.get("results", []):
        page = item.get("page", {})
        task = item.get("task", {})
        verdicts = item.get("verdicts", {}).get("overall", {})
        is_malicious = bool(verdicts.get("malicious", False))
        if is_malicious:
            malicious_hits += 1
        results.append(
            {
                "scan_url": task.get("url"),
                "result_url": task.get("reportURL"),
                "scan_date": task.get("time"),
                "domain": page.get("domain"),
                "malicious": is_malicious,
            }
        )

    return {
        "status": "success",
        "total_results": data.get("total", 0),
        "malicious_hits": malicious_hits,
        "historical_scans": results,
    }


def submit_urlscan(url, confirm_submit=False, allow_external_intel=True):
    """Submit a single URL to URLScan.io (private visibility) ONLY when explicitly confirmed."""
    if not allow_external_intel:
        return {
            "status": "blocked_by_policy",
            "message": "URLScan submission blocked: external intelligence is disabled for this organization.",
        }

    if not confirm_submit:
        return {
            "status": "blocked_requires_confirmation",
            "message": "URLScan submission skipped: explicit analyst confirmation is required.",
        }

    if not _is_configured_key(URLSCAN_API_KEY):
        return {"status": "skipped", "reason": "URLScan API key not configured"}

    if not _is_valid_http_url(url):
        return {"status": "invalid_input", "message": "Invalid HTTP/HTTPS URL."}

    headers = {
        "API-Key": str(URLSCAN_API_KEY).strip(),
        "Content-Type": "application/json",
    }
    try:
        response = requests.post(
            URLSCAN_SCAN_URL,
            headers=headers,
            json={"url": url.strip(), "visibility": "private"},
            timeout=20,
        )
    except requests.Timeout:
        return {"status": "timeout", "message": "URLScan submission timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "message": f"Network request error: {exc.__class__.__name__}"}

    if response.status_code == 429:
        return {"status": "rate_limited", "message": "URLScan API rate limit exceeded (HTTP 429)."}
    if response.status_code in {401, 403}:
        return {"status": "auth_error", "message": f"URLScan authentication failed (HTTP {response.status_code})."}
    if response.status_code not in {200, 201}:
        return {"status": "error", "message": f"Unexpected URLScan status HTTP {response.status_code}."}

    try:
        payload = response.json()
    except ValueError:
        return {"status": "error", "message": "Invalid JSON returned by URLScan."}

    return {
        "status": "submitted",
        "uuid": payload.get("uuid"),
        "result_url": payload.get("result"),
        "api_url": payload.get("api"),
        "visibility": payload.get("visibility", "private"),
    }


def get_urlscan_result(scan_uuid):
    """Retrieve a previously submitted URLScan.io scan result by UUID."""
    if not _is_configured_key(URLSCAN_API_KEY):
        return {"status": "skipped", "reason": "URLScan API key not configured"}

    if not scan_uuid or not re.fullmatch(r"[A-Za-z0-9-]{8,64}", str(scan_uuid).strip()):
        return {"status": "invalid_input", "message": "Invalid URLScan UUID."}

    headers = {"API-Key": str(URLSCAN_API_KEY).strip()}
    status, payload, message = _safe_get_json(f"{URLSCAN_RESULT_URL}/{scan_uuid.strip()}/", headers=headers)
    if status == "not_found":
        return {"status": "pending", "message": "Scan result is still processing or not found."}
    if status != "success" or not payload:
        return {"status": status, "message": message}

    overall = payload.get("verdicts", {}).get("overall", {})
    return {
        "status": "success",
        "uuid": scan_uuid.strip(),
        "malicious": bool(overall.get("malicious", False)),
        "score": overall.get("score", 0),
        "categories": overall.get("categories", []),
        "report_url": payload.get("task", {}).get("reportURL"),
    }


def analyze_url(url, use_apis=False, allow_external_intel=True):
    """Combine static analysis and optional passive threat intelligence."""
    static_result = inspect_url(url)

    result = {
        "static_analysis": static_result,
        "virustotal": {"status": "not_requested"},
        "urlscan": {"status": "not_requested"},
    }

    if use_apis:
        if not allow_external_intel:
            blocked = {
                "status": "blocked_by_policy",
                "reason": "External intelligence lookups are disabled by organization policy.",
            }
            result["virustotal"] = dict(blocked)
            result["urlscan"] = dict(blocked)
        else:
            result["virustotal"] = check_virustotal(url, allow_external_intel=True)
            result["urlscan"] = check_urlscan(
                static_result["registered_domain"], allow_external_intel=True
            )

    return result


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="VPhishing URL Analyzer")
    parser.add_argument("url", help="URL to investigate")
    parser.add_argument("--online", action="store_true", help="Query external threat intelligence APIs")
    args = parser.parse_args()

    try:
        results = analyze_url(args.url, use_apis=args.online)
        print(json.dumps(results, indent=4))
    except ValueError as error:
        print(f"[ERROR] {error}")
