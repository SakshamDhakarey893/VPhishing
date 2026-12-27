"""Static attachment inspection and VirusTotal hash reputation lookups."""

import argparse
import hashlib
import json
import os
import re
from email import policy
from email.parser import BytesParser
from pathlib import Path

import requests
from dotenv import load_dotenv

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=ENV_PATH)

VT_API_KEY = os.getenv("VT_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY")
VT_FILE_URL = "https://www.virustotal.com/api/v3/files"

MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MB safety limit
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_PLACEHOLDER_KEYS = frozenset(
    {"", "your_virustotal_api_key", "your_urlscan_api_key", "changeme", "none"}
)

# Common file signatures
FILE_SIGNATURES = {
    "PDF": b"%PDF",
    "PNG": b"\x89PNG\r\n\x1a\n",
    "JPEG": b"\xff\xd8\xff",
    "ZIP": b"PK\x03\x04",
    "RAR": b"Rar!\x1a\x07",
    "EXE/DLL": b"MZ",
    "ELF": b"\x7fELF",
    "GIF": b"GIF8",
    "GZIP": b"\x1f\x8b",
}

# Map file extensions to expected formats
EXPECTED_FORMATS = {
    ".pdf": ["PDF"],
    ".png": ["PNG"],
    ".jpg": ["JPEG"],
    ".jpeg": ["JPEG"],
    ".zip": ["ZIP"],
    ".rar": ["RAR"],
    ".exe": ["EXE/DLL"],
    ".dll": ["EXE/DLL"],
    ".gif": ["GIF"],
    ".gz": ["GZIP"],
}


def _is_configured_key(key):
    return bool(key and str(key).strip().lower() not in _PLACEHOLDER_KEYS)


def identify_file_type(file_data):
    """Identify file format using its signature."""
    for file_type, signature in FILE_SIGNATURES.items():
        if file_data.startswith(signature):
            return file_type
    return "UNKNOWN"


def calculate_sha256(file_data):
    """Calculate SHA-256 fingerprint."""
    return hashlib.sha256(file_data).hexdigest()


def check_virustotal(file_hash, allow_external_intel=True):
    """Retrieve an existing VirusTotal file report by SHA-256 without uploading files."""
    if not allow_external_intel:
        return {
            "status": "blocked_by_policy",
            "reason": "External intelligence lookups are disabled by organization policy.",
        }

    if not _is_configured_key(VT_API_KEY):
        return {"status": "skipped", "reason": "VirusTotal API key not configured"}

    if not file_hash or not _SHA256_RE.fullmatch(str(file_hash).strip()):
        return {"status": "invalid_input", "message": "Invalid SHA-256 hash format."}

    clean_hash = str(file_hash).strip().lower()
    headers = {"x-apikey": str(VT_API_KEY).strip(), "accept": "application/json"}

    try:
        response = requests.get(f"{VT_FILE_URL}/{clean_hash}", headers=headers, timeout=20)
    except requests.Timeout:
        return {"status": "timeout", "message": "VirusTotal request timed out."}
    except requests.RequestException as exc:
        return {"status": "error", "message": f"Network request error: {exc.__class__.__name__}"}

    if response.status_code == 404:
        return {"status": "not_found", "message": "No existing file report found"}
    if response.status_code == 429:
        return {"status": "rate_limited", "message": "VirusTotal API rate limit exceeded (HTTP 429)."}
    if response.status_code in {401, 403}:
        return {"status": "auth_error", "message": f"VirusTotal authentication failed (HTTP {response.status_code})."}
    if response.status_code >= 400:
        return {"status": "error", "message": f"Unexpected VirusTotal status HTTP {response.status_code}."}

    try:
        attrs = response.json()["data"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return {"status": "error", "message": "Invalid JSON payload returned by VirusTotal."}

    raw_stats = attrs.get("last_analysis_stats", {}) or {}
    stats = {
        "malicious": int(raw_stats.get("malicious", 0) or 0),
        "suspicious": int(raw_stats.get("suspicious", 0) or 0),
        "harmless": int(raw_stats.get("harmless", 0) or 0),
        "undetected": int(raw_stats.get("undetected", 0) or 0),
    }
    return {
        "status": "success",
        "analysis_stats": stats,
        "reputation": attrs.get("reputation"),
        "file_type": attrs.get("type_description"),
        "last_analysis_date": attrs.get("last_analysis_date"),
    }


def analyze_attachment(filename, file_data, use_api=False, allow_external_intel=True):
    """Analyse one attachment purely in memory without executing it."""
    safe_name = Path(filename or "unnamed_attachment").name
    extension = Path(safe_name).suffix.lower()

    if len(file_data) > MAX_ATTACHMENT_BYTES:
        return {
            "filename": safe_name,
            "extension": extension,
            "actual_file_type": "OVERSIZED",
            "size_bytes": len(file_data),
            "sha256": calculate_sha256(file_data),
            "findings": ["Attachment exceeds 10 MB static inspection size cap"],
            "virustotal": {"status": "skipped", "reason": "Attachment exceeds size limit"},
        }

    actual_type = identify_file_type(file_data)
    file_hash = calculate_sha256(file_data)
    findings = []

    # Detect extension and signature mismatch
    expected_types = EXPECTED_FORMATS.get(extension)
    if expected_types and actual_type not in expected_types:
        findings.append("Filename extension does not match detected file signature")

    if actual_type == "UNKNOWN":
        findings.append("File format could not be identified")

    # Check for suspicious double extensions
    parts = safe_name.lower().split(".")
    if len(parts) > 2:
        findings.append("Multiple filename extensions detected")

    # Identify executable files
    if actual_type == "EXE/DLL":
        findings.append("Windows executable file detected")

    result = {
        "filename": safe_name,
        "extension": extension,
        "actual_file_type": actual_type,
        "size_bytes": len(file_data),
        "sha256": file_hash,
        "findings": findings,
        "virustotal": {"status": "not_requested"},
    }

    # Query VirusTotal using the SHA-256 hash only (never upload file bytes)
    if use_api:
        result["virustotal"] = check_virustotal(
            file_hash, allow_external_intel=allow_external_intel
        )

    return result


def analyze_attachments(email_path, use_api=False, allow_external_intel=True):
    """Extract attachment data from an EML file in memory."""
    path = Path(email_path)
    if not path.is_file():
        raise FileNotFoundError(f"Email file not found: {email_path}")

    with path.open("rb") as file:
        message = BytesParser(policy=policy.default).parse(file)

    results = []
    attachment_count = 0

    for part in message.walk():
        if part.is_multipart():
            continue

        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if not filename and disposition != "attachment":
            continue

        attachment_count += 1
        if not filename:
            filename = f"attachment_{attachment_count}.bin"

        try:
            file_data = part.get_payload(decode=True)
        except Exception:
            file_data = None
        if file_data is None:
            file_data = b""

        result = analyze_attachment(
            filename,
            file_data,
            use_api=use_api,
            allow_external_intel=allow_external_intel,
        )
        result["content_type"] = part.get_content_type()
        results.append(result)

    return {
        "email_file": path.name,
        "total_attachments": len(results),
        "attachments": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VPhishing Attachment Analyzer")
    parser.add_argument("email_file", help="Path to EML email file")
    parser.add_argument("--online", action="store_true", help="Check existing VirusTotal file reports")
    args = parser.parse_args()

    try:
        results = analyze_attachments(args.email_file, use_api=args.online)
        print(json.dumps(results, indent=4))
    except (FileNotFoundError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")
