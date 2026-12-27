
import os
import json
import hashlib
import argparse

from pathlib import Path
from email import policy
from email.parser import BytesParser

import requests
from dotenv import load_dotenv

# Load environment variables from the project root
ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)

VT_API_KEY = os.getenv("VT_API_KEY")

VT_FILE_URL = "https://www.virustotal.com/api/v3/files"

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

def identify_file_type(file_data):
    """Identify file format using its signature."""

    for file_type, signature in FILE_SIGNATURES.items():

        if file_data.startswith(signature):
            return file_type

    return "UNKNOWN"

def calculate_sha256(file_data):
    """Calculate SHA-256 fingerprint."""

    return hashlib.sha256(file_data).hexdigest()

def check_virustotal(file_hash):
    """Retrieve an existing VirusTotal file report."""

    if not VT_API_KEY:
        return {
            "status": "skipped",
            "reason": "VirusTotal API key not configured"
        }

    headers = {
        "x-apikey": VT_API_KEY,
        "accept": "application/json"
    }

    try:
        response = requests.get(
            f"{VT_FILE_URL}/{file_hash}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "No existing file report found"
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]

        return {
            "status": "success",
            "analysis_stats": data.get(
                "last_analysis_stats", {}
            ),
            "reputation": data.get("reputation"),
            "file_type": data.get("type_description"),
            "last_analysis_date": data.get(
                "last_analysis_date"
            )
        }

    except requests.RequestException as error:
        return {
            "status": "error",
            "message": str(error)
        }

def analyze_attachment(filename, file_data, use_api=False):
    """Analyse one attachment without executing it."""

    extension = Path(filename).suffix.lower()

    actual_type = identify_file_type(file_data)

    file_hash = calculate_sha256(file_data)

    findings = []

    # Detect extension and signature mismatch
    expected_types = EXPECTED_FORMATS.get(extension)

    if expected_types and actual_type not in expected_types:
        findings.append(
            "Filename extension does not match detected file signature"
        )

    if actual_type == "UNKNOWN":
        findings.append(
            "File format could not be identified"
        )

    # Check for suspicious double extensions
    parts = Path(filename).name.lower().split(".")

    if len(parts) > 2:
        findings.append(
            "Multiple filename extensions detected"
        )

    # Identify executable files
    if actual_type == "EXE/DLL":
        findings.append(
            "Windows executable file detected"
        )

    result = {
        "filename": filename,
        "extension": extension,
        "actual_file_type": actual_type,
        "size_bytes": len(file_data),
        "sha256": file_hash,
        "findings": findings,
        "virustotal": {
            "status": "not_requested"
        }
    }

    # Query VirusTotal using the hash only
    if use_api:
        result["virustotal"] = check_virustotal(file_hash)

    return result

def analyze_attachments(email_path, use_api=False):
    """Extract attachment data from an EML file in memory."""

    path = Path(email_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Email file not found: {email_path}"
        )

    with path.open("rb") as file:
        message = BytesParser(
            policy=policy.default
        ).parse(file)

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

        file_data = part.get_payload(decode=True)

        if file_data is None:
            file_data = b""

        result = analyze_attachment(
            filename,
            file_data,
            use_api=use_api
        )

        result["content_type"] = part.get_content_type()

        results.append(result)

    return {
        "email_file": path.name,
        "total_attachments": len(results),
        "attachments": results
    }

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="VPhishing Attachment Analyzer"
    )

    parser.add_argument(
        "email_file",
        help="Path to EML email file"
    )

    parser.add_argument(
        "--online",
        action="store_true",
        help="Check existing VirusTotal file reports"
    )

    args = parser.parse_args()

    try:
        results = analyze_attachments(
            args.email_file,
            use_api=args.online
        )

        print(json.dumps(
            results,
            indent=4
        ))

    except (FileNotFoundError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")