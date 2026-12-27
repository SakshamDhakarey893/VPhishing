"""Indicator of Compromise (IOC) extraction and deduplication."""


import re
import csv
import json
import hashlib
import ipaddress

from pathlib import Path
from urllib.parse import urlsplit
from email import policy
from email.parser import BytesParser


# IOC patterns
URL_PATTERN = re.compile(
    r'https?://[^\s<>"\']+',
    re.IGNORECASE
)

EMAIL_PATTERN = re.compile(
    r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b',
    re.IGNORECASE
)

IP_PATTERN = re.compile(
    r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'
)

DOMAIN_PATTERN = re.compile(
    r'(?<![@\w-])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}'
)

HASH_PATTERN = re.compile(
    r'\b[a-fA-F0-9]{64}\b'
)


def extract_iocs(email_path):
    """Extract candidate IOCs from an email."""

    path = Path(email_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Email file not found: {email_path}"
        )

    with path.open("rb") as file:
        message = BytesParser(
            policy=policy.default
        ).parse(file)

    # Collect email headers and body
    text_parts = [
        str(message.get("From", "")),
        str(message.get("To", "")),
        str(message.get("Subject", ""))
    ]

    for part in message.walk():

        if part.is_multipart():
            continue

        if part.get_content_disposition() == "attachment":
            continue

        try:
            content = part.get_content()

            if isinstance(content, str):
                text_parts.append(content)

        except (LookupError, UnicodeDecodeError):
            continue

    email_text = "\n".join(text_parts)

    iocs = {
        "urls": [],
        "domains": [],
        "ip_addresses": [],
        "email_addresses": [],
        "sha256_hashes": []
    }

    # Extract URLs
    urls = URL_PATTERN.findall(email_text)

    urls = [
        url.rstrip(".,;:!?)")
        for url in urls
    ]

    iocs["urls"] = sorted(set(urls))

    # Extract email addresses
    emails = EMAIL_PATTERN.findall(email_text)

    iocs["email_addresses"] = sorted(
        set(email.lower() for email in emails)
    )

    # Extract valid IPv4 addresses
    ip_candidates = IP_PATTERN.findall(email_text)

    valid_ips = set()

    for candidate in ip_candidates:
        try:
            ipaddress.IPv4Address(candidate)
            valid_ips.add(candidate)
        except ipaddress.AddressValueError:
            continue

    iocs["ip_addresses"] = sorted(valid_ips)

    # Extract domains from URLs
    domains = set()

    for url in urls:
        try:
            hostname = urlsplit(url).hostname

            if hostname:
                domains.add(hostname.lower())
        except ValueError:
            continue

    # Extract domains from email addresses
    for email_address in emails:
        domain = email_address.rsplit("@", 1)[1]
        domains.add(domain.lower())

    # Extract standalone domain candidates
    domain_candidates = DOMAIN_PATTERN.findall(email_text)

    for domain in domain_candidates:
        domains.add(domain.lower().rstrip("."))

    # Remove IP addresses and duplicates
    iocs["domains"] = sorted({
        domain for domain in domains
        if domain not in valid_ips
    })

    # Extract SHA-256 hashes from email text
    hashes = HASH_PATTERN.findall(email_text)

    # Calculate hashes of attachments
    for part in message.walk():

        if part.is_multipart():
            continue

        if part.get_content_disposition() != "attachment":
            continue

        attachment_data = part.get_payload(decode=True)

        if attachment_data is not None:
            attachment_hash = hashlib.sha256(
                attachment_data
            ).hexdigest()

            hashes.append(attachment_hash)

    iocs["sha256_hashes"] = sorted(
        set(value.lower() for value in hashes)
    )

    return iocs


def save_json(iocs, output_path):
    """Save IOC data as JSON."""

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as file:
        json.dump(iocs, file, indent=4)

    print(f"[+] JSON report saved: {output}")


def sanitize_csv_cell(value):
    """Neutralize spreadsheet formula injection (CWE-1236) in CSV cells."""
    text = str(value if value is not None else "")
    if text.lstrip(" ").startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def save_csv(iocs, output_path):
    """Save IOC data as CSV."""

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow(["IOC Type", "IOC Value"])

        for ioc_type, values in iocs.items():

            for value in values:
                writer.writerow([sanitize_csv_cell(ioc_type), sanitize_csv_cell(value)])

    print(f"[+] CSV report saved: {output}")


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description="VPhishing IOC Extractor"
    )

    parser.add_argument(
        "email_file",
        help="Path to EML email"
    )

    args = parser.parse_args()

    try:
        results = extract_iocs(args.email_file)

        print("\n========== IOC RESULTS ==========\n")

        print(json.dumps(results, indent=4))

        save_json(
            results,
            "reports/ioc_tracker.json"
        )

        save_csv(
            results,
            "reports/ioc_tracker.csv"
        )

    except (FileNotFoundError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")
