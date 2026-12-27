
import re
import json
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


def get_domain(address):
    """Extract domain from an email address."""

    _, email_address = parseaddr(str(address))

    if "@" not in email_address:
        return None

    return email_address.rsplit("@", 1)[1].lower().strip(">")


def extract_authentication_results(headers):
    """Extract SPF, DKIM and DMARC results."""

    results = {
        "spf": [],
        "dkim": [],
        "dmarc": []
    }

    for header in headers:
        name = header["name"].lower()

        # Authentication-Results contains authentication outcomes
        if name != "authentication-results":
            continue

        value = header["value"].lower()

        for mechanism in results:

            pattern = rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)"

            matches = re.findall(pattern, value)

            results[mechanism].extend(matches)

    return results


def analyze_headers(email_file):
    """Analyse important email headers."""

    path = Path(email_file)

    if not path.is_file():
        raise FileNotFoundError(f"Email file not found: {email_file}")

    with path.open("rb") as file:
        message = BytesParser(
            policy=policy.default
        ).parse(file)

    # Collect headers while preserving duplicates
    headers = [
        {
            "name": name,
            "value": str(value)
        }
        for name, value in message.items()
    ]

    from_address = str(message.get("From", ""))
    recipient_address = str(message.get("To", ""))
    subject = str(message.get("Subject", ""))
    date_header = str(message.get("Date", ""))
    reply_to = str(message.get("Reply-To", ""))
    return_path = str(message.get("Return-Path", ""))
    message_id = str(message.get("Message-ID", ""))

    from_domain = get_domain(from_address)
    return_domain = get_domain(return_path)
    reply_to_domain = get_domain(reply_to)

    # Extract Received headers
    received_headers = [
        header["value"]
        for header in headers
        if header["name"].lower() == "received"
    ]

    # Extract authentication results
    authentication = extract_authentication_results(headers)

    observations = []

    # Compare sender and return-path domains
    if from_domain and return_domain:

        if from_domain != return_domain:
            observations.append(
                "From and Return-Path domains differ. "
                "Investigate whether this is expected."
            )

    # Check authentication results
    for mechanism, values in authentication.items():

        if "fail" in values:
            observations.append(
                f"{mechanism.upper()} authentication failure detected."
            )

        elif "softfail" in values:
            observations.append(
                f"{mechanism.upper()} returned softfail."
            )

    if not any(authentication.values()):
        observations.append(
            "No SPF, DKIM or DMARC results found "
            "in Authentication-Results headers."
        )

    # Check for missing important fields
    if not from_address:
        observations.append("Missing From header.")

    if not message_id:
        observations.append("Missing Message-ID header.")

    # Prepare results
    result = {
        "sender": from_address,
        "recipient": recipient_address,
        "subject": subject,
        "date": date_header,
        "reply_to": reply_to,
        "reply_to_domain": reply_to_domain,
        "from_domain": from_domain,
        "return_path": return_path,
        "return_path_domain": return_domain,
        "message_id": message_id,
        "received_headers": received_headers,
        "authentication": authentication,
        "observations": observations
    }

    return result


if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description="VPhishing Email Header Analyzer"
    )

    parser.add_argument(
        "email_file",
        help="Path to the EML email file"
    )

    args = parser.parse_args()

    try:
        results = analyze_headers(args.email_file)

        print(json.dumps(
            results,
            indent=4
        ))

    except (FileNotFoundError, OSError, ValueError) as error:
        print(f"[ERROR] {error}")
