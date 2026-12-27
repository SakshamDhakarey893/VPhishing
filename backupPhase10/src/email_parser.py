"""Email ingestion and parsing utilities for .eml files.

Safely parses RFC 5322 email messages into structured metadata, headers,
plain/HTML body text, extracted URLs, and static attachment byte payloads.
Never executes attachments or renders HTML.
"""

from __future__ import annotations

import hashlib
import html
import re
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any

from bs4 import BeautifulSoup

URL_REGEX = re.compile(r"(?i)\bhttps?://[^\s<>\"'\)\]]+")

MAX_DEFAULT_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB


class EmailParseError(ValueError):
    """Raised when an email file is empty, oversized, or severely malformed."""


def _clean_url(url: str) -> str:
    """Unescape HTML entities and strip trailing punctuation from extracted URLs."""
    return html.unescape(url).strip().rstrip(".,;:!?)\"'<>")


def _extract_urls_from_text(text: str) -> list[str]:
    """Extract unique HTTP/HTTPS URLs from plain text preserving order."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_REGEX.findall(text or ""):
        cleaned = _clean_url(match)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def _extract_links_from_html(html_content: str) -> tuple[list[dict[str, str]], list[str]]:
    """Extract anchor/form/iframe URLs and visible-text URLs safely without execution."""
    if not html_content:
        return [], []

    anchor_links: list[dict[str, str]] = []
    urls: list[str] = []
    seen: set[str] = set()

    soup = BeautifulSoup(html_content, "html.parser")

    for tag in soup.find_all("a", href=True):
        href = _clean_url(str(tag.get("href", "")))
        text = tag.get_text(" ", strip=True)
        if href.lower().startswith(("http://", "https://")):
            anchor_links.append({"text": text, "href": href})
            if href not in seen:
                seen.add(href)
                urls.append(href)

    for tag_name, attr in (("form", "action"), ("iframe", "src")):
        for tag in soup.find_all(tag_name):
            candidate = _clean_url(str(tag.get(attr, "")))
            if candidate.lower().startswith(("http://", "https://")) and candidate not in seen:
                seen.add(candidate)
                urls.append(candidate)

    # Extract plain URLs from visible text only (avoids XML/DOCTYPE namespace noise)
    visible_text = soup.get_text(" ", strip=True)
    for raw_url in _extract_urls_from_text(visible_text):
        if raw_url not in seen:
            seen.add(raw_url)
            urls.append(raw_url)

    return anchor_links, urls


def _safe_decode_part(part: Message, warnings: list[str]) -> str:
    """Safely decode a text MIME part with fallback character decoding."""
    try:
        content = part.get_content()  # type: ignore[attr-defined]
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
        return str(content)
    except Exception as exc:
        warnings.append(f"Text part decode fallback triggered: {exc}")
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                return payload.decode(charset, errors="replace")
            except LookupError:
                return payload.decode("utf-8", errors="replace")
        return str(part.get_payload() or "")


def _iter_mime_parts_shallow(msg: Message) -> list[Message]:
    """Traverse MIME tree without descending into attached message/rfc822 emails."""
    collected: list[Message] = []
    stack: list[Message] = [msg]
    while stack:
        current = stack.pop(0)
        ctype = str(current.get_content_type() or "").lower()
        if current is not msg and ctype == "message/rfc822":
            # Treat attached .eml messages as atomic attachments, not outer body parts
            collected.append(current)
            continue
        if current.is_multipart():
            payload = current.get_payload()
            if isinstance(payload, list):
                stack = list(payload) + stack
        else:
            collected.append(current)
    return collected


def _extract_attachment_bytes(part: Message) -> bytes:
    """Extract raw bytes from a standard attachment or nested message/rfc822 part."""
    ctype = str(part.get_content_type() or "").lower()
    if ctype == "message/rfc822":
        payload = part.get_payload()
        if isinstance(payload, list) and payload:
            inner = payload[0]
            if isinstance(inner, Message):
                return inner.as_bytes()
        if isinstance(payload, bytes):
            return payload
        if isinstance(payload, str):
            return payload.encode("utf-8", errors="replace")
        return part.as_bytes()

    decoded = part.get_payload(decode=True)
    if decoded is None:
        raw_payload = part.get_payload()
        return raw_payload.encode("utf-8", errors="replace") if isinstance(raw_payload, str) else b""
    return decoded


def parse_email_bytes(raw_bytes: bytes, source_name: str = "uploaded.eml") -> dict[str, Any]:
    """Parse raw .eml bytes into a structured dictionary."""
    if not raw_bytes or not raw_bytes.strip():
        raise EmailParseError("Email content is empty.")

    warnings: list[str] = []
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        raise EmailParseError(f"Unable to parse email structure: {exc}") from exc

    if not msg.keys():
        raise EmailParseError("Malformed email: no valid RFC 5322 headers found.")

    headers: dict[str, list[str]] = {}
    for key in msg.keys():
        headers[key] = [str(v) for v in msg.get_all(key, [])]

    sender_raw = str(msg.get("From", "") or "")
    sender_name, sender_address = parseaddr(sender_raw)
    recipient_raw = str(msg.get("To", "") or "")
    cc_raw = str(msg.get("Cc", "") or "")
    reply_to_raw = str(msg.get("Reply-To", "") or "")
    return_path_raw = str(msg.get("Return-Path", "") or "")

    recipients = [addr for _, addr in getaddresses([recipient_raw]) if addr]
    cc_list = [addr for _, addr in getaddresses([cc_raw]) if addr]

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    for part in _iter_mime_parts_shallow(msg):
        content_disposition = str(part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        content_type = str(part.get_content_type() or "application/octet-stream").lower()

        is_attachment = (
            content_type == "message/rfc822"
            or content_disposition == "attachment"
            or (filename is not None and content_type not in {"text/plain", "text/html"})
            or (filename is not None and content_disposition == "inline" and not content_type.startswith("text/"))
        )

        if is_attachment:
            try:
                payload = _extract_attachment_bytes(part)
            except Exception as exc:
                warnings.append(f"Attachment decode error for {filename or 'unnamed'}: {exc}")
                payload = b""

            default_name = "attached_message.eml" if content_type == "message/rfc822" else "unnamed_attachment"
            sha256 = hashlib.sha256(payload).hexdigest()
            attachments.append(
                {
                    "filename": filename or default_name,
                    "content_type": content_type,
                    "content_disposition": content_disposition or "attachment",
                    "size_bytes": len(payload),
                    "sha256": sha256,
                    "payload_bytes": payload,
                }
            )
            continue

        if content_type == "text/plain":
            plain_parts.append(_safe_decode_part(part, warnings))
        elif content_type == "text/html":
            html_parts.append(_safe_decode_part(part, warnings))

    plain_body = "\n".join(p for p in plain_parts if p).strip()
    html_body = "\n".join(h for h in html_parts if h).strip()

    html_links, html_urls = _extract_links_from_html(html_body)
    plain_urls = _extract_urls_from_text(plain_body)

    all_urls: list[str] = []
    seen_urls: set[str] = set()
    for url in plain_urls + html_urls:
        if url not in seen_urls:
            seen_urls.add(url)
            all_urls.append(url)

    html_text_preview = ""
    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        html_text_preview = soup.get_text(" ", strip=True)

    return {
        "source_file": source_name,
        "sender": sender_raw,
        "sender_name": sender_name,
        "sender_address": sender_address.lower(),
        "recipient": recipient_raw,
        "recipients": recipients,
        "cc": cc_raw,
        "cc_list": cc_list,
        "subject": str(msg.get("Subject", "") or ""),
        "date": str(msg.get("Date", "") or ""),
        "message_id": str(msg.get("Message-ID", "") or ""),
        "reply_to": reply_to_raw,
        "return_path": return_path_raw,
        "received_headers": [str(h) for h in msg.get_all("Received", [])],
        "authentication_results": [str(h) for h in msg.get_all("Authentication-Results", [])],
        "received_spf": [str(h) for h in msg.get_all("Received-SPF", [])],
        "headers": headers,
        "plain_body": plain_body,
        "html_body": html_body,
        "html_text_preview": html_text_preview,
        "html_links": html_links,
        "urls": all_urls,
        "attachments": attachments,
        "parsing_warnings": warnings,
    }


def parse_email_file(
    file_path: str | Path,
    max_size_bytes: int = MAX_DEFAULT_SIZE_BYTES,
) -> dict[str, Any]:
    """Read and parse an .eml file from disk safely."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Email file not found: {path}")

    size = path.stat().st_size
    if size > max_size_bytes:
        raise EmailParseError(
            f"Email file exceeds maximum allowed size ({size} > {max_size_bytes} bytes)."
        )

    raw_bytes = path.read_bytes()
    return parse_email_bytes(raw_bytes, source_name=path.name)
