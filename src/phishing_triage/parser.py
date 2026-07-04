"""Safe `.eml` parsing using Python's standard email package."""

from __future__ import annotations

import logging
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage, Message
from email.utils import getaddresses
from pathlib import Path

from .attachments import classify_attachment
from .domains import extract_domain_from_email
from .headers import parse_received_chain
from .models import AttachmentMetadata, ParsedEmail

LOGGER = logging.getLogger(__name__)

class EmailParseError(ValueError):
    """Raised when an email file cannot be parsed."""


def parse_eml(path: str | Path) -> ParsedEmail:
    file_path = Path(path)
    if not file_path.exists():
        raise EmailParseError(f"Email file does not exist: {file_path}")
    if not file_path.is_file():
        raise EmailParseError(f"Email path is not a file: {file_path}")

    try:
        raw_bytes = file_path.read_bytes()
    except OSError as exc:
        raise EmailParseError(f"Unable to read email file: {exc}") from exc

    try:
        message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:  # email parser can raise several policy-specific exceptions
        raise EmailParseError(f"Unable to parse email file: {exc}") from exc

    headers = _collect_headers(message)
    from_header = _header(message, "From")
    reply_to_header = _header(message, "Reply-To")
    return_path_header = _header(message, "Return-Path")
    from_name, from_email = _first_address(from_header)
    _, reply_to_email = _first_address(reply_to_header)
    _, return_path_email = _first_address(return_path_header)
    text_body, html_body, attachments = _extract_content(message)
    received_chain = message.get_all("Received", []) or []

    parsed = ParsedEmail(
        file_path=file_path,
        file_name=file_path.name,
        raw_bytes=raw_bytes,
        headers=headers,
        from_header=from_header,
        from_name=from_name,
        from_email=from_email,
        from_domain=extract_domain_from_email(from_email),
        reply_to_header=reply_to_header,
        reply_to_email=reply_to_email,
        reply_to_domain=extract_domain_from_email(reply_to_email),
        return_path_header=return_path_header,
        return_path_email=return_path_email,
        return_path_domain=extract_domain_from_email(return_path_email),
        subject=_header(message, "Subject"),
        date=_header(message, "Date"),
        message_id=_header(message, "Message-ID"),
        received_chain=[str(value) for value in received_chain],
        received_hops=parse_received_chain([str(value) for value in received_chain]),
        text_body=text_body,
        html_body=html_body,
        attachments=attachments,
    )
    LOGGER.debug("Parsed %s with %d URL-bearing body bytes", file_path, len(text_body) + len(html_body))
    return parsed


def _collect_headers(message: Message) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for name, value in message.raw_items():
        headers.setdefault(name.lower(), []).append(str(value))
    return headers


def _header(message: Message, name: str) -> str:
    value = message.get(name, "")
    return str(value) if value is not None else ""


def _first_address(value: str) -> tuple[str, str]:
    if not value:
        return "", ""
    for display_name, address in getaddresses([value]):
        if address:
            return display_name, address.lower()
    stripped = value.strip().strip("<>").lower()
    return "", stripped if "@" in stripped else ""


def _extract_content(message: EmailMessage | Message) -> tuple[str, str, list[AttachmentMetadata]]:
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentMetadata] = []

    if message.is_multipart():
        parts = message.walk()
    else:
        parts = [message]

    for part in parts:
        if part.is_multipart():
            continue
        content_disposition = part.get_content_disposition() or ""
        filename = part.get_filename()
        content_type = part.get_content_type()

        if filename or content_disposition == "attachment":
            attachments.append(_attachment_metadata(part, filename or "(unnamed)", content_disposition))
            continue

        if content_type == "text/plain":
            text_parts.append(_safe_get_content(part))
        elif content_type == "text/html":
            html_parts.append(_safe_get_content(part))

    return "\n\n".join(part for part in text_parts if part), "\n\n".join(part for part in html_parts if part), attachments


def _safe_get_content(part: Message) -> str:
    try:
        content = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True)
        if not payload:
            return ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    return content if isinstance(content, str) else str(content)


def _attachment_metadata(part: Message, filename: str, content_disposition: str) -> AttachmentMetadata:
    payload = part.get_payload(decode=True)
    size_bytes = len(payload or b"")
    metadata = AttachmentMetadata(
        filename=filename,
        content_type=part.get_content_type(),
        size_bytes=size_bytes,
        content_disposition=content_disposition,
    )
    return classify_attachment(metadata)
