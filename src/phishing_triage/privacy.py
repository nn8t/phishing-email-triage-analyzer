# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Privacy-safe presentation helpers for generated reports."""

from __future__ import annotations

import re


EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._%+-]*@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![A-Za-z0-9._%+-])"
)


def mask_email_address(email: str) -> str:
    """Mask a single email address while preserving its domain."""
    value = (email or "").strip()
    match = EMAIL_RE.fullmatch(value)
    if not match:
        return email
    address = match.group(1)
    local_part, domain = address.split("@", 1)
    if not local_part:
        return email
    return f"{local_part[0]}***@{domain}"


def mask_emails_in_text(text: object) -> str:
    """Mask email addresses embedded in display text, including mailto links."""
    value = str(text or "")

    def replace(match: re.Match[str]) -> str:
        return mask_email_address(match.group(1))

    return EMAIL_RE.sub(replace, value)
