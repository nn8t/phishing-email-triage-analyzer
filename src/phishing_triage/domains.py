"""Domain parsing and alignment helpers."""

from __future__ import annotations

import ipaddress
import re
from email.utils import parseaddr
from urllib.parse import urlparse

from .models import AlignmentSummary, DomainIndicator, ParsedEmail, URLIndicator


COMMON_COMPOUND_SUFFIXES = {
    "ac.uk",
    "co.jp",
    "co.uk",
    "com.au",
    "com.br",
    "com.mx",
    "com.sa",
    "com.sg",
    "com.tr",
    "co.nz",
    "edu.au",
    "gov.uk",
    "net.au",
    "org.au",
    "org.uk",
}

DOMAIN_TEXT_RE = re.compile(r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{2,})+)\b")


def normalize_domain(domain: str | None) -> str:
    if not domain:
        return ""
    domain = domain.strip().strip(".").lower()
    if domain.startswith("[") and domain.endswith("]"):
        domain = domain[1:-1]
    return domain


def extract_domain_from_email(value: str | None) -> str:
    if not value:
        return ""
    _, address = parseaddr(value)
    if not address and "@" in value:
        address = value.strip().strip("<>")
    if "@" not in address:
        return ""
    return normalize_domain(address.rsplit("@", 1)[1])


def extract_email_address(value: str | None) -> str:
    if not value:
        return ""
    _, address = parseaddr(value)
    if not address and "@" in value:
        address = value.strip().strip("<>")
    return address.lower()


def extract_domain_from_url(url: str | None) -> str:
    if not url:
        return ""
    parsed = urlparse(url)
    if not parsed.scheme and url.startswith("www."):
        parsed = urlparse(f"http://{url}")
    return normalize_domain(parsed.hostname or "")


def is_ip_address(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(normalize_domain(value))
    except ValueError:
        return False
    return True


def is_punycode_domain(domain: str | None) -> bool:
    domain = normalize_domain(domain)
    return any(label.startswith("xn--") for label in domain.split("."))


def get_registered_domain(domain: str | None) -> str:
    domain = normalize_domain(domain)
    if not domain or is_ip_address(domain):
        return domain
    labels = [label for label in domain.split(".") if label]
    if len(labels) <= 2:
        return domain
    suffix = ".".join(labels[-2:])
    if suffix in COMMON_COMPOUND_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def domains_align(left: str | None, right: str | None) -> bool:
    left_registered = get_registered_domain(left)
    right_registered = get_registered_domain(right)
    return bool(left_registered and right_registered and left_registered == right_registered)


def find_domain_in_text(text: str | None) -> str:
    if not text:
        return ""
    match = DOMAIN_TEXT_RE.search(text)
    return normalize_domain(match.group(1)) if match else ""


def analyze_sender_alignment(parsed_email: ParsedEmail) -> AlignmentSummary:
    summary = AlignmentSummary(
        from_domain=parsed_email.from_domain,
        reply_to_domain=parsed_email.reply_to_domain,
        return_path_domain=parsed_email.return_path_domain,
    )

    if parsed_email.from_domain and parsed_email.reply_to_domain:
        summary.reply_to_mismatch = not domains_align(parsed_email.from_domain, parsed_email.reply_to_domain)
        if summary.reply_to_mismatch:
            summary.details.append(
                f"From domain {parsed_email.from_domain} does not align with Reply-To domain {parsed_email.reply_to_domain}."
            )
        else:
            summary.details.append("From and Reply-To domains align.")
    elif parsed_email.from_domain:
        summary.details.append("Reply-To header was not present.")

    if parsed_email.from_domain and parsed_email.return_path_domain:
        summary.return_path_mismatch = not domains_align(parsed_email.from_domain, parsed_email.return_path_domain)
        if summary.return_path_mismatch:
            summary.details.append(
                f"From domain {parsed_email.from_domain} does not align with Return-Path domain {parsed_email.return_path_domain}."
            )
        else:
            summary.details.append("From and Return-Path domains align.")
    elif parsed_email.from_domain:
        summary.details.append("Return-Path header was not present.")

    return summary


def extract_domain_indicators(parsed_email: ParsedEmail, urls: list[URLIndicator]) -> list[DomainIndicator]:
    collected: dict[str, DomainIndicator] = {}

    def add(domain: str, source: str) -> None:
        normalized = normalize_domain(domain)
        if not normalized:
            return
        item = collected.get(normalized)
        if not item:
            item = DomainIndicator(
                domain=normalized,
                registered_domain=get_registered_domain(normalized),
                is_ip_address=is_ip_address(normalized),
                is_punycode=is_punycode_domain(normalized),
            )
            collected[normalized] = item
        if source not in item.sources:
            item.sources.append(source)
        if item.is_ip_address and "IP address used as host" not in item.notes:
            item.notes.append("IP address used as host")
        if item.is_punycode and "Punycode domain" not in item.notes:
            item.notes.append("Punycode domain")

    add(parsed_email.from_domain, "From")
    add(parsed_email.reply_to_domain, "Reply-To")
    add(parsed_email.return_path_domain, "Return-Path")
    for indicator in urls:
        add(indicator.domain, f"URL: {indicator.source}")
        if indicator.visible_domain:
            add(indicator.visible_domain, "Visible link text")

    return sorted(collected.values(), key=lambda item: item.domain)


def unique_external_registered_domains(urls: list[URLIndicator], from_domain: str) -> set[str]:
    from_registered = get_registered_domain(from_domain)
    external: set[str] = set()
    for indicator in urls:
        registered = get_registered_domain(indicator.domain)
        if registered and registered != from_registered:
            external.add(registered)
    return external
