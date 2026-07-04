"""Header parsing helpers for authentication and received-chain evidence."""

from __future__ import annotations

import ipaddress
import re

from .domains import extract_domain_from_email, normalize_domain
from .models import AuthResultHeader, ReceivedHop


AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_.-]+)", re.IGNORECASE)
AUTH_PROPERTY_RE = re.compile(
    r"\b(smtp\.mailfrom|header\.from|header\.d|envelope-from|mailfrom)\s*=\s*([^\s;,)]+)",
    re.IGNORECASE,
)
AUTH_REASON_RE = re.compile(r'\breason\s*=\s*"?([^";]+)"?', re.IGNORECASE)
AUTHSERV_ID_TRAILING_COMMENT_RE = re.compile(r"\s*\([^()]*\)\s*$")
AUTHSERV_ID_TRAILING_VERSION_RE = re.compile(r"\s+\d+$")
DKIM_TAG_RE = re.compile(r"\b([a-zA-Z]+)\s*=\s*([^;]+)")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BRACKETED_IP_RE = re.compile(r"\[([A-Fa-f0-9:.]+)\]")


def unfold_header(value: str) -> str:
    return re.sub(r"\r?\n[ \t]+", " ", value or "").strip()


def parse_authentication_results_headers(headers: list[str]) -> list[AuthResultHeader]:
    """Parse each Authentication-Results header independently.

    Each header keeps its own authserv-id and results rather than being merged
    into one dict, so a later trust decision can be made per header instead of
    blindly combining evidence from every header in the message.
    """
    parsed_headers: list[AuthResultHeader] = []
    for header in headers:
        unfolded = unfold_header(header)
        if not unfolded:
            parsed_headers.append(AuthResultHeader(raw=header, parse_error="Empty Authentication-Results header value."))
            continue

        authserv_id = _extract_authserv_id(unfolded)
        properties = {match.group(1).lower(): match.group(2).strip() for match in AUTH_PROPERTY_RE.finditer(unfolded)}
        results = {match.group(1).lower(): match.group(2).lower() for match in AUTH_RESULT_RE.finditer(unfolded)}
        reason_match = AUTH_REASON_RE.search(unfolded)

        parsed_headers.append(
            AuthResultHeader(
                raw=unfolded,
                authserv_id=authserv_id,
                spf_result=results.get("spf", ""),
                dkim_result=results.get("dkim", ""),
                dmarc_result=results.get("dmarc", ""),
                smtp_mailfrom_domain=_property_domain(properties.get("smtp.mailfrom") or properties.get("mailfrom")),
                header_from_domain=normalize_domain(properties.get("header.from", "")),
                dkim_header_d_domain=normalize_domain(properties.get("header.d", "")),
                reason=reason_match.group(1).strip() if reason_match else "",
                parse_error="" if authserv_id else "Could not determine authserv-id from header value.",
            )
        )
    return parsed_headers


def _extract_authserv_id(value: str) -> str:
    head = value.split(";", 1)[0].strip()
    head = AUTHSERV_ID_TRAILING_COMMENT_RE.sub("", head).strip()
    head = AUTHSERV_ID_TRAILING_VERSION_RE.sub("", head).strip()
    return head


def _property_domain(value: str | None) -> str:
    if not value:
        return ""
    return extract_domain_from_email(value) or normalize_domain(value)


def parse_dkim_signature(headers: list[str]) -> dict[str, str]:
    if not headers:
        return {}
    unfolded = unfold_header(headers[0])
    return {match.group(1).lower(): match.group(2).strip() for match in DKIM_TAG_RE.finditer(unfolded)}


def extract_ip_addresses(value: str) -> list[str]:
    candidates = set(IPV4_RE.findall(value or ""))
    candidates.update(BRACKETED_IP_RE.findall(value or ""))
    valid: list[str] = []
    for candidate in candidates:
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        valid.append(str(parsed))
    return sorted(valid)


def parse_received_header(value: str) -> ReceivedHop:
    unfolded = unfold_header(value)
    from_match = re.search(r"\bfrom\s+([^\s;(]+)", unfolded, re.IGNORECASE)
    by_match = re.search(r"\bby\s+([^\s;(]+)", unfolded, re.IGNORECASE)
    timestamp = unfolded.rsplit(";", 1)[-1].strip() if ";" in unfolded else ""
    return ReceivedHop(
        raw=unfolded,
        from_host=from_match.group(1) if from_match else "",
        by_host=by_match.group(1) if by_match else "",
        ip_addresses=extract_ip_addresses(unfolded),
        timestamp=timestamp,
    )


def parse_received_chain(headers: list[str]) -> list[ReceivedHop]:
    return [parse_received_header(header) for header in headers]


def earliest_received_ip(headers: list[str]) -> str:
    first_valid = ""
    for header in reversed(headers):
        for candidate in extract_ip_addresses(header):
            if not first_valid:
                first_valid = candidate
            try:
                parsed = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if parsed.is_global:
                return candidate
    return first_valid
