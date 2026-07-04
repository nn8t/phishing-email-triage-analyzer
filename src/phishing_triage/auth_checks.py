"""SPF, DKIM, and DMARC evidence collection.

The functions in this module intentionally avoid overstating authentication
certainty. Archived `.eml` files often lack the SMTP session context needed for
full SPF evaluation, and DKIM verification depends on DNS availability and
message preservation.
"""

from __future__ import annotations

import logging

from .auth_trust import classify_authentication_results
from .domains import domains_align, normalize_domain
from .headers import earliest_received_ip, parse_authentication_results_headers, parse_dkim_signature
from .models import AuthenticationSummary, AuthenticationTrustSummary, AuthFinding, ParsedEmail

LOGGER = logging.getLogger(__name__)


def analyze_authentication(parsed_email: ParsedEmail, enable_dns: bool = True) -> AuthenticationSummary:
    auth_headers = parsed_email.get_header_values("Authentication-Results")
    dkim_headers = parsed_email.get_header_values("DKIM-Signature")
    parsed_auth_headers = parse_authentication_results_headers(auth_headers)
    trust = classify_authentication_results(parsed_auth_headers)
    dkim_tags = parse_dkim_signature(dkim_headers)

    spf = _analyze_spf(parsed_email, trust, enable_dns)
    dkim = _analyze_dkim(parsed_email, trust, dkim_tags, dkim_headers, enable_dns)
    dmarc = _analyze_dmarc(parsed_email, trust, dkim_tags, enable_dns)

    return AuthenticationSummary(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        authentication_results_headers=auth_headers,
        dkim_signature_headers=dkim_headers,
        trust=trust,
    )


def _analyze_spf(parsed_email: ParsedEmail, trust: AuthenticationTrustSummary, enable_dns: bool) -> AuthFinding:
    selected = trust.selected_trusted_header
    evidence: list[str] = []
    properties: dict[str, object] = {"authserv_id": selected.authserv_id if selected else ""}
    result = (selected.spf_result if selected else "") or "unknown"

    domain = (selected.smtp_mailfrom_domain if selected else "") or parsed_email.return_path_domain

    if selected and selected.spf_result:
        evidence.append(f"Trusted Authentication-Results ({selected.authserv_id}) reported SPF as {selected.spf_result}.")
    if trust.untrusted_headers:
        evidence.append("Untrusted Authentication-Results header observed. It was not used as a trust signal.")
    if parsed_email.return_path_email:
        evidence.append(f"Return-Path email: {parsed_email.return_path_email}.")

    sending_ip = earliest_received_ip(parsed_email.received_chain)
    if sending_ip:
        evidence.append(f"Earliest observed Received-chain IP: {sending_ip}.")
        properties["earliest_received_ip"] = sending_ip

    record = ""
    if enable_dns and domain:
        record, lookup_note = _find_spf_record(domain)
        if record:
            evidence.append(f"SPF policy found for {domain}: {record}")
        elif lookup_note:
            evidence.append(lookup_note)
    elif not enable_dns:
        evidence.append("DNS lookups disabled; SPF policy was not queried.")

    if result == "unknown" and record:
        result = "policy_found"
        status = "informational"
        details = "SPF TXT policy exists, but full SPF evaluation was not possible from the saved email alone."
    else:
        status = _status_from_auth_result(result)
        details = "SPF evidence was collected from trusted Authentication-Results, Return-Path, Received headers, and DNS policy where available."
        if result == "unknown":
            details = "No trusted SPF result was found in Authentication-Results, and full SPF evaluation was not possible."

    return AuthFinding(
        method="SPF",
        result=result,
        status=status,
        domain=domain,
        details=details,
        evidence=evidence,
        record=record,
        properties=properties,
    )


def _analyze_dkim(
    parsed_email: ParsedEmail,
    trust: AuthenticationTrustSummary,
    dkim_tags: dict[str, str],
    dkim_headers: list[str],
    enable_dns: bool,
) -> AuthFinding:
    selected = trust.selected_trusted_header
    trusted_dkim_result = selected.dkim_result if selected else ""
    evidence: list[str] = []
    properties: dict[str, object] = {"authserv_id": selected.authserv_id if selected else ""}
    result = trusted_dkim_result or "missing"
    status = _status_from_auth_result(result)
    domain = normalize_domain(dkim_tags.get("d", ""))
    selector = dkim_tags.get("s", "")
    record = ""

    if trusted_dkim_result:
        evidence.append(f"Trusted Authentication-Results ({selected.authserv_id}) reported DKIM as {trusted_dkim_result}.")
    if trust.untrusted_headers:
        evidence.append("Untrusted Authentication-Results header observed. It was not used as a trust signal.")
    if dkim_headers:
        evidence.append("DKIM-Signature header is present.")
        if domain:
            evidence.append(f"DKIM signing domain: {domain}.")
        if selector:
            evidence.append(f"DKIM selector: {selector}.")
        if result == "missing":
            result = "present_but_not_fully_verified"
            status = "informational"
    else:
        evidence.append("No DKIM-Signature header was present.")

    if enable_dns and domain and selector:
        query_name = f"{selector}._domainkey.{domain}"
        records, lookup_note = _lookup_txt(query_name)
        record = next((item for item in records if "V=DKIM1" in item.upper() or "p=" in item.lower()), "")
        if record:
            evidence.append(f"DKIM selector TXT record found at {query_name}.")
        elif lookup_note:
            evidence.append(lookup_note)
    elif not enable_dns:
        evidence.append("DNS lookups disabled; DKIM selector record was not queried.")

    if dkim_headers:
        verified, note = _attempt_dkimpy_verification(parsed_email.raw_bytes)
        if note:
            evidence.append(note)
        if verified is True:
            result = "pass"
            status = "pass"
        elif verified is False and trusted_dkim_result in {"fail", "permerror"}:
            status = "fail"

    details = "DKIM evidence was collected from trusted Authentication-Results, DKIM-Signature, selector DNS, and optional dkimpy verification."
    if result == "missing":
        details = "No DKIM-Signature header or trusted DKIM pass evidence was found."
    elif result == "present_but_not_fully_verified":
        details = "A DKIM-Signature header exists, but cryptographic verification was not completed successfully."

    properties.update({"selector": selector, "signing_domain": domain})
    return AuthFinding(
        method="DKIM",
        result=result,
        status=status,
        domain=domain,
        details=details,
        evidence=evidence,
        record=record,
        properties=properties,
    )


def _analyze_dmarc(parsed_email: ParsedEmail, trust: AuthenticationTrustSummary, dkim_tags: dict[str, str], enable_dns: bool) -> AuthFinding:
    selected = trust.selected_trusted_header
    trusted_dmarc_result = selected.dmarc_result if selected else ""
    evidence: list[str] = []
    properties: dict[str, object] = {"authserv_id": selected.authserv_id if selected else ""}
    result = trusted_dmarc_result or "unknown"
    status = _status_from_auth_result(result)
    domain = parsed_email.from_domain
    record = ""
    dmarc_tags: dict[str, str] = {}

    if trusted_dmarc_result:
        evidence.append(f"Trusted Authentication-Results ({selected.authserv_id}) reported DMARC as {trusted_dmarc_result}.")
    if trust.untrusted_headers:
        evidence.append("Untrusted Authentication-Results header observed. It was not used as a trust signal.")

    if enable_dns and domain:
        record, lookup_note = _find_dmarc_record(domain)
        if record:
            dmarc_tags = _parse_semicolon_tags(record)
            policy = dmarc_tags.get("p", "unknown")
            evidence.append(f"DMARC policy found for {domain}: p={policy}.")
            if result == "unknown":
                result = "policy_found"
                status = "informational"
        elif lookup_note:
            evidence.append(lookup_note)
    elif not enable_dns:
        evidence.append("DNS lookups disabled; DMARC policy was not queried.")

    dkim_domain = normalize_domain(dkim_tags.get("d", ""))
    spf_domain = parsed_email.return_path_domain
    dkim_aligned = domains_align(domain, dkim_domain) if domain and dkim_domain else False
    spf_aligned = domains_align(domain, spf_domain) if domain and spf_domain else False
    properties.update(
        {
            "policy": dmarc_tags.get("p", ""),
            "dkim_domain": dkim_domain,
            "spf_domain": spf_domain,
            "dkim_aligned": dkim_aligned,
            "spf_aligned": spf_aligned,
        }
    )
    if domain:
        evidence.append(f"Header From domain: {domain}.")
    if dkim_domain:
        evidence.append(f"DKIM alignment with From domain: {dkim_aligned}.")
    if spf_domain:
        evidence.append(f"SPF/Return-Path alignment with From domain: {spf_aligned}.")

    details = "DMARC evidence was collected from trusted Authentication-Results, DNS policy, and available SPF/DKIM alignment indicators."
    if result == "unknown":
        details = "No trusted DMARC Authentication-Results entry or DNS policy evidence was available."

    return AuthFinding(
        method="DMARC",
        result=result,
        status=status,
        domain=domain,
        details=details,
        evidence=evidence,
        record=record,
        properties=properties,
    )


def _status_from_auth_result(result: str) -> str:
    lowered = (result or "").lower()
    if lowered == "pass":
        return "pass"
    if lowered in {"fail", "permerror"}:
        return "fail"
    if lowered in {"softfail", "temperror", "neutral"}:
        return "warning"
    if lowered in {"policy_found", "present_but_not_fully_verified", "bestguesspass"}:
        return "informational"
    return "unknown"


def _find_spf_record(domain: str) -> tuple[str, str]:
    records, note = _lookup_txt(domain)
    for record in records:
        if record.lower().startswith("v=spf1"):
            return record, ""
    return "", note or f"No SPF TXT policy found for {domain}."


def _find_dmarc_record(domain: str) -> tuple[str, str]:
    query_name = f"_dmarc.{domain}"
    records, note = _lookup_txt(query_name)
    for record in records:
        if record.lower().startswith("v=dmarc1"):
            return record, ""
    return "", note or f"No DMARC TXT policy found for {domain}."


def _lookup_txt(name: str) -> tuple[list[str], str]:
    try:
        import dns.resolver
    except ImportError:
        return [], "dnspython is not installed; DNS TXT lookups are unavailable."

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2.0
        resolver.lifetime = 2.0
        answers = resolver.resolve(name, "TXT")
    except Exception as exc:
        LOGGER.debug("TXT lookup failed for %s: %s", name, exc)
        return [], f"TXT lookup failed for {name}: {exc.__class__.__name__}."

    records: list[str] = []
    for answer in answers:
        strings = getattr(answer, "strings", None)
        if strings:
            records.append("".join(part.decode("utf-8", errors="replace") for part in strings))
        else:
            records.append(str(answer).strip('"'))
    return records, ""


def _parse_semicolon_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def _attempt_dkimpy_verification(raw_bytes: bytes) -> tuple[bool | None, str]:
    try:
        import dkim
    except ImportError:
        return None, "dkimpy is not installed; DKIM cryptographic verification was skipped."

    try:
        verified = bool(dkim.verify(raw_bytes))
    except Exception as exc:
        LOGGER.debug("dkimpy verification failed: %s", exc)
        return None, f"dkimpy verification could not be completed: {exc.__class__.__name__}."
    if verified:
        return True, "dkimpy cryptographic verification returned pass."
    return False, "dkimpy cryptographic verification did not return pass; treat as inconclusive unless Authentication-Results states fail."
