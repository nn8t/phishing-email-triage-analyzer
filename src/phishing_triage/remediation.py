"""Remediation recommendation engine."""

from __future__ import annotations

from .models import AlignmentSummary, AuthenticationSummary, ParsedEmail, RiskAssessment, URLIndicator


def recommend_remediation(
    parsed_email: ParsedEmail,
    urls: list[URLIndicator],
    alignment: AlignmentSummary,
    authentication: AuthenticationSummary,
    risk: RiskAssessment,
) -> list[str]:
    steps: list[str] = []

    if risk.level in {"High", "Critical"}:
        steps.append("Quarantine the message and prevent user interaction until the indicators are reviewed.")
    else:
        steps.append("Review the message indicators before allowing any user interaction.")

    if urls:
        steps.append("Do not open links from the email. Investigate URLs in a controlled sandbox or URL analysis platform.")
    if any(indicator.is_url_shortener for indicator in urls):
        steps.append("Expand shortened URLs only in a controlled analysis environment.")
    if any(indicator.uses_ip_address for indicator in urls):
        steps.append("Treat IP-based URL hosts as suspicious and check firewall, proxy, and DNS logs for access attempts.")
    if any(indicator.has_mismatched_link_text for indicator in urls):
        steps.append("Warn users that the visible link text does not match the actual destination.")

    if alignment.reply_to_mismatch or alignment.return_path_mismatch:
        steps.append("Validate the sender through an independent trusted channel before responding.")

    if authentication.spf.status in {"fail", "warning"} or authentication.dkim.result == "missing" or authentication.dmarc.status == "fail":
        steps.append("Use mail gateway controls to block or flag similar messages based on sender, authentication, and URL indicators.")

    if any(attachment.suspicious_extension for attachment in parsed_email.attachments):
        steps.append("Do not open attachments. Submit them to malware analysis tooling if business justification exists.")

    if risk.score >= 75:
        steps.append("Search mailboxes and security telemetry for matching sender domains, Message-ID, URLs, and attachment names.")

    steps.append("Preserve the original `.eml` file and this report as investigation evidence.")
    return _dedupe(steps)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for value in values:
        if value not in seen:
            deduped.append(value)
            seen.add(value)
    return deduped
