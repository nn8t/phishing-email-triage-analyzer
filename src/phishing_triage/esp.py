# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Email service provider and SaaS infrastructure detection and interpretation.

Known ESP/SaaS infrastructure (Mailchimp, SendGrid, Zendesk, Salesforce, ...)
can be abused just as easily as any other delivery channel - a phishing
message can be sent through Zendesk, a fake payment lure through Amazon SES,
and so on. Everything in this module treats ESP/SaaS infrastructure as
context to explain a mismatch, never as proof that a message is safe.
"""

from __future__ import annotations

from .brand_impersonation import mentions_known_brand
from .content_signals import body_sample
from .domains import extract_domain_from_email, get_registered_domain, normalize_domain
from .models import AuthenticationSummary, ESPContext, ParsedEmail, URLIndicator
from .rules import CATEGORY_SENDER_INFRASTRUCTURE, Finding, make_finding

KNOWN_ESP_DOMAINS = {
    "amazonses.com",
    "campaignmonitor.com",
    "constantcontact.com",
    "hubspotemail.net",
    "list-manage.com",
    "mailchimp.com",
    "mailgun.org",
    "mandrillapp.com",
    "mcdlv.net",
    "sendgrid.net",
}

NEWSLETTER_TRACKING_DOMAINS = {
    "campaignmonitor.com",
    "constantcontact.com",
    "hubspotemail.net",
    "list-manage.com",
    "mailchimp.com",
    "mcdlv.net",
}

COMMON_BENIGN_EXTERNAL_DOMAINS = {
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    *KNOWN_ESP_DOMAINS,
}

# Broader ESP/SaaS platform list (mail-sending ESPs plus SaaS platforms whose
# outbound mail is often mistaken for a trust signal). Kept as a plain set for
# now - TODO(config): move to a project config file once one exists, so this
# list doesn't require a code change to extend.
KNOWN_ESP_SAAS_DOMAINS = frozenset(
    KNOWN_ESP_DOMAINS
    | {
        "zendesk.com",
        "freshdesk.com",
        "intercom.io",
        "hubspot.com",
        "salesforce.com",
        "oracleemaildelivery.com",
    }
)

PROVIDER_DISPLAY_NAMES = {
    "amazonses.com": "Amazon SES",
    "campaignmonitor.com": "Campaign Monitor",
    "constantcontact.com": "Constant Contact",
    "freshdesk.com": "Freshdesk",
    "hubspot.com": "HubSpot",
    "hubspotemail.net": "HubSpot",
    "intercom.io": "Intercom",
    "list-manage.com": "Mailchimp",
    "mailchimp.com": "Mailchimp",
    "mailgun.org": "Mailgun",
    "mandrillapp.com": "Mandrill",
    "mcdlv.net": "Mailchimp",
    "oracleemaildelivery.com": "Oracle Email Delivery",
    "salesforce.com": "Salesforce",
    "sendgrid.net": "SendGrid",
    "zendesk.com": "Zendesk",
}


def is_known_esp_domain(domain: str | None) -> bool:
    """Return True when a domain belongs to common ESP infrastructure."""
    return _domain_matches(domain, KNOWN_ESP_DOMAINS)


def is_known_newsletter_tracking_domain(domain: str | None) -> bool:
    """Return True for common newsletter click-tracking infrastructure."""
    return _domain_matches(domain, NEWSLETTER_TRACKING_DOMAINS)


def is_common_benign_external_domain(domain: str | None) -> bool:
    """Return True for common social/media/newsletter domains."""
    return _domain_matches(domain, COMMON_BENIGN_EXTERNAL_DOMAINS)


def is_known_esp_saas_domain(domain: str | None) -> bool:
    """Return True for known ESP/SaaS platform infrastructure (mail or web app)."""
    return _domain_matches(domain, KNOWN_ESP_SAAS_DOMAINS)


def _domain_matches(domain: str | None, known_domains: set[str] | frozenset[str]) -> bool:
    normalized = normalize_domain(domain)
    if not normalized:
        return False
    registered = get_registered_domain(normalized)
    return normalized in known_domains or registered in known_domains or any(normalized.endswith(f".{item}") for item in known_domains)


def _provider_display_name(matched_domain: str) -> str:
    return PROVIDER_DISPLAY_NAMES.get(matched_domain, matched_domain)


def build_esp_context(
    parsed_email: ParsedEmail,
    authentication: AuthenticationSummary,
    strong_indicators_present: bool,
) -> ESPContext:
    """Detect known ESP/SaaS infrastructure and whether it aligns with the claimed sender.

    Signals are checked in order of how hard they are to forge from inside the
    message itself: Return-Path, trusted smtp.mailfrom, trusted DKIM header.d,
    the raw DKIM-Signature d= domain, then Message-ID. From/sender domain is
    recorded as context only, never used to claim ESP/SaaS is present.
    """
    trusted_header = authentication.trust.selected_trusted_header
    message_id_domain = extract_domain_from_email(parsed_email.message_id)

    context = ESPContext(
        return_path_domain=parsed_email.return_path_domain,
        dkim_domain=authentication.dkim.domain,
        smtp_mailfrom_domain=authentication.spf.domain,
        from_domain=parsed_email.from_domain,
        claimed_brand_or_sender_domain=parsed_email.from_domain,
        strong_indicators_present=strong_indicators_present,
    )

    candidates = [
        ("return_path", parsed_email.return_path_domain),
        ("smtp_mailfrom", authentication.spf.domain),
        ("dkim_header_d", trusted_header.dkim_header_d_domain if trusted_header else ""),
        ("dkim_signature", authentication.dkim.domain),
        ("message_id", message_id_domain),
    ]
    for signal_type, domain in candidates:
        if domain and is_known_esp_saas_domain(domain):
            context.detected = True
            context.matched_signal_type = signal_type
            context.matched_signal_value = domain
            context.matched_domain = get_registered_domain(domain)
            context.provider_name = _provider_display_name(context.matched_domain)
            break

    if not context.detected:
        return context

    context.is_platform_authenticated = authentication.trust.is_trusted and (
        authentication.spf.result.lower() == "pass"
        or authentication.dkim.result.lower() == "pass"
        or authentication.dmarc.result.lower() == "pass"
    )
    # Content mentioning a known brand while routed through generic ESP/SaaS
    # infrastructure is a mismatch worth flagging - platform authentication
    # only proves the platform's own identity, not the claimed brand's.
    context.is_brand_aligned = not mentions_known_brand(body_sample(parsed_email))
    context.is_possible_saas_abuse = not context.is_brand_aligned and strong_indicators_present
    return context


def evaluate_esp_findings(context: ESPContext, has_alignment_mismatch: bool) -> list[Finding]:
    """Evaluate ESP/SaaS interpretation findings. Detection alone never scores points."""
    if not context.detected:
        return []

    provider = context.provider_name or context.matched_domain
    findings = [
        make_finding(
            "known_esp_infrastructure_detected",
            "Known ESP/SaaS infrastructure detected",
            CATEGORY_SENDER_INFRASTRUCTURE,
            0,
            f"Known ESP/SaaS infrastructure detected: {provider}. This is infrastructure context only, not a trust signal.",
            remediation_hint="Review whether the authenticated platform identity aligns with the claimed sender, brand, and links.",
        )
    ]

    if not context.is_brand_aligned:
        if context.strong_indicators_present:
            findings.append(
                make_finding(
                    "known_esp_saas_abuse_suspected",
                    "Possible ESP/SaaS abuse with suspicious content",
                    CATEGORY_SENDER_INFRASTRUCTURE,
                    20,
                    "Known ESP/SaaS infrastructure is present, but suspicious content or mismatched brand/link indicators prevent any trust reduction.",
                    optional_score_floor=75,
                    remediation_hint="Treat ESP/SaaS infrastructure as delivery context only; investigate the claimed brand, CTA links, and authentication alignment.",
                    severity_override="High",
                )
            )
        else:
            findings.append(
                make_finding(
                    "esp_platform_identity_mismatch",
                    "ESP/SaaS platform identity does not match claimed brand",
                    CATEGORY_SENDER_INFRASTRUCTURE,
                    10,
                    f"The message appears to use {provider} infrastructure while claiming or referencing another brand. "
                    "Platform authentication does not prove the claimed brand authorized the message.",
                    remediation_hint="Verify whether the brand domain aligns with DKIM, DMARC, From, and CTA/link domains.",
                )
            )
    elif has_alignment_mismatch and not context.strong_indicators_present:
        findings.append(
            make_finding(
                "esp_mismatch_explained_without_strong_indicators",
                "ESP/SaaS infrastructure may explain sender mismatch",
                CATEGORY_SENDER_INFRASTRUCTURE,
                0,
                "Known ESP/SaaS infrastructure may explain the envelope/header sender mismatch because no strong phishing indicators were detected.",
                remediation_hint="Continue to review content and URLs; infrastructure alone is not proof of safety.",
            )
        )

    return findings


def collect_esp_findings(context: ESPContext, urls: list[URLIndicator]) -> list[str]:
    """Return human-readable notes about known ESP/SaaS or newsletter infrastructure."""
    findings: list[str] = []
    if context.detected:
        provider = context.provider_name or context.matched_domain
        findings.append(
            f"Known ESP/SaaS infrastructure detected: {provider} (matched via {context.matched_signal_type}: "
            f"{context.matched_signal_value}). This is delivery infrastructure context only and was not used as a "
            "positive trust signal."
        )
        if not context.is_brand_aligned:
            if context.strong_indicators_present:
                findings.append(
                    "Known ESP/SaaS infrastructure is present, but suspicious content, brand, URL, authentication, "
                    "or attachment indicators prevent any trust reduction."
                )
            else:
                findings.append(
                    "The message references a brand that does not clearly match the authenticated ESP/SaaS platform. "
                    "Platform authentication does not prove the claimed brand authorized the message."
                )

    newsletter_domains = sorted(
        {
            get_registered_domain(indicator.domain)
            for indicator in urls
            if is_known_newsletter_tracking_domain(indicator.domain)
        }
    )
    if newsletter_domains:
        findings.append(f"Newsletter tracking infrastructure observed: {', '.join(newsletter_domains)}.")
    return findings
