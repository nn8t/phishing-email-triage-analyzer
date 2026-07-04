# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Mail provider header fingerprinting and provider spam-filter signals.

Two distinct things live here:

- `detect_provider_headers` fingerprints which relay/ESP handled the message
  (Amazon SES, SendGrid, ...) - infrastructure context only.
- `build_provider_security_signals` parses the receiving provider's own
  spam-filter verdict (Microsoft's SCL, ProtonMail's spam score, ...). These
  are risk indicators, never a final verdict: a clean provider signal must
  not override content/URL/brand/auth evidence, and a high one must not be
  diluted by an otherwise-clean message.
"""

from __future__ import annotations

import re

from .models import ParsedEmail, ProviderSecuritySignals
from .rules import CATEGORY_PROVIDER_SECURITY, SEVERITY_CRITICAL, SEVERITY_HIGH, Finding, make_finding

KNOWN_PROVIDER_HEADER_MARKERS: dict[str, str] = {
    "x-ses-outgoing": "Amazon SES",
    "x-mailgun-sid": "Mailgun",
    "x-sg-eid": "SendGrid",
    "x-mandrill-user": "Mandrill",
    "x-mc-user": "Mailchimp",
    "x-google-smtp-source": "Google Workspace / Gmail",
    "x-ms-exchange-organization-authsource": "Microsoft 365 / Exchange Online",
}


def detect_provider_headers(parsed_email: ParsedEmail) -> list[str]:
    """Return human-readable provider names fingerprinted from present headers."""
    return [
        provider_name
        for header_name, provider_name in KNOWN_PROVIDER_HEADER_MARKERS.items()
        if parsed_email.get_header_values(header_name)
    ]


# --- Microsoft ----------------------------------------------------------

MICROSOFT_SCL_HEADER = "x-ms-exchange-organization-scl"
MICROSOFT_ANTISPAM_MAILBOX_DELIVERY_HEADER = "x-microsoft-antispam-mailbox-delivery"
MICROSOFT_ANTISPAM_HEADER = "x-microsoft-antispam"
MICROSOFT_SID_RESULT_HEADER = "x-sid-result"
MICROSOFT_SENDER_IP_HEADER = "x-sender-ip"
MICROSOFT_AUTH_AS_HEADERS = ("x-ms-exchange-organization-authas", "x-ms-exchange-crosstenant-authas")
MICROSOFT_MESSAGE_DELIVERY_HEADER = "x-message-delivery"
MICROSOFT_EOP_MARKER_HEADERS = ("x-eopattributedmessage", "x-eoptenantattributedmessage")
MICROSOFT_PROVIDER_NAME = "Microsoft 365 / Exchange Online"

# RF:JunkEmail and dest:J are the standard Microsoft antispam markers for "this
# message was routed to the Junk Email folder". auth:J is a more conservative,
# less standardized fingerprint for a filter-level junk verdict - kept as a
# separate signal since it is not as reliably present as the other two.
JUNK_EMAIL_RE = re.compile(r"rf\s*:\s*junkemail", re.IGNORECASE)
DEST_JUNK_RE = re.compile(r"dest\s*:\s*j\b", re.IGNORECASE)
SPAM_FILTER_AUTH_J_RE = re.compile(r"auth\s*:\s*j\b", re.IGNORECASE)

# --- ProtonMail -----------------------------------------------------------

PROTON_SPAM_HEADER = "x-spam"
PROTON_SPAMSCORE_HEADER = "x-pm-spamscore"
PROTON_SPAM_ACTION_HEADER = "x-pm-spam-action"
PROTON_ORIGIN_HEADER = "x-pm-origin"
PROTON_PROVIDER_NAME = "Proton Mail"


def _first_header(parsed_email: ParsedEmail, name: str) -> str:
    values = parsed_email.get_header_values(name)
    return values[0].strip() if values else ""


def _has_header(parsed_email: ParsedEmail, name: str) -> bool:
    return bool(parsed_email.get_header_values(name))


def _parse_leading_int(value: str) -> int | None:
    if not value:
        return None
    match = re.match(r"-?\d+", value.strip())
    if not match:
        return None
    try:
        return int(match.group(0))
    except ValueError:
        return None


def build_provider_security_signals(parsed_email: ParsedEmail) -> ProviderSecuritySignals:
    """Parse whichever Microsoft/ProtonMail provider headers are present.

    Missing headers simply leave their fields at the default (None/False/"");
    no header is required to be present, and malformed values never raise.
    """
    scl_raw = _first_header(parsed_email, MICROSOFT_SCL_HEADER)
    antispam_text = " ".join(
        filter(
            None,
            (
                _first_header(parsed_email, MICROSOFT_ANTISPAM_MAILBOX_DELIVERY_HEADER),
                _first_header(parsed_email, MICROSOFT_ANTISPAM_HEADER),
                _first_header(parsed_email, MICROSOFT_MESSAGE_DELIVERY_HEADER),
            ),
        )
    )
    auth_as = ""
    for header_name in MICROSOFT_AUTH_AS_HEADERS:
        auth_as = _first_header(parsed_email, header_name)
        if auth_as:
            break

    has_microsoft_marker = any(
        _has_header(parsed_email, name)
        for name in (
            MICROSOFT_SCL_HEADER,
            MICROSOFT_ANTISPAM_MAILBOX_DELIVERY_HEADER,
            MICROSOFT_ANTISPAM_HEADER,
            MICROSOFT_SID_RESULT_HEADER,
            MICROSOFT_SENDER_IP_HEADER,
            MICROSOFT_MESSAGE_DELIVERY_HEADER,
            *MICROSOFT_AUTH_AS_HEADERS,
            *MICROSOFT_EOP_MARKER_HEADERS,
        )
    )

    spam_raw = _first_header(parsed_email, PROTON_SPAM_HEADER)
    has_proton_marker = any(
        _has_header(parsed_email, name)
        for name in (PROTON_SPAM_HEADER, PROTON_SPAMSCORE_HEADER, PROTON_SPAM_ACTION_HEADER, PROTON_ORIGIN_HEADER)
    )

    provider_name = MICROSOFT_PROVIDER_NAME if has_microsoft_marker else (PROTON_PROVIDER_NAME if has_proton_marker else "")

    return ProviderSecuritySignals(
        provider_name=provider_name,
        microsoft_scl=_parse_leading_int(scl_raw),
        microsoft_junk_email_detected=bool(JUNK_EMAIL_RE.search(antispam_text)),
        microsoft_dest_j_detected=bool(DEST_JUNK_RE.search(antispam_text)),
        microsoft_spam_filter_auth_j_detected=bool(SPAM_FILTER_AUTH_J_RE.search(antispam_text)),
        microsoft_sid_result=_first_header(parsed_email, MICROSOFT_SID_RESULT_HEADER),
        microsoft_sender_ip=_first_header(parsed_email, MICROSOFT_SENDER_IP_HEADER),
        microsoft_auth_as=auth_as,
        proton_spam_yes=spam_raw.strip().lower() == "yes",
        proton_spam_score=_parse_leading_int(_first_header(parsed_email, PROTON_SPAMSCORE_HEADER)),
        proton_spam_action=_first_header(parsed_email, PROTON_SPAM_ACTION_HEADER).strip().lower(),
        proton_origin=_first_header(parsed_email, PROTON_ORIGIN_HEADER),
    )


def evaluate_provider_security_findings(signals: ProviderSecuritySignals, auth_failure: bool) -> list[Finding]:
    """Evaluate provider spam-filter findings. Each carries a score floor.

    Findings are mutually exclusive per provider (strongest match wins) so a
    single provider verdict is never double-counted across two findings.
    """
    findings: list[Finding] = []

    scl = signals.microsoft_scl
    if scl is not None and scl >= 9:
        if signals.microsoft_junk_email_detected or signals.microsoft_dest_j_detected:
            findings.append(
                make_finding(
                    "microsoft_scl_9_junk_email",
                    "Microsoft SCL 9 with JunkEmail delivery",
                    CATEGORY_PROVIDER_SECURITY,
                    45,
                    f"Microsoft SCL is {scl} and JunkEmail/dest:J was detected.",
                    optional_score_floor=85,
                    remediation_hint="Treat this message as provider-confirmed spam/phishing regardless of other signals.",
                    severity_override=SEVERITY_CRITICAL,
                )
            )
        else:
            findings.append(
                make_finding(
                    "microsoft_scl_9",
                    "Microsoft SCL 9",
                    CATEGORY_PROVIDER_SECURITY,
                    35,
                    f"Microsoft SCL is {scl}, indicating a high-confidence spam/phishing provider verdict.",
                    optional_score_floor=75,
                    remediation_hint="Investigate further even if other indicators look clean; SCL 9 is a strong provider verdict.",
                    severity_override=SEVERITY_CRITICAL,
                )
            )
    elif scl is not None and 7 <= scl <= 8:
        if auth_failure:
            findings.append(
                make_finding(
                    "microsoft_scl_7_8_auth_failure",
                    "Microsoft SCL 7-8 with authentication failure",
                    CATEGORY_PROVIDER_SECURITY,
                    35,
                    f"Microsoft SCL is {scl} and trusted authentication results indicate failure or missing authentication.",
                    optional_score_floor=75,
                    remediation_hint="Treat as high risk; provider spam score and authentication failure agree.",
                    severity_override=SEVERITY_CRITICAL,
                )
            )
        else:
            findings.append(
                make_finding(
                    "microsoft_scl_7_8",
                    "Microsoft SCL 7-8",
                    CATEGORY_PROVIDER_SECURITY,
                    25,
                    f"Microsoft SCL is {scl}.",
                    optional_score_floor=65,
                    remediation_hint="Review content and links; SCL 7-8 indicates a probable spam/phishing verdict.",
                    severity_override=SEVERITY_HIGH,
                )
            )

    if signals.proton_spam_action == "spam":
        findings.append(
            make_finding(
                "proton_spam_action_spam",
                "ProtonMail spam action is spam",
                CATEGORY_PROVIDER_SECURITY,
                45,
                "ProtonMail spam action is spam.",
                optional_score_floor=85,
                remediation_hint="Treat this message as provider-confirmed spam regardless of other signals.",
                severity_override=SEVERITY_CRITICAL,
            )
        )
    elif signals.proton_spam_score is not None and signals.proton_spam_score >= 80:
        findings.append(
            make_finding(
                "proton_spam_score_high",
                "ProtonMail spam score is high",
                CATEGORY_PROVIDER_SECURITY,
                45,
                "ProtonMail spam score is high.",
                optional_score_floor=85,
                remediation_hint="Investigate further even if other indicators look clean.",
                severity_override=SEVERITY_CRITICAL,
            )
        )
    elif signals.proton_spam_yes:
        findings.append(
            make_finding(
                "proton_x_spam_yes",
                "ProtonMail X-Spam is Yes",
                CATEGORY_PROVIDER_SECURITY,
                35,
                "ProtonMail X-Spam is Yes.",
                optional_score_floor=75,
                remediation_hint="Treat as high risk based on the receiving provider's own spam classification.",
                severity_override=SEVERITY_CRITICAL,
            )
        )

    return findings
