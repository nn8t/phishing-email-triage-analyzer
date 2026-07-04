# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Content-based intent signals: phishing wording and urgency detection."""

from __future__ import annotations

import re

from .brand_impersonation import mentions_known_brand
from .models import ParsedEmail
from .rules import CATEGORY_CONTENT_INTENT, SEVERITY_CRITICAL, SEVERITY_HIGH, Finding, make_finding

PHISHING_THEME_RE = re.compile(
    r"\b(login|sign\s*in|password|verify account|confirm identity|validate account|secure your account|"
    r"unusual activity|account locked|account suspended|account disabled|payment failure|wallet locked|"
    r"bank account blocked|credential|reset password)\b",
    re.IGNORECASE,
)
BUSINESS_URGENCY_RE = re.compile(
    r"\b(important update|update|notice|alert|urgent|invoice)\b|ØªØ­Ø¯ÙŠØ« Ù‡Ø§Ù…|Ø¨ÙŠØ§Ù†Ø§Øª Ø§Ù„Ø¨Ù†Ùƒ|ØªÙ†Ø¨ÙŠÙ‡|Ø¥Ø´Ø¹Ø§Ø±",
    re.IGNORECASE,
)

WALLET_LURE_RE = re.compile(
    r"verify your wallet|wallet verification|wallet locked|wallet suspended|connect wallet|validate wallet|synchronize wallet|seed phrase|recovery phrase|private key",
    re.IGNORECASE,
)
PAYMENT_LURE_RE = re.compile(
    r"update payment|update your payment|payment failed|payment details|billing issue|invoice overdue|membership expired|subscription expired|renew membership|card declined",
    re.IGNORECASE,
)
BANK_LURE_RE = re.compile(
    r"bradesco|livelo|\bbank\b|bank account|banking access|banking|account verification|card blocked|security key|transaction blocked|confirm transaction|chave de seguran[ca]|acesso bloqueado|token expired",
    re.IGNORECASE,
)
DELIVERY_LURE_RE = re.compile(
    r"delivery failed|customs fee|package held|shipment pending|update address|pay delivery fee",
    re.IGNORECASE,
)
PHARMACY_SPAM_RE = re.compile(r"\bviagra\b|\bcialis\b|\bpharmacy\b", re.IGNORECASE)
ADULT_DATING_SPAM_RE = re.compile(r"sex dating|adult dating", re.IGNORECASE)
COMMERCIAL_SPAM_RE = re.compile(r"insurance quote|\bprize\b|\breward\b|gift card|promotional discount", re.IGNORECASE)


def strip_html(value: str) -> str:
    return re.sub(r"<[^>]+>", " ", value or "")


def body_sample(parsed_email: ParsedEmail) -> str:
    return f"{parsed_email.subject}\n{parsed_email.text_body}\n{strip_html(parsed_email.html_body)}"


def has_phishing_theme(parsed_email: ParsedEmail) -> bool:
    return bool(PHISHING_THEME_RE.search(body_sample(parsed_email)))


def has_credential_theft_intent(parsed_email: ParsedEmail) -> bool:
    return bool(PHISHING_THEME_RE.search(body_sample(parsed_email)))


def has_business_urgency_wording(parsed_email: ParsedEmail) -> bool:
    return bool(BUSINESS_URGENCY_RE.search(body_sample(parsed_email)))


def has_wallet_lure(parsed_email: ParsedEmail) -> bool:
    return bool(WALLET_LURE_RE.search(body_sample(parsed_email)))


def has_payment_lure(parsed_email: ParsedEmail) -> bool:
    return bool(PAYMENT_LURE_RE.search(body_sample(parsed_email)))


def has_bank_lure(parsed_email: ParsedEmail) -> bool:
    return bool(BANK_LURE_RE.search(body_sample(parsed_email)))


def has_delivery_lure(parsed_email: ParsedEmail) -> bool:
    return bool(DELIVERY_LURE_RE.search(body_sample(parsed_email)))


def has_pharmacy_spam(parsed_email: ParsedEmail) -> bool:
    return bool(PHARMACY_SPAM_RE.search(body_sample(parsed_email)))


def has_adult_dating_spam(parsed_email: ParsedEmail) -> bool:
    return bool(ADULT_DATING_SPAM_RE.search(body_sample(parsed_email)))


def has_commercial_spam(parsed_email: ParsedEmail) -> bool:
    return bool(COMMERCIAL_SPAM_RE.search(body_sample(parsed_email)))


def has_high_risk_content_intent(parsed_email: ParsedEmail) -> bool:
    return any(
        (
            has_credential_theft_intent(parsed_email),
            has_wallet_lure(parsed_email),
            has_payment_lure(parsed_email),
            has_bank_lure(parsed_email),
        )
    )


def evaluate_content_floor_findings(
    parsed_email: ParsedEmail,
    unrelated_sender_or_link: bool,
    auth_failure: bool,
    auth_failure_or_missing: bool,
    provider_high_spam_signal: bool,
) -> list[Finding]:
    """Evaluate lure/spam findings that carry a score floor only in context."""
    findings: list[Finding] = []

    if has_wallet_lure(parsed_email) and unrelated_sender_or_link:
        findings.append(
            make_finding(
                "crypto_wallet_lure_unrelated_domain",
                "Crypto wallet lure with unrelated sender or link domain",
                CATEGORY_CONTENT_INTENT,
                30,
                "The message uses wallet verification/lock/suspension wording while the sender or link domain does not match the claimed platform.",
                optional_score_floor=85,
                remediation_hint="Treat as a likely wallet-draining phishing attempt; do not interact with any wallet connection links.",
                severity_override=SEVERITY_CRITICAL,
            )
        )

    if has_bank_lure(parsed_email) and auth_failure:
        findings.append(
            make_finding(
                "bank_brand_impersonation_auth_failure",
                "Bank brand impersonation with authentication failure",
                CATEGORY_CONTENT_INTENT,
                30,
                "The message uses bank/finance wording and trusted Authentication-Results indicate an authentication failure.",
                optional_score_floor=85,
                remediation_hint="Verify directly with the bank through a known channel before taking any action in the message.",
                severity_override=SEVERITY_CRITICAL,
            )
        )

    if has_payment_lure(parsed_email) and unrelated_sender_or_link:
        findings.append(
            make_finding(
                "payment_or_membership_lure_unrelated_domain",
                "Payment or membership lure with unrelated sender or link domain",
                CATEGORY_CONTENT_INTENT,
                25,
                "The message uses payment-update or membership-expired wording while the sender or link domain does not match the claimed service.",
                optional_score_floor=75,
                remediation_hint="Verify the request directly with the service through its official site, not through this message.",
                severity_override=SEVERITY_HIGH,
            )
        )

    if has_pharmacy_spam(parsed_email) and auth_failure:
        findings.append(
            make_finding(
                "pharmacy_spam_auth_failure",
                "Pharmacy spam with authentication failure",
                CATEGORY_CONTENT_INTENT,
                25,
                "The message contains pharmacy/prescription spam wording and trusted Authentication-Results indicate an authentication failure.",
                optional_score_floor=75,
                remediation_hint="Discard as spam; do not click links or reply.",
                severity_override=SEVERITY_HIGH,
            )
        )

    if has_adult_dating_spam(parsed_email) and auth_failure_or_missing:
        findings.append(
            make_finding(
                "adult_dating_spam_missing_or_failed_auth",
                "Adult/dating spam with missing or failed authentication",
                CATEGORY_CONTENT_INTENT,
                20,
                "The message contains adult/dating spam wording and authentication is missing, untrusted, or failed.",
                optional_score_floor=70,
                remediation_hint="Discard as spam; do not click links or reply.",
                severity_override=SEVERITY_HIGH,
            )
        )

    if has_commercial_spam(parsed_email) and provider_high_spam_signal:
        findings.append(
            make_finding(
                "insurance_spam_with_provider_signal",
                "Insurance/commercial spam with provider spam signal",
                CATEGORY_CONTENT_INTENT,
                25,
                "The message contains insurance/prize/promotional spam wording and the receiving provider already flagged it as likely spam.",
                optional_score_floor=75,
                remediation_hint="Discard as spam; the receiving provider's own filter agrees with the content signal.",
                severity_override=SEVERITY_HIGH,
            )
        )

    return findings


def evaluate_content_findings(
    parsed_email: ParsedEmail,
    auth_passes: bool,
    auth_failure: bool,
    strong_url_indicators: bool,
    has_suspicious_attachments: bool,
    reply_to_mismatch: bool,
) -> list[Finding]:
    """Evaluate content-intent rules and return any resulting findings."""
    findings: list[Finding] = []
    sample = body_sample(parsed_email)
    phishing_theme = bool(PHISHING_THEME_RE.search(sample))
    business_urgency = bool(BUSINESS_URGENCY_RE.search(sample))

    findings += _intent_findings(sample)

    if phishing_theme and (strong_url_indicators or auth_failure or has_suspicious_attachments or reply_to_mismatch):
        findings.append(
            make_finding(
                "content.phishing_theme",
                "Credential or account-action phishing theme",
                CATEGORY_CONTENT_INTENT,
                10,
                "Subject or body contains login, verification, password, payment, or account-lock wording with suspicious indicators.",
            )
        )
    elif (business_urgency or mentions_known_brand(sample)) and auth_passes and not strong_url_indicators and not has_suspicious_attachments:
        findings.append(
            make_finding(
                "content.business_urgency",
                "Business or newsletter urgency wording",
                CATEGORY_CONTENT_INTENT,
                0,
                "Business or newsletter urgency wording observed without stronger phishing indicators.",
            )
        )

    return findings


def _intent_findings(sample: str) -> list[Finding]:
    findings: list[Finding] = []
    credential_match = PHISHING_THEME_RE.search(sample)
    wallet_match = WALLET_LURE_RE.search(sample)
    payment_match = PAYMENT_LURE_RE.search(sample)
    banking_match = BANK_LURE_RE.search(sample)
    delivery_match = DELIVERY_LURE_RE.search(sample)
    commercial_match = COMMERCIAL_SPAM_RE.search(sample) or PHARMACY_SPAM_RE.search(sample) or ADULT_DATING_SPAM_RE.search(sample)

    if credential_match:
        findings.append(
            make_finding(
                "credential_theft_intent",
                "Credential/account verification intent",
                CATEGORY_CONTENT_INTENT,
                15,
                f"Content contains credential, password, sign-in, account verification, or account-lock wording: {credential_match.group(0)}.",
            )
        )
    if wallet_match:
        findings.append(
            make_finding(
                "wallet_verification_intent",
                "Wallet or crypto verification intent",
                CATEGORY_CONTENT_INTENT,
                15,
                f"Content contains wallet or recovery-secret wording: {wallet_match.group(0)}.",
                remediation_hint="Do not connect a wallet or enter seed/recovery phrases from an email link.",
                severity_override=SEVERITY_HIGH,
            )
        )
    if payment_match:
        findings.append(
            make_finding(
                "payment_update_intent",
                "Payment or billing update intent",
                CATEGORY_CONTENT_INTENT,
                12,
                f"Content contains payment, billing, membership, subscription, or card wording: {payment_match.group(0)}.",
            )
        )
    if banking_match:
        findings.append(
            make_finding(
                "banking_verification_intent",
                "Banking or transaction verification intent",
                CATEGORY_CONTENT_INTENT,
                15,
                f"Content contains banking, card, transaction, token, or security-key wording: {banking_match.group(0)}.",
                remediation_hint="Verify through the bank's official channel before acting.",
                severity_override=SEVERITY_HIGH,
            )
        )
    if delivery_match:
        findings.append(
            make_finding(
                "delivery_fee_intent",
                "Delivery, address, or customs-fee intent",
                CATEGORY_CONTENT_INTENT,
                10,
                f"Content contains delivery, customs, package, shipment, address, or delivery-fee wording: {delivery_match.group(0)}.",
            )
        )
    if commercial_match:
        findings.append(
            make_finding(
                "spam_commercial_intent",
                "Commercial spam or reward intent",
                CATEGORY_CONTENT_INTENT,
                8,
                f"Content contains prize, reward, gift card, pharmacy, dating, insurance, or promotional wording: {commercial_match.group(0)}.",
            )
        )
    return findings
