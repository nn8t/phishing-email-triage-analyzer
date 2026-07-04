# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Transparent, rule-based risk scoring for phishing triage evidence.

`calculate_risk` runs the full scoring flow: evaluate detection rules, collect
their findings, apply score deltas and floors, apply limited trust
reductions, clamp the result, and map it to a risk level and verdict.
"""

from __future__ import annotations

from .auth_trust import (
    authentication_passes,
    evaluate_alignment_findings,
    evaluate_authentication_findings,
    evaluate_trust_boundary_findings,
    has_auth_failure,
)
from .attachments import classify_attachments, evaluate_attachment_findings
from .brand_impersonation import detect_brand_signals, evaluate_brand_impersonation_findings
from .content_signals import (
    evaluate_content_findings,
    evaluate_content_floor_findings,
    has_high_risk_content_intent,
)
from .domains import domains_align, unique_external_registered_domains
from .esp import (
    build_esp_context,
    collect_esp_findings,
    evaluate_esp_findings,
    is_common_benign_external_domain,
    is_known_esp_saas_domain,
    is_known_newsletter_tracking_domain,
)
from .html_signals import analyze_html_signals, evaluate_html_findings
from .models import (
    AlignmentSummary,
    AttachmentMetadata,
    AuthenticationSummary,
    BrandSignal,
    EvidenceItem,
    HtmlSignals,
    ParsedEmail,
    RiskAssessment,
    RiskFactor,
    TrustReductionSummary,
    URLIndicator,
)
from .provider_headers import build_provider_security_signals, evaluate_provider_security_findings
from .rules import CATEGORY_BRAND_IMPERSONATION, CATEGORY_URL_RISK, SEVERITY_CRITICAL, SEVERITY_HIGH, Finding, make_finding, severity_from_score_delta
from .urls import has_strong_url_indicators

# Maps a rule_id to the legacy display category used by the HTML/Markdown
# report templates (Authentication, Sender Alignment, Sender Infrastructure,
# URL, Domain, Attachment, Content). This keeps report grouping stable while
# the Finding model itself uses the newer, more granular rule taxonomy in
# rules.py.
LEGACY_DISPLAY_CATEGORY = {
    "auth.dmarc_fail": "Authentication",
    "auth.dmarc_missing_strict_policy": "Authentication",
    "auth.dkim_missing_or_failed": "Authentication",
    "auth.spf_failed_or_suspicious": "Authentication",
    "dmarc_bestguesspass_weak": "Authentication",
    "trusted_authentication_results_used": "Authentication",
    "untrusted_authentication_results_ignored": "Authentication",
    "no_trusted_authentication_results": "Authentication",
    "alignment.reply_to_mismatch": "Sender Alignment",
    "alignment.return_path_mismatch": "Sender Alignment",
    "known_esp_infrastructure_detected": "Sender Infrastructure",
    "esp_platform_identity_mismatch": "Sender Infrastructure",
    "known_esp_saas_abuse_suspected": "Sender Infrastructure",
    "esp_mismatch_explained_without_strong_indicators": "Sender Infrastructure",
    "brand_mention_unrelated_sender": "Brand Impersonation",
    "brand_mention_unrelated_link_domain": "Brand Impersonation",
    "brand_impersonation_high_risk_intent": "Brand Impersonation",
    "brand_domain_alignment_observed": "Brand Impersonation",
    "brand_in_url_unrelated_domain": "Brand Impersonation",
    "brand_lookalike_domain": "Brand Impersonation",
    "homoglyph_brand_lookalike_domain": "Brand Impersonation",
    "microsoft_scl_9": "Provider Security",
    "microsoft_scl_9_junk_email": "Provider Security",
    "microsoft_scl_7_8": "Provider Security",
    "microsoft_scl_7_8_auth_failure": "Provider Security",
    "proton_x_spam_yes": "Provider Security",
    "proton_spam_score_high": "Provider Security",
    "proton_spam_action_spam": "Provider Security",
    "url.shortener": "URL",
    "url.ip_host": "URL",
    "url.punycode": "URL",
    "url.mismatched_link_text": "URL",
    "ip_url_in_sensitive_context": "URL",
    "ip_url_sensitive_context": "URL",
    "suspicious_tld_sensitive_context": "URL",
    "url_shortener_sensitive_context": "URL",
    "redirect_parameter_to_external_domain": "URL",
    "visible_link_text_domain_mismatch": "URL",
    "punycode_domain_detected": "URL",
    "suspicious_account_action_url_path": "URL",
    "attachment.suspicious_extension": "Attachment",
    "executable_or_script_attachment": "Attachment",
    "double_extension_attachment": "Attachment",
    "macro_capable_office_attachment": "Attachment",
    "suspicious_archive_attachment": "Attachment",
    "attachment_mime_extension_mismatch": "Attachment",
    "hidden_text_detected": "HTML Obfuscation",
    "zero_width_characters_detected": "HTML Obfuscation",
    "suspicious_form_action": "HTML Obfuscation",
    "meta_refresh_redirect": "HTML Obfuscation",
    "script_tag_in_email_html": "HTML Obfuscation",
    "excessive_html_comments": "HTML Obfuscation",
    "tracking_pixel_or_remote_image": "Privacy",
    "domain.multiple_external_benign": "Domain",
    "domain.multiple_external_suspicious": "Domain",
    "content.phishing_theme": "Content",
    "content.business_urgency": "Content",
    "credential_theft_intent": "Content",
    "wallet_verification_intent": "Content",
    "payment_update_intent": "Content",
    "banking_verification_intent": "Content",
    "delivery_fee_intent": "Content",
    "spam_commercial_intent": "Content",
    "crypto_wallet_lure_unrelated_domain": "Content",
    "bank_brand_impersonation_auth_failure": "Content",
    "payment_or_membership_lure_unrelated_domain": "Content",
    "pharmacy_spam_auth_failure": "Content",
    "adult_dating_spam_missing_or_failed_auth": "Content",
    "insurance_spam_with_provider_signal": "Content",
}

# A trust reduction is only ever small positive evidence (trusted auth
# results), never a substitute for a real verdict - see apply_trust_signal_reductions.
TRUST_REDUCTION_PER_SIGNAL = 3
MAX_TRUST_REDUCTION = 5
HIGH_RISK_SCORE_THRESHOLD = 50

# Findings strong enough that a trust reduction must never be applied, even if
# positive trust signals are also present. Absence of evidence never lands
# here - only rules that fired because something concrete was found.
STRONG_INDICATOR_RULE_IDS = {
    "auth.dmarc_fail",
    "auth.dmarc_missing_strict_policy",
    "auth.dkim_missing_or_failed",
    "auth.spf_failed_or_suspicious",
    "untrusted_authentication_results_ignored",
    "url.shortener",
    "url.ip_host",
    "url.punycode",
    "url.mismatched_link_text",
    "ip_url_in_sensitive_context",
    "ip_url_sensitive_context",
    "suspicious_tld_sensitive_context",
    "url_shortener_sensitive_context",
    "redirect_parameter_to_external_domain",
    "brand_in_url_unrelated_domain",
    "visible_link_text_domain_mismatch",
    "punycode_domain_detected",
    "brand_lookalike_domain",
    "homoglyph_brand_lookalike_domain",
    "attachment.suspicious_extension",
    "executable_or_script_attachment",
    "double_extension_attachment",
    "macro_capable_office_attachment",
    "suspicious_archive_attachment",
    "attachment_mime_extension_mismatch",
    "hidden_text_detected",
    "suspicious_form_action",
    "meta_refresh_redirect",
    "script_tag_in_email_html",
    "content.phishing_theme",
    "esp_platform_identity_mismatch",
    "known_esp_saas_abuse_suspected",
    "brand_mention_unrelated_sender",
    "brand_mention_unrelated_link_domain",
    "brand_impersonation_high_risk_intent",
    "microsoft_scl_9",
    "microsoft_scl_9_junk_email",
    "microsoft_scl_7_8",
    "microsoft_scl_7_8_auth_failure",
    "proton_x_spam_yes",
    "proton_spam_score_high",
    "proton_spam_action_spam",
    "crypto_wallet_lure_unrelated_domain",
    "bank_brand_impersonation_auth_failure",
    "payment_or_membership_lure_unrelated_domain",
    "pharmacy_spam_auth_failure",
    "adult_dating_spam_missing_or_failed_auth",
    "insurance_spam_with_provider_signal",
}


def calculate_risk(
    parsed_email: ParsedEmail,
    urls: list[URLIndicator],
    alignment: AlignmentSummary,
    authentication: AuthenticationSummary,
    brand_signals: list[BrandSignal] | None = None,
    html_signals: HtmlSignals | None = None,
) -> RiskAssessment:
    classify_attachments(parsed_email.attachments)
    auth_passes = authentication_passes(authentication)
    auth_failure = has_auth_failure(authentication)
    suspicious_attachments = [attachment for attachment in parsed_email.attachments if attachment.suspicious_extension]
    strong_url_indicators = has_strong_url_indicators(urls)
    known_esp_saas_return_path = is_known_esp_saas_domain(parsed_email.return_path_domain)
    known_newsletter_urls = any(is_known_newsletter_tracking_domain(indicator.domain) for indicator in urls)
    suspicious_context = bool(strong_url_indicators or alignment.reply_to_mismatch or suspicious_attachments or auth_failure)
    auth_failure_or_missing = auth_failure or not authentication.trust.is_trusted
    brand_signals = brand_signals if brand_signals is not None else detect_brand_signals(parsed_email, urls)
    html_signals = html_signals if html_signals is not None else analyze_html_signals(parsed_email.html_body)
    high_risk_content_intent = has_high_risk_content_intent(parsed_email)
    html_sensitive_context = bool(high_risk_content_intent or brand_signals or strong_url_indicators)

    esp_context = build_esp_context(parsed_email, authentication, suspicious_context)
    provider_signals = build_provider_security_signals(parsed_email)
    unrelated_sender_or_link = bool(
        alignment.reply_to_mismatch
        or alignment.return_path_mismatch
        or strong_url_indicators
        or (esp_context.detected and not esp_context.is_brand_aligned)
        or any(signal.impersonation_suspected for signal in brand_signals)
    )
    provider_high_spam_signal = bool(
        (provider_signals.microsoft_scl is not None and provider_signals.microsoft_scl >= 8)
        or provider_signals.microsoft_junk_email_detected
        or provider_signals.microsoft_dest_j_detected
    )

    trust_signals = collect_trust_signals(authentication)
    esp_findings = collect_esp_findings(esp_context, urls)

    findings: list[Finding] = []
    findings += evaluate_authentication_findings(authentication, suspicious_context)
    findings += evaluate_trust_boundary_findings(authentication.trust, suspicious_context)
    findings += evaluate_alignment_findings(alignment, auth_failure, strong_url_indicators, known_esp_saas_return_path, suspicious_context)
    findings += evaluate_esp_findings(esp_context, alignment.return_path_mismatch)
    findings += evaluate_brand_impersonation_findings(brand_signals, high_risk_content_intent)
    findings += _evaluate_url_findings(urls, brand_signals, high_risk_content_intent)
    findings += evaluate_attachment_findings(parsed_email)
    findings += evaluate_html_findings(parsed_email, html_signals, html_sensitive_context)
    findings += _evaluate_domain_findings(urls, parsed_email.from_domain, auth_passes, auth_failure, strong_url_indicators)
    findings += evaluate_content_findings(
        parsed_email,
        auth_passes=auth_passes,
        auth_failure=auth_failure,
        strong_url_indicators=strong_url_indicators,
        has_suspicious_attachments=bool(suspicious_attachments),
        reply_to_mismatch=alignment.reply_to_mismatch,
    )
    findings += evaluate_content_floor_findings(
        parsed_email,
        unrelated_sender_or_link=unrelated_sender_or_link,
        auth_failure=auth_failure,
        auth_failure_or_missing=auth_failure_or_missing,
        provider_high_spam_signal=provider_high_spam_signal,
    )
    findings += evaluate_provider_security_findings(provider_signals, auth_failure)

    raw_score = sum(finding.score_delta for finding in findings)
    reduced_score, trust_reduction = apply_trust_signal_reductions(raw_score, trust_signals, findings)
    score, score_floor_applied = _apply_score_floors(reduced_score, findings)
    level = risk_level(score)
    verdict = assessment_verdict(
        score=score,
        auth_passes=auth_passes,
        strong_url_indicators=strong_url_indicators,
        suspicious_attachments=bool(suspicious_attachments),
        auth_failure=auth_failure,
        alignment_ok=not alignment.reply_to_mismatch and (not alignment.return_path_mismatch or known_esp_saas_return_path),
        known_newsletter_context=known_esp_saas_return_path or known_newsletter_urls,
    )

    return RiskAssessment(
        score=score,
        level=level,
        factors=_findings_to_risk_factors(findings),
        assessment_verdict=verdict,
        trust_signals=trust_signals,
        esp_findings=esp_findings,
        known_esp_return_path=known_esp_saas_return_path,
        findings=findings,
        trust_reduction=trust_reduction,
        esp_context=esp_context,
        provider_signals=provider_signals,
        score_before_floor=reduced_score,
        score_floor_applied=score_floor_applied,
    )


def _evaluate_url_findings(urls: list[URLIndicator], brand_signals: list[BrandSignal], high_risk_content_intent: bool) -> list[Finding]:
    findings: list[Finding] = []
    if any(indicator.is_url_shortener for indicator in urls):
        findings.append(make_finding("url.shortener", "URL shortener detected", CATEGORY_URL_RISK, 10, "At least one URL uses a known shortening service."))
    if any(indicator.uses_ip_address for indicator in urls):
        findings.append(make_finding("url.ip_host", "IP address used directly in URL", CATEGORY_URL_RISK, 15, "At least one URL host is an IP address."))
    brand_context = bool(brand_signals)

    for indicator in urls:
        sensitive_context = _url_sensitive_context(indicator, brand_context, high_risk_content_intent)
        if indicator.uses_ip_address and sensitive_context:
            findings.append(
                make_finding(
                    "ip_url_sensitive_context",
                    "IP-based URL in sensitive context",
                    CATEGORY_URL_RISK,
                    35,
                    f"URL {indicator.url} uses IP address host {indicator.domain} in a credential/payment/wallet/banking or brand context.",
                    optional_score_floor=80,
                    remediation_hint="Legitimate brands rarely use raw IP URLs for account actions.",
                    severity_override=SEVERITY_CRITICAL,
                )
            )

        if indicator.has_suspicious_tld and sensitive_context:
            findings.append(
                make_finding(
                    "suspicious_tld_sensitive_context",
                    "Suspicious TLD in sensitive context",
                    CATEGORY_URL_RISK,
                    20,
                    f"URL domain {indicator.domain} uses .{indicator.suspicious_tld} in a brand, credential, payment, wallet, or banking context.",
                    optional_score_floor=70,
                    remediation_hint="Verify whether this domain is legitimately used by the claimed service before interacting.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if indicator.is_url_shortener and sensitive_context:
            findings.append(
                make_finding(
                    "url_shortener_sensitive_context",
                    "URL shortener in sensitive context",
                    CATEGORY_URL_RISK,
                    15,
                    f"URL {indicator.url} uses a known shortener or redirector in a brand, credential, payment, wallet, or banking context.",
                    optional_score_floor=70,
                    remediation_hint="Expand shortened URLs only in a controlled analysis environment.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if indicator.redirect_target_domain and not domains_align(indicator.domain, indicator.redirect_target_domain):
            findings.append(
                make_finding(
                    "redirect_parameter_to_external_domain",
                    "Redirect parameter points to external domain",
                    CATEGORY_URL_RISK,
                    25,
                    f"URL {indicator.url} contains a redirect parameter targeting {indicator.redirect_target_domain}, outside source domain {indicator.domain}.",
                    optional_score_floor=75 if sensitive_context else None,
                    remediation_hint="Review redirect parameters carefully; they can hide the final destination.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if indicator.brand_domain_mismatch:
            findings.append(
                make_finding(
                    "brand_in_url_unrelated_domain",
                    "Brand in URL on unrelated domain",
                    CATEGORY_BRAND_IMPERSONATION,
                    30,
                    f"URL {indicator.url} references {indicator.brand_mentioned}, but the registered domain is {indicator.registered_domain or indicator.domain}.",
                    optional_score_floor=80,
                    remediation_hint="Treat brand-bearing URLs on unrelated domains as high risk unless independently verified.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if indicator.is_punycode:
            decoded = indicator.decoded_hostname or "decode failed"
            findings.append(
                make_finding(
                    "punycode_domain_detected",
                    "Punycode domain detected",
                    CATEGORY_URL_RISK,
                    20,
                    f"Punycode domain detected: {indicator.domain}. Decoded form: {decoded}.",
                    optional_score_floor=70 if sensitive_context else None,
                    remediation_hint="Punycode can be used for internationalized domains and lookalike attacks; verify the domain carefully.",
                    severity_override=SEVERITY_HIGH if sensitive_context else None,
                )
            )

        if indicator.has_homoglyph_lookalike:
            findings.append(
                make_finding(
                    "homoglyph_brand_lookalike_domain",
                    "Homoglyph brand lookalike domain",
                    CATEGORY_BRAND_IMPERSONATION,
                    30,
                    f"Domain {indicator.domain} appears visually similar to {indicator.lookalike_brand} ({indicator.lookalike_target_domain}) using lookalike characters.",
                    optional_score_floor=80,
                    remediation_hint="Inspect the Unicode/IDNA form of the domain and verify through a trusted channel.",
                    severity_override=SEVERITY_HIGH,
                )
            )
        elif indicator.has_brand_lookalike:
            findings.append(
                make_finding(
                    "brand_lookalike_domain",
                    "Brand lookalike domain",
                    CATEGORY_BRAND_IMPERSONATION,
                    35,
                    f"Domain {indicator.domain} appears to imitate {indicator.lookalike_brand} but is not an expected brand domain ({indicator.lookalike_target_domain}).",
                    optional_score_floor=85 if high_risk_content_intent else 80,
                    remediation_hint="Treat lookalike domains as high-risk unless verified independently.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if indicator.has_mismatched_link_text:
            floor = 80 if sensitive_context else None
            findings.append(
                make_finding(
                    "visible_link_text_domain_mismatch",
                    "Mismatched visible link text and href",
                    CATEGORY_URL_RISK,
                    25,
                    f"Visible link text suggests {indicator.visible_domain}, but the actual URL points to {indicator.domain}.",
                    optional_score_floor=floor,
                    remediation_hint="Do not rely on visible link text; inspect the actual href target.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if indicator.has_credential_path or indicator.has_payment_path or indicator.has_wallet_path:
            findings.append(
                make_finding(
                    "suspicious_account_action_url_path",
                    "Credential/payment/wallet URL path",
                    CATEGORY_URL_RISK,
                    8,
                    f"URL path or query contains account-action wording: {indicator.path or indicator.query or indicator.url}.",
                    remediation_hint="Review URL paths that request login, payment, billing, wallet, or recovery actions.",
                )
            )

    return _dedupe_findings(findings)


def _url_sensitive_context(indicator: URLIndicator, brand_context: bool, high_risk_content_intent: bool) -> bool:
    return bool(
        high_risk_content_intent
        or brand_context
        or indicator.brand_mentioned
        or indicator.has_brand_lookalike
        or indicator.has_homoglyph_lookalike
        or indicator.has_credential_path
        or indicator.has_payment_path
        or indicator.has_wallet_path
    )


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    deduped: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.evidence_message)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def _evaluate_domain_findings(
    urls: list[URLIndicator],
    from_domain: str,
    auth_passes: bool,
    auth_failure: bool,
    strong_url_indicators: bool,
) -> list[Finding]:
    external_domains = unique_external_registered_domains(urls, from_domain)
    if len(external_domains) <= 1:
        return []

    benign_count = sum(1 for domain in external_domains if is_common_benign_external_domain(domain))
    mostly_benign = benign_count / len(external_domains) >= 0.6
    domain_list = ", ".join(sorted(external_domains))

    if auth_passes and mostly_benign and not strong_url_indicators:
        return [
            make_finding(
                "domain.multiple_external_benign",
                "Multiple common newsletter or social domains observed",
                CATEGORY_URL_RISK,
                0,
                domain_list,
            )
        ]
    if strong_url_indicators or auth_failure:
        return [
            make_finding(
                "domain.multiple_external_suspicious",
                "Multiple external URL domains with suspicious context",
                CATEGORY_URL_RISK,
                10,
                domain_list,
            )
        ]
    return []


def _apply_score_floors(score: int, findings: list[Finding]) -> tuple[int, int]:
    """Raise the score to the highest rule-declared floor, if any apply.

    Applied last, after trust reductions, so a floor can never be undercut by
    a positive-trust reduction. Returns (final_score, floor_that_was_applied);
    the second value is 0 when no floor raised the score.
    """
    clamped_score = max(0, min(100, score))
    floors = [finding.optional_score_floor for finding in findings if finding.optional_score_floor is not None]
    if not floors:
        return clamped_score, 0
    required_floor = max(floors)
    if clamped_score >= required_floor:
        return clamped_score, 0
    return required_floor, required_floor


def _findings_to_risk_factors(findings: list[Finding]) -> list[RiskFactor]:
    return [
        RiskFactor(
            category=LEGACY_DISPLAY_CATEGORY.get(finding.rule_id, finding.category),
            description=finding.title,
            points=finding.score_delta,
            evidence=finding.evidence_message,
        )
        for finding in findings
    ]


def risk_level(score: int) -> str:
    if score <= 24:
        return "Low"
    if score <= 49:
        return "Medium"
    if score <= 74:
        return "High"
    return "Critical"


def build_evidence_items(
    parsed_email: ParsedEmail,
    urls: list[URLIndicator],
    alignment: AlignmentSummary,
    authentication: AuthenticationSummary,
    risk: RiskAssessment,
) -> list[EvidenceItem]:
    evidence: list[EvidenceItem] = []

    for factor in risk.factors:
        if factor.category == "URL" and any(indicator.reasons or indicator.notes for indicator in urls):
            continue
        if factor.category == "Attachment" and any(attachment.suspicious_extension for attachment in parsed_email.attachments):
            continue
        _append_unique(
            evidence,
            EvidenceItem(factor.category, factor.description, severity_from_score_delta(factor.points), factor.evidence),
        )

    for finding in risk.esp_findings:
        _append_unique(
            evidence,
            EvidenceItem("Sender Infrastructure", "ESP/SaaS infrastructure context", "Info", finding),
        )

    for indicator in urls:
        url_details = [*indicator.reasons, *indicator.notes]
        if url_details:
            _append_unique(
                evidence,
                EvidenceItem(
                    "URL",
                    indicator.url,
                    _url_severity(indicator),
                    "; ".join(url_details),
                ),
            )

    for attachment in parsed_email.attachments:
        if attachment.suspicious_extension:
            _append_unique(
                evidence,
                EvidenceItem(
                    "Attachment",
                    attachment.filename,
                    _attachment_severity(attachment),
                    _attachment_detail(attachment),
                ),
            )

    return evidence


def _url_severity(indicator: URLIndicator) -> str:
    if (
        indicator.is_punycode
        or indicator.has_mismatched_link_text
        or indicator.uses_ip_address
        or indicator.has_suspicious_tld
        or indicator.redirect_target_domain
        or indicator.brand_domain_mismatch
        or indicator.has_brand_lookalike
        or indicator.has_homoglyph_lookalike
    ):
        return "High"
    if indicator.is_url_shortener:
        return "Medium"
    return "Low"


def _append_unique(evidence: list[EvidenceItem], item: EvidenceItem) -> None:
    key = (
        item.category.strip().lower(),
        item.indicator.strip().lower(),
        item.details.strip().lower(),
    )
    for existing in evidence:
        existing_key = (
            existing.category.strip().lower(),
            existing.indicator.strip().lower(),
            existing.details.strip().lower(),
        )
        if existing_key == key:
            return
    evidence.append(item)


def _attachment_detail(attachment: AttachmentMetadata) -> str:
    detail = f"{attachment.content_type}, {attachment.size_bytes} bytes"
    reasons = getattr(attachment, "risk_reasons", None) or []
    if reasons:
        detail = f"{detail}; {'; '.join(reasons)}"
    elif attachment.suspicious_reason:
        detail = f"{detail}; {attachment.suspicious_reason}"
    return detail


def _attachment_severity(attachment: AttachmentMetadata) -> str:
    if attachment.is_executable_or_script:
        return "Critical"
    if attachment.has_double_extension or attachment.is_macro_capable_office or attachment.mime_extension_mismatch:
        return "High"
    if attachment.is_archive or attachment.is_risky_document:
        return "Medium"
    return "Low"


def collect_trust_signals(authentication: AuthenticationSummary) -> list[str]:
    """Collect strong positive trust evidence only.

    Absence of a bad indicator (no attachments, no IP URL, no punycode, ...)
    is not evidence of safety and must never appear here - only trusted,
    verified authentication evidence counts. See apply_trust_signal_reductions
    for how these are turned into a (small, capped) score reduction.
    """
    if not authentication.trust.is_trusted:
        return []

    signals: list[str] = []
    if authentication.spf.result.lower() == "pass":
        signals.append("SPF pass reported by trusted Authentication-Results.")
    if authentication.dkim.result.lower() == "pass":
        signals.append("DKIM pass reported by trusted Authentication-Results.")
    if authentication.dmarc.result.lower() == "pass":
        signals.append("DMARC pass reported by trusted Authentication-Results.")
    return signals


def has_strong_malicious_indicators(findings: list[Finding]) -> bool:
    """Return True when any finding is strong enough to block a trust reduction."""
    return any(
        finding.rule_id in STRONG_INDICATOR_RULE_IDS or finding.severity in {SEVERITY_HIGH, SEVERITY_CRITICAL} for finding in findings
    )


def apply_trust_signal_reductions(
    score: int,
    trust_signals: list[str],
    findings: list[Finding],
) -> tuple[int, TrustReductionSummary]:
    """Apply a small, capped score reduction for strong positive trust evidence.

    Each trust signal is worth TRUST_REDUCTION_PER_SIGNAL points, combined and
    capped at MAX_TRUST_REDUCTION. The reduction never applies when the score
    is already in the High/Critical range or a strong malicious indicator
    fired - authentication passing does not make suspicious content safe.
    """
    clamped_score = max(0, min(100, score))
    raw_reduction = len(trust_signals) * TRUST_REDUCTION_PER_SIGNAL
    summary = TrustReductionSummary(signals=list(trust_signals), raw_reduction=raw_reduction)

    if raw_reduction == 0:
        return clamped_score, summary

    if clamped_score >= HIGH_RISK_SCORE_THRESHOLD or has_strong_malicious_indicators(findings):
        summary.blocked = True
        summary.blocked_reason = "Trust reduction was not applied because suspicious indicators are present."
        return clamped_score, summary

    summary.applied_reduction = min(raw_reduction, MAX_TRUST_REDUCTION)
    summary.capped = summary.applied_reduction < raw_reduction
    return max(0, min(100, clamped_score - summary.applied_reduction)), summary


def assessment_verdict(
    score: int,
    auth_passes: bool,
    strong_url_indicators: bool,
    suspicious_attachments: bool,
    auth_failure: bool,
    alignment_ok: bool,
    known_newsletter_context: bool,
) -> str:
    if score >= 75 and (auth_failure or strong_url_indicators or suspicious_attachments):
        return "Likely phishing"
    if score >= 50 or strong_url_indicators or suspicious_attachments:
        return "Suspicious"
    if score <= 15 and auth_passes and alignment_ok and not strong_url_indicators and not suspicious_attachments:
        return "Likely benign" if not known_newsletter_context else "Needs review"
    return "Needs review"
