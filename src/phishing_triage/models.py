"""Shared dataclasses for parsed email evidence and analysis results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .rules import Finding


@dataclass
class AttachmentMetadata:
    filename: str
    content_type: str
    size_bytes: int
    content_disposition: str
    suspicious_extension: bool = False
    suspicious_reason: str = ""
    extension: str = ""
    all_extensions: list[str] = field(default_factory=list)
    risk_category: str = ""
    risk_reasons: list[str] = field(default_factory=list)
    is_executable_or_script: bool = False
    is_macro_capable_office: bool = False
    is_risky_document: bool = False
    is_archive: bool = False
    has_double_extension: bool = False
    mime_extension_mismatch: bool = False


@dataclass
class ReceivedHop:
    raw: str
    from_host: str = ""
    by_host: str = ""
    ip_addresses: list[str] = field(default_factory=list)
    timestamp: str = ""


@dataclass
class ParsedEmail:
    file_path: Path
    file_name: str
    raw_bytes: bytes
    headers: dict[str, list[str]]
    from_header: str = ""
    from_name: str = ""
    from_email: str = ""
    from_domain: str = ""
    reply_to_header: str = ""
    reply_to_email: str = ""
    reply_to_domain: str = ""
    return_path_header: str = ""
    return_path_email: str = ""
    return_path_domain: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    received_chain: list[str] = field(default_factory=list)
    received_hops: list[ReceivedHop] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: list[AttachmentMetadata] = field(default_factory=list)

    def get_header_values(self, name: str) -> list[str]:
        return self.headers.get(name.lower(), [])


@dataclass
class URLIndicator:
    url: str
    normalized_url: str
    source: str
    original_url: str = ""
    decoded_url: str = ""
    domain: str = ""
    hostname: str = ""
    registered_domain: str = ""
    scheme: str = ""
    path: str = ""
    query: str = ""
    visible_text: str = ""
    visible_domain: str = ""
    decoded_hostname: str = ""
    uses_ip_address: bool = False
    is_url_shortener: bool = False
    is_punycode: bool = False
    has_mismatched_link_text: bool = False
    has_suspicious_tld: bool = False
    suspicious_tld: str = ""
    has_credential_path: bool = False
    has_payment_path: bool = False
    has_wallet_path: bool = False
    is_redirector: bool = False
    redirect_target: str = ""
    redirect_target_domain: str = ""
    brand_mentioned: str = ""
    brand_domain_mismatch: bool = False
    lookalike_brand: str = ""
    lookalike_target_domain: str = ""
    has_brand_lookalike: bool = False
    has_homoglyph_lookalike: bool = False
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class DomainIndicator:
    domain: str
    registered_domain: str
    sources: list[str] = field(default_factory=list)
    is_ip_address: bool = False
    is_punycode: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class AlignmentSummary:
    from_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    details: list[str] = field(default_factory=list)


@dataclass
class AuthResultHeader:
    """One parsed `Authentication-Results` header, before any trust decision.

    Authentication-Results is self-reported by whichever mail server writes it,
    so a `.eml` file can contain a header forged by the original sender. This
    record captures what was parsed, not whether it should be trusted - see
    `AuthenticationTrustSummary` for the trust classification.
    """

    raw: str
    authserv_id: str = ""
    spf_result: str = ""
    dkim_result: str = ""
    dmarc_result: str = ""
    smtp_mailfrom_domain: str = ""
    header_from_domain: str = ""
    dkim_header_d_domain: str = ""
    reason: str = ""
    parse_error: str = ""
    trust: str = "unknown"


@dataclass
class AuthenticationTrustSummary:
    """Which Authentication-Results header(s) are safe to use as evidence."""

    selected_trusted_authserv_id: str = ""
    selected_trusted_header: AuthResultHeader | None = None
    trusted_headers: list[AuthResultHeader] = field(default_factory=list)
    untrusted_headers: list[AuthResultHeader] = field(default_factory=list)
    unknown_headers: list[AuthResultHeader] = field(default_factory=list)
    ignored_headers: list[AuthResultHeader] = field(default_factory=list)
    spf_result: str = ""
    dkim_result: str = ""
    dmarc_result: str = ""
    authentication_source: str = "inconclusive"
    is_trusted: bool = False
    is_inconclusive: bool = True
    notes: list[str] = field(default_factory=list)


@dataclass
class AuthFinding:
    method: str
    result: str
    status: str
    domain: str = ""
    details: str = ""
    evidence: list[str] = field(default_factory=list)
    record: str = ""
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuthenticationSummary:
    spf: AuthFinding
    dkim: AuthFinding
    dmarc: AuthFinding
    authentication_results_headers: list[str] = field(default_factory=list)
    dkim_signature_headers: list[str] = field(default_factory=list)
    trust: AuthenticationTrustSummary = field(default_factory=AuthenticationTrustSummary)

    def findings(self) -> list[AuthFinding]:
        return [self.spf, self.dkim, self.dmarc]


@dataclass
class ESPContext:
    """Normalized ESP/SaaS infrastructure signal for one message.

    Known ESP/SaaS infrastructure (Mailchimp, SendGrid, Zendesk, ...) is
    delivery context only - it explains where a message was routed through,
    never whether the claimed brand or content is safe.
    """

    detected: bool = False
    provider_name: str = ""
    matched_domain: str = ""
    matched_signal_type: str = ""
    matched_signal_value: str = ""
    return_path_domain: str = ""
    dkim_domain: str = ""
    smtp_mailfrom_domain: str = ""
    from_domain: str = ""
    claimed_brand_or_sender_domain: str = ""
    is_platform_authenticated: bool = False
    is_brand_aligned: bool = True
    is_possible_saas_abuse: bool = False
    strong_indicators_present: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class TrustReductionSummary:
    """Explains whether/how much a positive-trust score reduction was applied."""

    signals: list[str] = field(default_factory=list)
    raw_reduction: int = 0
    applied_reduction: int = 0
    capped: bool = False
    blocked: bool = False
    blocked_reason: str = ""


@dataclass
class ProviderSecuritySignals:
    """Normalized provider spam-filter signals parsed from receiving-provider headers.

    These come from the mailbox provider's own spam filter (Microsoft's SCL,
    ProtonMail's spam score, ...) and are risk indicators, not a final
    verdict - a clean provider signal never overrides content/URL/brand/auth
    evidence, and a high one never gets diluted by it either.
    """

    provider_name: str = ""
    microsoft_scl: int | None = None
    microsoft_junk_email_detected: bool = False
    microsoft_dest_j_detected: bool = False
    microsoft_spam_filter_auth_j_detected: bool = False
    microsoft_sid_result: str = ""
    microsoft_sender_ip: str = ""
    microsoft_auth_as: str = ""
    proton_spam_yes: bool = False
    proton_spam_score: int | None = None
    proton_spam_action: str = ""
    proton_origin: str = ""


@dataclass
class BrandSignal:
    brand_name: str
    matched_text: str = ""
    matched_source: str = ""
    expected_domains: list[str] = field(default_factory=list)
    sender_domain: str = ""
    link_domains: list[str] = field(default_factory=list)
    aligned_sender: bool = False
    aligned_links: bool = False
    unrelated_sender: bool = False
    unrelated_links: list[str] = field(default_factory=list)
    impersonation_suspected: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class HtmlSignals:
    hidden_text_evidence: list[str] = field(default_factory=list)
    zero_width_character_count: int = 0
    soft_hyphen_count: int = 0
    form_actions: list[str] = field(default_factory=list)
    suspicious_form_actions: list[str] = field(default_factory=list)
    password_input_detected: bool = False
    hidden_sensitive_input_names: list[str] = field(default_factory=list)
    meta_refresh_urls: list[str] = field(default_factory=list)
    script_tag_count: int = 0
    tracking_images: list[str] = field(default_factory=list)
    remote_images: list[str] = field(default_factory=list)
    excessive_comments: bool = False
    comment_count: int = 0
    comment_text_bytes: int = 0
    invisible_span_count: int = 0


@dataclass
class RiskFactor:
    category: str
    description: str
    points: int
    evidence: str


@dataclass
class RiskAssessment:
    score: int
    level: str
    factors: list[RiskFactor] = field(default_factory=list)
    assessment_verdict: str = "Needs review"
    trust_signals: list[str] = field(default_factory=list)
    esp_findings: list[str] = field(default_factory=list)
    known_esp_return_path: bool = False
    findings: list[Finding] = field(default_factory=list)
    trust_reduction: TrustReductionSummary = field(default_factory=TrustReductionSummary)
    esp_context: ESPContext = field(default_factory=ESPContext)
    provider_signals: ProviderSecuritySignals = field(default_factory=ProviderSecuritySignals)
    score_before_floor: int = 0
    score_floor_applied: int = 0

    def __post_init__(self) -> None:
        ensure_risk_assessment_defaults(self)


@dataclass
class EvidenceItem:
    category: str
    indicator: str
    severity: str
    details: str


@dataclass
class AnalysisResult:
    parsed_email: ParsedEmail
    url_indicators: list[URLIndicator]
    domain_indicators: list[DomainIndicator]
    alignment: AlignmentSummary
    authentication: AuthenticationSummary
    risk: RiskAssessment
    remediation_steps: list[str]
    evidence_items: list[EvidenceItem]
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    provider_headers: list[str] = field(default_factory=list)
    brand_signals: list[BrandSignal] = field(default_factory=list)
    html_signals: HtmlSignals = field(default_factory=HtmlSignals)

    def __post_init__(self) -> None:
        ensure_analysis_result_defaults(self)


def ensure_risk_assessment_defaults(risk: RiskAssessment) -> RiskAssessment:
    """Fill report-only defaults for legacy/manual RiskAssessment objects."""
    if getattr(risk, "factors", None) is None:
        risk.factors = []
    if getattr(risk, "assessment_verdict", None) is None:
        risk.assessment_verdict = "Needs review"
    if getattr(risk, "trust_signals", None) is None:
        risk.trust_signals = []
    if getattr(risk, "esp_findings", None) is None:
        risk.esp_findings = []
    if getattr(risk, "known_esp_return_path", None) is None:
        risk.known_esp_return_path = False
    if getattr(risk, "findings", None) is None:
        risk.findings = []
    if getattr(risk, "trust_reduction", None) is None:
        risk.trust_reduction = TrustReductionSummary()
    if getattr(risk, "esp_context", None) is None:
        risk.esp_context = ESPContext()
    if getattr(risk, "provider_signals", None) is None:
        risk.provider_signals = ProviderSecuritySignals()
    if getattr(risk, "score_before_floor", None) is None:
        risk.score_before_floor = 0
    if getattr(risk, "score_floor_applied", None) is None:
        risk.score_floor_applied = 0
    return risk


def ensure_analysis_result_defaults(analysis: AnalysisResult) -> AnalysisResult:
    """Fill safe defaults for report fields added after older result objects."""
    ensure_risk_assessment_defaults(analysis.risk)
    if getattr(analysis, "provider_headers", None) is None:
        analysis.provider_headers = []
    if getattr(analysis, "brand_signals", None) is None:
        analysis.brand_signals = []
    if getattr(analysis, "html_signals", None) is None:
        analysis.html_signals = HtmlSignals()
    return analysis
