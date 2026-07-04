# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Shared rule/finding model for the phishing triage detection engine.

Every detection rule in the scoring pipeline produces zero or more `Finding`
records instead of mutating score state directly. This keeps each rule
independently testable and keeps the scoring breakdown fully explainable.
"""

from __future__ import annotations

from dataclasses import dataclass, field

CATEGORY_AUTHENTICATION = "authentication"
CATEGORY_AUTH_TRUST_BOUNDARY = "auth_trust_boundary"
CATEGORY_PROVIDER_SECURITY = "provider_security"
CATEGORY_BRAND_IMPERSONATION = "brand_impersonation"
CATEGORY_CONTENT_INTENT = "content_intent"
CATEGORY_URL_RISK = "url_risk"
CATEGORY_ATTACHMENT_RISK = "attachment_risk"
CATEGORY_HTML_OBFUSCATION = "html_obfuscation"
CATEGORY_SENDER_INFRASTRUCTURE = "sender_infrastructure"
CATEGORY_PRIVACY = "privacy"
CATEGORY_REPORT_SAFETY = "report_safety"

SEVERITY_INFO = "Info"
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITY_CRITICAL = "Critical"


@dataclass
class Finding:
    """One rule-evaluation result contributing to the overall risk score."""

    rule_id: str
    title: str
    category: str
    severity: str
    score_delta: int
    evidence_message: str
    optional_score_floor: int | None = None
    remediation_hint: str = ""
    raw_indicators: list[str] = field(default_factory=list)


def severity_from_score_delta(score_delta: int) -> str:
    """Map a score delta to a severity label using the project's tiered rubric."""
    if score_delta <= 0:
        return SEVERITY_INFO
    if score_delta >= 20:
        return SEVERITY_HIGH
    if score_delta >= 10:
        return SEVERITY_MEDIUM
    return SEVERITY_LOW


def make_finding(
    rule_id: str,
    title: str,
    category: str,
    score_delta: int,
    evidence_message: str,
    optional_score_floor: int | None = None,
    remediation_hint: str = "",
    raw_indicators: list[str] | None = None,
    severity_override: str | None = None,
) -> Finding:
    """Build a Finding with severity derived automatically from its score delta.

    Pass `severity_override` for findings whose visibility shouldn't track their
    score delta - e.g. an ignored-forged-header finding is worth flagging at
    Medium/High severity even when it carries zero or few points.
    """
    return Finding(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity_override or severity_from_score_delta(score_delta),
        score_delta=score_delta,
        evidence_message=evidence_message,
        optional_score_floor=optional_score_floor,
        remediation_hint=remediation_hint,
        raw_indicators=list(raw_indicators or []),
    )
