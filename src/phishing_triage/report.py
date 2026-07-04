# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Report rendering for HTML and Markdown outputs."""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape
from pathlib import Path

import markdown as markdown_lib
from jinja2 import Environment, FileSystemLoader, pass_context, select_autoescape
from markupsafe import Markup

from .models import AnalysisResult, TrustReductionSummary, ensure_analysis_result_defaults
from .privacy import mask_emails_in_text


SUPPORTED_OUTPUTS = {".html", ".md", ".markdown"}
EVIDENCE_CATEGORY_ORDER = [
    "Authentication",
    "Sender Alignment",
    "Sender Infrastructure",
    "Provider Security",
    "Brand Impersonation",
    "URL",
    "Domain",
    "Attachment",
    "HTML Obfuscation",
    "Privacy",
    "Content",
]

SEVERITY_PRIORITY = {
    "Critical": 0,
    "High": 1,
    "Medium": 7,
    "Low": 8,
    "Info": 9,
}
CATEGORY_PRIORITY = {
    "provider_security": 2,
    "auth_trust_boundary": 3,
    "authentication": 4,
    "brand_impersonation": 5,
    "url_risk": 6,
    "attachment_risk": 7,
    "html_obfuscation": 8,
    "content_intent": 9,
    "sender_infrastructure": 10,
    "privacy": 11,
}
CATEGORY_LABELS = {
    "authentication": "Authentication",
    "auth_trust_boundary": "Authentication Trust Boundary",
    "provider_security": "Provider Security",
    "brand_impersonation": "Brand Impersonation",
    "content_intent": "Content Intent",
    "url_risk": "URL Risk",
    "attachment_risk": "Attachment Risk",
    "html_obfuscation": "HTML Obfuscation",
    "sender_infrastructure": "Sender Infrastructure",
    "privacy": "Privacy",
}


@dataclass
class ReportTopReason:
    rule_id: str
    title: str
    category: str
    severity: str
    score_delta: int
    floor: int | None
    evidence: str


@dataclass
class ReportContext:
    executive_summary: str
    top_reasons: list[ReportTopReason] = field(default_factory=list)
    immediate_remediation: list[str] = field(default_factory=list)
    scoring_notes: list[str] = field(default_factory=list)
    privacy_note: str = ""
    limitations: list[str] = field(default_factory=list)
    authentication_status: str = "inconclusive"
    provider_signal_status: str = "No provider spam-filter signal contributed to the score."
    dangerous_indicators_found: bool = False
    score_floor_applied: int = 0


def render_report(analysis: AnalysisResult, output_path: str | Path, mask_pii: bool = True) -> Path:
    path = Path(output_path)
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_OUTPUTS:
        raise ValueError("Unsupported report format. Use .html or .md.")

    template_name = "report.md.j2" if suffix in {".md", ".markdown"} else "report.html.j2"
    report_context = normalize_report_context(analysis, mask_pii=mask_pii)
    environment = create_template_environment(mask_pii=mask_pii)
    template = environment.get_template(template_name)
    rendered = template.render(analysis=analysis, report=report_context, mask_pii=mask_pii)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")
    return path


def normalize_report_context(analysis: AnalysisResult, mask_pii: bool = True) -> ReportContext:
    """Prepare report-only defaults and concise view data without changing scoring."""
    ensure_analysis_result_defaults(analysis)
    _ensure_analysis_lists(analysis)

    risk = analysis.risk
    findings = list(getattr(risk, "findings", None) or [])
    top_reasons = _top_reason_summaries(findings)
    dangerous_indicators = any(reason.severity in {"Critical", "High"} for reason in top_reasons)
    score_floor_applied = int(getattr(risk, "score_floor_applied", 0) or 0)
    provider_status = _provider_signal_status(analysis)
    authentication_status = _authentication_status(analysis)

    return ReportContext(
        executive_summary=_executive_summary(
            analysis=analysis,
            top_reasons=top_reasons,
            authentication_status=authentication_status,
            provider_status=provider_status,
            dangerous_indicators=dangerous_indicators,
            score_floor_applied=score_floor_applied,
        ),
        top_reasons=top_reasons,
        immediate_remediation=_immediate_remediation(analysis),
        scoring_notes=_scoring_notes(analysis),
        privacy_note=_privacy_note(mask_pii),
        limitations=_limitations(),
        authentication_status=authentication_status,
        provider_signal_status=provider_status,
        dangerous_indicators_found=dangerous_indicators,
        score_floor_applied=score_floor_applied,
    )


def _ensure_analysis_lists(analysis: AnalysisResult) -> None:
    for attr in ("url_indicators", "domain_indicators", "remediation_steps", "evidence_items", "provider_headers", "brand_signals"):
        if getattr(analysis, attr, None) is None:
            setattr(analysis, attr, [])

    parsed = getattr(analysis, "parsed_email", None)
    if parsed is not None and getattr(parsed, "attachments", None) is None:
        parsed.attachments = []

    risk = getattr(analysis, "risk", None)
    if risk is not None and getattr(risk, "trust_reduction", None) is None:
        risk.trust_reduction = TrustReductionSummary()


def _top_reason_summaries(findings: list[object], limit: int = 7) -> list[ReportTopReason]:
    indexed = list(enumerate(findings or []))
    ordered = sorted(indexed, key=lambda item: _finding_priority(item[0], item[1]))
    summaries: list[ReportTopReason] = []
    for _, finding in ordered[:limit]:
        summaries.append(
            ReportTopReason(
                rule_id=str(getattr(finding, "rule_id", "") or "unknown"),
                title=str(getattr(finding, "title", "") or "Untitled finding"),
                category=_category_label(str(getattr(finding, "category", "") or "")),
                severity=str(getattr(finding, "severity", "") or "Info"),
                score_delta=int(getattr(finding, "score_delta", 0) or 0),
                floor=getattr(finding, "optional_score_floor", None),
                evidence=str(getattr(finding, "evidence_message", "") or "No evidence message was provided."),
            )
        )
    return summaries


def _finding_priority(index: int, finding: object) -> tuple[int, int, int, int, int]:
    severity = str(getattr(finding, "severity", "") or "")
    category = str(getattr(finding, "category", "") or "")
    score_delta = int(getattr(finding, "score_delta", 0) or 0)
    has_floor = getattr(finding, "optional_score_floor", None) is not None
    return (
        SEVERITY_PRIORITY.get(severity, 6),
        0 if has_floor else 1,
        CATEGORY_PRIORITY.get(category, 99),
        -score_delta,
        index,
    )


def _category_label(category: str) -> str:
    return CATEGORY_LABELS.get(category, category.replace("_", " ").title() if category else "Other")


def _executive_summary(
    analysis: AnalysisResult,
    top_reasons: list[ReportTopReason],
    authentication_status: str,
    provider_status: str,
    dangerous_indicators: bool,
    score_floor_applied: int,
) -> str:
    risk = analysis.risk
    reason_text = _reason_phrase(top_reasons)
    floor_text = (
        f" A score floor was applied, requiring the final score to be at least {score_floor_applied}."
        if score_floor_applied
        else " No score floor was applied."
    )
    danger_text = " Dangerous indicators were found." if dangerous_indicators else " No Critical or High severity indicator was found."

    if risk.score >= 75:
        opening = (
            f"This message was classified as {risk.level} because high-confidence phishing indicators were present"
            f"{reason_text}."
        )
        caution = "Authentication passes, if present, were not treated as proof of safety."
    elif risk.score >= 50:
        opening = f"This message was classified as {risk.level} because suspicious indicators were present{reason_text}."
        caution = "Treat the message as suspicious until sender identity, links, and attachments are independently verified."
    else:
        opening = (
            f"This message has limited suspicious evidence and was classified as {risk.level}."
            " Continue reviewing sender identity, link destinations, and authentication source before treating it as safe."
        )
        caution = "A low score is not a guarantee that the message is safe."

    return (
        f"{opening} Assessment verdict: {risk.assessment_verdict}. "
        f"Authentication evidence was {authentication_status}. {provider_status} "
        f"{floor_text}{danger_text} {caution}"
    )


def _reason_phrase(top_reasons: list[ReportTopReason]) -> str:
    if not top_reasons:
        return ""
    titles = [reason.title for reason in top_reasons[:3]]
    if len(titles) == 1:
        return f": {titles[0]}"
    return ": " + ", ".join(titles[:-1]) + f", and {titles[-1]}"


def _authentication_status(analysis: AnalysisResult) -> str:
    authentication = getattr(analysis, "authentication", None)
    source = str(getattr(getattr(authentication, "trust", None), "authentication_source", "") or "inconclusive")
    labels = {
        "trusted": "trusted",
        "untrusted": "untrusted",
        "unknown": "unknown",
        "inconclusive": "inconclusive",
    }
    return labels.get(source.lower(), source)


def _provider_signal_status(analysis: AnalysisResult) -> str:
    provider = getattr(analysis.risk, "provider_signals", None)
    provider_name = str(getattr(provider, "provider_name", "") or "")
    provider_findings = [finding for finding in getattr(analysis.risk, "findings", []) or [] if getattr(finding, "category", "") == "provider_security"]

    if provider_findings:
        return "Provider spam-filter signals contributed to the risk score."
    if provider_name:
        return "Provider spam-filter headers were present, but they did not add scoring findings."
    return "No provider spam-filter signal contributed to the score."


def _immediate_remediation(analysis: AnalysisResult) -> list[str]:
    risk = analysis.risk
    has_urls = bool(getattr(analysis, "url_indicators", []) or [])
    has_attachments = bool(getattr(analysis.parsed_email, "attachments", []) or [])
    high_or_critical = risk.level in {"High", "Critical"} or risk.score >= 50

    if high_or_critical:
        steps = [
            "Do not click links, open attachments, reply to the sender, or forward the message to end users.",
            "Verify the claimed sender or brand through an independent trusted channel.",
            "Report the message to the security team or mail administrator and preserve the original .eml with full headers.",
            "Search mailboxes and telemetry for matching sender domains, URLs, Message-ID values, and attachment names.",
            "Reset credentials only if a user interacted with the message or submitted information.",
        ]
    elif risk.level == "Medium":
        steps = [
            "Verify the sender identity and link destinations before interacting with the message.",
            "Review the authentication source and any provider or brand indicators before releasing the message.",
            "Escalate the email if payment, account, brand, attachment, or credential themes are present.",
        ]
    else:
        steps = [
            "Continue normal caution and verify links before interacting with the message.",
            "Review authentication and sender identity before treating the message as safe.",
        ]

    if has_urls and "Do not click links, open attachments, reply to the sender, or forward the message to end users." not in steps:
        steps.append("Do not open links directly; inspect destinations using approved security tooling.")
    if has_attachments and "Do not click links, open attachments, reply to the sender, or forward the message to end users." not in steps:
        steps.append("Do not open attachments unless they are independently verified and business-justified.")
    return _dedupe_strings(steps)


def _scoring_notes(analysis: AnalysisResult) -> list[str]:
    risk = analysis.risk
    trust = getattr(risk, "trust_reduction", None) or TrustReductionSummary()
    notes = ["Base score: 0. The score is built from rule findings and adjusted only by capped trust reductions and score floors."]
    if trust.raw_reduction:
        notes.append(f"Raw trust reduction before cap: {trust.raw_reduction} points.")
    if trust.applied_reduction:
        notes.append(f"Applied trust reduction: {trust.applied_reduction} points.")
    if trust.capped:
        notes.append(f"Trust reduction was capped at {trust.applied_reduction} points.")
    if trust.blocked:
        notes.append(trust.blocked_reason or "Trust reduction was not applied because suspicious indicators are present.")
    if risk.score_floor_applied:
        notes.append(f"Score floor applied: at least one finding requires the final score to be at least {risk.score_floor_applied}.")
    else:
        notes.append("No score floor was applied.")
    notes.append(f"Final score: {risk.score}/100. Final verdict: {risk.assessment_verdict}.")
    return notes


def _privacy_note(mask_pii: bool) -> str:
    if mask_pii:
        return "PII masking is enabled for this report. Email addresses in report output are masked by default; --no-mask-pii only changes report rendering and does not change analysis."
    return "PII masking was disabled for this report with --no-mask-pii. The analysis logic is unchanged, but report output may include raw email addresses."


def _limitations() -> list[str]:
    return [
        "The analyzer is offline by default and does not fetch URLs, resolve redirects over the network, or query reputation services.",
        "Attachment analysis is metadata-only; attachments are not executed, opened, extracted, or inspected for macros.",
        "HTML analysis uses safe parsing only; email HTML is not rendered, scripts are not executed, and remote images or CSS are not loaded.",
        "Authentication-Results are trusted only when the authserv-id matches a configured trusted receiving provider.",
        "This report supports triage decisions and should be combined with mail gateway, endpoint, and user-interaction telemetry for incident response.",
    ]


def _dedupe_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            result.append(value)
            seen.add(value)
    return result


def render_template_to_path(template_name: str, output_path: str | Path, mask_pii: bool = True, **context: object) -> Path:
    """Render a project template to a UTF-8 output file."""
    path = Path(output_path)
    environment = create_template_environment(mask_pii=mask_pii)
    template = environment.get_template(template_name)
    context.setdefault("mask_pii", mask_pii)
    rendered = template.render(**context)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")
    return path


def render_markdown_preview(markdown_text: str) -> str:
    """Convert Markdown to HTML for callers that want a local preview."""
    return markdown_lib.markdown(markdown_text, extensions=["tables", "fenced_code"])


def create_template_environment(mask_pii: bool = True) -> Environment:
    """Create the shared Jinja2 environment used by CLI, reports, and Web UI."""
    templates_dir = Path(__file__).resolve().parent / "templates"
    environment = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml", "j2", "md"), default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    configure_jinja_environment(environment)
    environment.globals["default_mask_pii"] = mask_pii
    return environment


def configure_jinja_environment(environment: Environment) -> None:
    """Register project filters on a Jinja2 environment."""
    environment.filters["md_cell"] = _markdown_cell
    environment.filters["risk_class"] = _risk_class
    environment.filters["badge_class"] = _badge_class
    environment.filters["join_list"] = _join_list
    environment.filters["top_findings"] = _top_findings
    environment.filters["evidence_groups"] = _evidence_groups
    environment.filters["auth_result_label"] = _auth_result_label
    environment.filters["source_label"] = _source_label
    environment.filters["mask_pii"] = _mask_pii_filter


def _markdown_cell(value: object) -> str:
    text = escape(str(value or ""))
    text = text.replace("|", "\\|").replace("`", "\\`").replace("\r\n", "<br>").replace("\n", "<br>")
    return Markup(text)


@pass_context
def _mask_pii_filter(context: object, value: object) -> str:
    enabled = True
    try:
        enabled = bool(context.get("mask_pii", context.get("default_mask_pii", True)))  # type: ignore[attr-defined]
    except AttributeError:
        enabled = True
    if not enabled:
        return str(value or "")
    return mask_emails_in_text(value)


def _risk_class(level: str) -> str:
    return (level or "unknown").lower()


def _badge_class(value: object) -> str:
    normalized = str(value or "unknown").strip().lower()
    return normalized.replace(" ", "-").replace("_", "-")


def _join_list(values: object, separator: str = ", ") -> str:
    if not values:
        return "None"
    if isinstance(values, str):
        return values
    try:
        rendered = [str(value) for value in values if value is not None]  # type: ignore[operator]
    except TypeError:
        return str(values)
    return separator.join(rendered) if rendered else "None"


def _top_findings(factors: list[object], limit: int = 5) -> list[object]:
    indexed = list(enumerate(factors or []))
    ordered = sorted(indexed, key=lambda item: (-getattr(item[1], "points", 0), item[0]))
    return [factor for _, factor in ordered[:limit]]


def _evidence_groups(items: list[object]) -> list[dict[str, object]]:
    grouped: dict[str, list[object]] = {category: [] for category in EVIDENCE_CATEGORY_ORDER}
    grouped["Other"] = []
    seen: set[tuple[str, str, str]] = set()

    for item in items or []:
        category = getattr(item, "category", "Other") or "Other"
        if category not in grouped:
            category = "Other"
        key = (
            category.strip().lower(),
            str(getattr(item, "indicator", "")).strip().lower(),
            str(getattr(item, "details", "")).strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        grouped[category].append(item)

    result: list[dict[str, object]] = []
    for category in [*EVIDENCE_CATEGORY_ORDER, "Other"]:
        entries = grouped.get(category, [])
        if entries:
            result.append({"category": category, "items": entries})
    return result


def _auth_result_label(finding: object) -> str:
    method = str(getattr(finding, "method", "") or "").upper()
    result = str(getattr(finding, "result", "") or "unknown").lower()
    evidence = getattr(finding, "evidence", []) or []
    reported = any("Authentication-Results reported" in item for item in evidence)

    if result == "bestguesspass":
        return "Weak/inferred (bestguesspass)"
    if result == "policy_found":
        return "Policy found"
    if result == "present_but_not_fully_verified":
        return "Signature present but not verified"
    if method == "DKIM" and result in {"missing", "none"}:
        if reported:
            return f"Reported by Authentication-Results: {result}"
        return "Unknown"
    if result == "unknown":
        return "Unknown"
    if reported:
        return f"Reported by Authentication-Results: {result}"
    return result


def _source_label(source: str) -> str:
    labels = {
        "text": "Text body",
        "html_href": "HTML href",
        "html_text": "HTML text",
    }
    return labels.get(source, str(source or "Unknown").replace("_", " ").title())
