# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Safe HTML hidden-content and obfuscation signal extraction."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup, Comment

from .domains import domains_align, extract_domain_from_url
from .models import HtmlSignals, ParsedEmail
from .rules import CATEGORY_HTML_OBFUSCATION, CATEGORY_PRIVACY, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, Finding, make_finding
from .urls import normalize_url_for_parsing

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
SOFT_HYPHEN_RE = re.compile(r"\u00ad")
META_REFRESH_URL_RE = re.compile(r"url\s*=\s*([^;]+)", re.IGNORECASE)
OFFSCREEN_RE = re.compile(r"(?:left|right|top|bottom)\s*:\s*-\d{3,}(?:px|em|rem|%)?", re.IGNORECASE)
SENSITIVE_INPUT_RE = re.compile(r"(pass|password|token|otp|code|card|cvv|account|wallet|seed|secret)", re.IGNORECASE)
TRACKING_QUERY_RE = re.compile(r"(?:open|track|pixel|beacon|uid|user|email|recipient|utm_)", re.IGNORECASE)


def analyze_html_signals(html_body: str) -> HtmlSignals:
    signals = HtmlSignals()
    if not html_body:
        return signals

    signals.zero_width_character_count = len(ZERO_WIDTH_RE.findall(html_body))
    signals.soft_hyphen_count = len(SOFT_HYPHEN_RE.findall(html_body))
    soup = BeautifulSoup(html_body, "html.parser")

    comments = soup.find_all(string=lambda value: isinstance(value, Comment))
    signals.comment_count = len(comments)
    signals.comment_text_bytes = sum(len(str(comment)) for comment in comments)
    signals.excessive_comments = signals.comment_count >= 20 or signals.comment_text_bytes >= 2000

    for tag in soup.find_all(True):
        style = _style_dict(str(tag.get("style", "")))
        if _is_hidden_style(style):
            text = tag.get_text(" ", strip=True)
            if text:
                signals.hidden_text_evidence.append(_trim(text))
            if tag.name == "span":
                signals.invisible_span_count += 1

        if tag.name == "form":
            action = str(tag.get("action", "")).strip()
            if action:
                signals.form_actions.append(action)

        if tag.name == "input":
            input_type = str(tag.get("type", "")).strip().lower()
            input_name = str(tag.get("name", "") or tag.get("id", "")).strip()
            if input_type == "password":
                signals.password_input_detected = True
            if input_type == "hidden" and input_name and SENSITIVE_INPUT_RE.search(input_name):
                signals.hidden_sensitive_input_names.append(input_name)

        if tag.name == "meta" and str(tag.get("http-equiv", "")).strip().lower() == "refresh":
            target = _meta_refresh_target(str(tag.get("content", "")))
            if target:
                signals.meta_refresh_urls.append(target)

        if tag.name == "script":
            signals.script_tag_count += 1

        if tag.name == "img":
            src = str(tag.get("src", "")).strip()
            if not src:
                continue
            width = _int_attr(tag.get("width"))
            height = _int_attr(tag.get("height"))
            style_width = _size_from_style(style, "width")
            style_height = _size_from_style(style, "height")
            is_remote = bool(urlparse(normalize_url_for_parsing(src)).scheme in {"http", "https"})
            if is_remote:
                signals.remote_images.append(src)
            if (width == 1 and height == 1) or (style_width == 1 and style_height == 1) or TRACKING_QUERY_RE.search(src):
                signals.tracking_images.append(src)

    if len(signals.hidden_text_evidence) >= 8 or sum(len(item) for item in signals.hidden_text_evidence) >= 500:
        signals.hidden_text_evidence.append("Excessive hidden text or invisible spans detected.")
    return signals


def evaluate_html_findings(parsed_email: ParsedEmail, signals: HtmlSignals, sensitive_context: bool) -> list[Finding]:
    findings: list[Finding] = []
    sender_domain = parsed_email.from_domain

    if signals.hidden_text_evidence:
        findings.append(
            make_finding(
                "hidden_text_detected",
                "Hidden or visually suppressed HTML text",
                CATEGORY_HTML_OBFUSCATION,
                25,
                f"Hidden or visually suppressed text was detected in the email HTML: {signals.hidden_text_evidence[0]}.",
                optional_score_floor=70,
                remediation_hint="Hidden text can be used to evade filters or manipulate previews.",
                severity_override=SEVERITY_HIGH,
            )
        )

    invisible_count = signals.zero_width_character_count + signals.soft_hyphen_count
    if invisible_count:
        findings.append(
            make_finding(
                "zero_width_characters_detected",
                "Zero-width or invisible Unicode characters",
                CATEGORY_HTML_OBFUSCATION,
                15,
                f"Zero-width or invisible Unicode characters were detected ({invisible_count} characters).",
                optional_score_floor=70 if sensitive_context else None,
                remediation_hint="Invisible characters can be used to evade detection or disguise text.",
                severity_override=SEVERITY_MEDIUM,
            )
        )

    suspicious_forms = [
        action
        for action in signals.form_actions
        if _form_action_suspicious(action, sender_domain) or sensitive_context or signals.password_input_detected
    ]
    if suspicious_forms or signals.password_input_detected or signals.hidden_sensitive_input_names:
        evidence = suspicious_forms[0] if suspicious_forms else "embedded form fields"
        findings.append(
            make_finding(
                "suspicious_form_action",
                "Suspicious HTML form action",
                CATEGORY_HTML_OBFUSCATION,
                35,
                f"HTML form action or sensitive form fields were detected in a sensitive context: {evidence}.",
                optional_score_floor=80,
                remediation_hint="Emails should not collect credentials or payment details through embedded forms.",
                severity_override=SEVERITY_CRITICAL,
            )
        )

    for target in signals.meta_refresh_urls:
        target_domain = extract_domain_from_url(normalize_url_for_parsing(target))
        floor = 80 if sensitive_context or (target_domain and not domains_align(sender_domain, target_domain)) else 75
        findings.append(
            make_finding(
                "meta_refresh_redirect",
                "HTML meta refresh redirect",
                CATEGORY_HTML_OBFUSCATION,
                25,
                f"HTML meta refresh redirects to {target}.",
                optional_score_floor=floor,
                remediation_hint="Meta refresh redirects are suspicious in email and should be verified.",
                severity_override=SEVERITY_HIGH,
            )
        )

    if signals.script_tag_count:
        findings.append(
            make_finding(
                "script_tag_in_email_html",
                "Script tag in email HTML",
                CATEGORY_HTML_OBFUSCATION,
                20,
                f"Script tag detected in email HTML ({signals.script_tag_count} script tag(s)).",
                optional_score_floor=70 if sensitive_context else None,
                remediation_hint="Scripts should not be trusted in email content.",
                severity_override=SEVERITY_HIGH if sensitive_context else SEVERITY_MEDIUM,
            )
        )

    tracking = _unique([*signals.tracking_images, *signals.remote_images])
    if tracking:
        findings.append(
            make_finding(
                "tracking_pixel_or_remote_image",
                "Tracking pixel or remote image",
                CATEGORY_PRIVACY,
                5,
                f"Remote image or tracking-pixel-like element detected: {tracking[0]}.",
                remediation_hint="Remote images can leak open events and user metadata.",
            )
        )

    if signals.excessive_comments:
        findings.append(
            make_finding(
                "excessive_html_comments",
                "Excessive HTML comments",
                CATEGORY_HTML_OBFUSCATION,
                10,
                f"HTML contains excessive comments ({signals.comment_count} comments, {signals.comment_text_bytes} bytes).",
                remediation_hint="Excessive comments can be used to pad or hide suspicious email content.",
            )
        )

    return _dedupe_findings(findings)


def _style_dict(style: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in style.split(";"):
        if ":" not in item:
            continue
        key, value = item.split(":", 1)
        result[key.strip().lower()] = value.strip().lower()
    return result


def _is_hidden_style(style: dict[str, str]) -> bool:
    if not style:
        return False
    if style.get("display") == "none":
        return True
    if style.get("visibility") == "hidden":
        return True
    if style.get("opacity") in {"0", "0.0", ".0"}:
        return True
    if _size_from_style(style, "font-size") == 0:
        return True
    if _size_from_style(style, "width") == 0 or _size_from_style(style, "height") == 0 or _size_from_style(style, "max-height") == 0:
        return True
    if style.get("overflow") == "hidden" and (_size_from_style(style, "width") == 0 or _size_from_style(style, "height") == 0):
        return True
    if style.get("position") == "absolute" and OFFSCREEN_RE.search(";".join(f"{key}:{value}" for key, value in style.items())):
        return True
    return _foreground_matches_background(style)


def _foreground_matches_background(style: dict[str, str]) -> bool:
    color = style.get("color", "")
    background = style.get("background", "") or style.get("background-color", "")
    return bool(color and background and _normalize_color(color) == _normalize_color(background))


def _normalize_color(value: str) -> str:
    value = value.strip().lower()
    named = {"white": "#ffffff", "black": "#000000", "transparent": "transparent"}
    return named.get(value, value)


def _size_from_style(style: dict[str, str], key: str) -> int | None:
    value = style.get(key, "")
    match = re.match(r"(-?\d+)", value)
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _int_attr(value: object) -> int | None:
    if value is None:
        return None
    match = re.match(r"(\d+)", str(value).strip())
    if not match:
        return None
    return int(match.group(1))


def _meta_refresh_target(content: str) -> str:
    match = META_REFRESH_URL_RE.search(content or "")
    if not match:
        return ""
    return match.group(1).strip().strip("'\"")


def _form_action_suspicious(action: str, sender_domain: str) -> bool:
    action_domain = extract_domain_from_url(normalize_url_for_parsing(action))
    return bool(action_domain and sender_domain and not domains_align(action_domain, sender_domain))


def _trim(value: str, limit: int = 140) -> str:
    normalized = " ".join((value or "").split())
    if len(normalized) <= limit:
        return normalized
    return f"{normalized[:limit]}..."


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    deduped: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.evidence_message)
        if key in seen:
            continue
        deduped.append(finding)
        seen.add(key)
    return deduped
