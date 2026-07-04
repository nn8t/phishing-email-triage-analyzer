# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Reusable email analysis orchestration."""

from __future__ import annotations

from pathlib import Path

from .auth_checks import analyze_authentication
from .brand_impersonation import detect_brand_signals
from .domains import analyze_sender_alignment, extract_domain_indicators
from .html_signals import analyze_html_signals
from .models import AnalysisResult
from .parser import parse_eml
from .provider_headers import detect_provider_headers
from .remediation import recommend_remediation
from .scoring import build_evidence_items, calculate_risk
from .urls import extract_urls


def analyze_file(email_path: str | Path, enable_dns: bool = True) -> AnalysisResult:
    """Analyze one `.eml` file and return the complete evidence model."""
    parsed_email = parse_eml(email_path)
    urls = extract_urls(parsed_email.text_body, parsed_email.html_body)
    brand_signals = detect_brand_signals(parsed_email, urls)
    html_signals = analyze_html_signals(parsed_email.html_body)
    alignment = analyze_sender_alignment(parsed_email)
    authentication = analyze_authentication(parsed_email, enable_dns=enable_dns)
    provider_headers = detect_provider_headers(parsed_email)
    risk = calculate_risk(parsed_email, urls, alignment, authentication, brand_signals=brand_signals, html_signals=html_signals)
    domain_indicators = extract_domain_indicators(parsed_email, urls)
    remediation_steps = recommend_remediation(parsed_email, urls, alignment, authentication, risk)
    evidence_items = build_evidence_items(parsed_email, urls, alignment, authentication, risk)

    return AnalysisResult(
        parsed_email=parsed_email,
        url_indicators=urls,
        domain_indicators=domain_indicators,
        alignment=alignment,
        authentication=authentication,
        risk=risk,
        remediation_steps=remediation_steps,
        evidence_items=evidence_items,
        provider_headers=provider_headers,
        brand_signals=brand_signals,
        html_signals=html_signals,
    )
