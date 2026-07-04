from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.esp import is_known_esp_saas_domain
from phishing_triage.report import render_report


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _eml(return_path: str, auth_results: str, subject: str, body: str) -> str:
    return f"""Return-Path: <{return_path}>
Authentication-Results: {auth_results}
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: {subject}
Content-Type: text/plain; charset="utf-8"

{body}
"""


def zendesk_return_path_eml() -> str:
    return _eml(
        "bounce@zendesk.com",
        "mx.google.com; spf=pass smtp.mailfrom=zendesk.com; dkim=pass header.d=zendesk.com; dmarc=pass header.from=example.com",
        "Your support ticket has been updated",
        "Your ticket #123 was updated. No action needed.",
    )


def sendgrid_dkim_eml() -> str:
    return _eml(
        "bounce@example.com",
        "mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=sendgrid.net; dmarc=pass header.from=example.com",
        "Your monthly statement is ready",
        "Your monthly statement is ready to view.",
    )


def newsletter_no_strong_indicators_eml() -> str:
    return _eml(
        "bounce-mc.us19@mail71.atl18.mcdlv.net",
        "mx.google.com; spf=pass smtp.mailfrom=mail71.atl18.mcdlv.net; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
        "Your weekly newsletter",
        "Here is this week's newsletter roundup.",
    )


def zendesk_wallet_lure_eml() -> str:
    return _eml(
        "bounce@zendesk.com",
        "mx.google.com; spf=pass smtp.mailfrom=zendesk.com; dkim=pass header.d=zendesk.com; dmarc=pass header.from=example.com",
        "Wallet verification required",
        "Please verify your password to unlock your wallet at http://198.51.100.20/verify",
    )


def esp_brand_mismatch_eml() -> str:
    return _eml(
        "bounce@example.com",
        "mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=zendesk.com; dmarc=pass header.from=example.com",
        "PayPal account notice",
        "This message references PayPal account activity.",
    )


def test_known_esp_domain_boundary_matching_is_safe() -> None:
    assert is_known_esp_saas_domain("zendesk.com")
    assert is_known_esp_saas_domain("subdomain.zendesk.com")
    assert not is_known_esp_saas_domain("evil-zendesk.com")
    assert not is_known_esp_saas_domain("zendesk.com.evil.com")


def test_known_esp_detected_from_return_path(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, zendesk_return_path_eml()), enable_dns=False)

    context = analysis.risk.esp_context
    assert context.detected is True
    assert context.matched_domain == "zendesk.com"
    assert context.matched_signal_type == "return_path"
    assert any(factor.description == "Known ESP/SaaS infrastructure detected" and factor.points == 0 for factor in analysis.risk.factors)


def test_known_esp_detected_from_trusted_dkim_header_d(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, sendgrid_dkim_eml()), enable_dns=False)

    context = analysis.risk.esp_context
    assert context.detected is True
    assert context.matched_domain == "sendgrid.net"
    assert context.matched_signal_type == "dkim_header_d"
    assert context.is_platform_authenticated is True


def test_known_esp_does_not_create_positive_trust_by_itself(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, zendesk_return_path_eml()), enable_dns=False)

    esp_finding = next(f for f in analysis.risk.factors if f.description == "Known ESP/SaaS infrastructure detected")
    assert esp_finding.points == 0
    assert not any(f.points < 0 for f in analysis.risk.factors)


def test_known_esp_cannot_suppress_suspicious_content(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, zendesk_wallet_lure_eml()), enable_dns=False)

    assert analysis.risk.esp_context.detected is True
    assert analysis.risk.level != "Low"
    assert analysis.risk.trust_reduction.applied_reduction == 0
    assert any(factor.description == "Known ESP/SaaS infrastructure detected" for factor in analysis.risk.factors)
    assert any(factor.description == "From and Return-Path domain mismatch" for factor in analysis.risk.factors)
    assert not any(factor.description == "ESP/SaaS infrastructure may explain sender mismatch" for factor in analysis.risk.factors)


def test_known_esp_may_explain_mismatch_without_strong_indicators(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, newsletter_no_strong_indicators_eml()), enable_dns=False)

    assert analysis.risk.esp_context.detected is True
    assert analysis.risk.level != "Critical"
    assert any(factor.description == "ESP/SaaS infrastructure may explain sender mismatch" and factor.points == 0 for factor in analysis.risk.factors)


def test_esp_platform_identity_mismatch_is_reported(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, esp_brand_mismatch_eml()), enable_dns=False)

    context = analysis.risk.esp_context
    assert context.detected is True
    assert context.is_brand_aligned is False
    mismatch = next(
        (f for f in analysis.risk.factors if f.description in {"ESP/SaaS platform identity does not match claimed brand", "Possible ESP/SaaS abuse with suspicious content"}),
        None,
    )
    assert mismatch is not None
    assert mismatch.points > 0


def test_report_includes_esp_saas_infrastructure_section(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, zendesk_return_path_eml()), enable_dns=False)

    html_path = render_report(analysis, tmp_path / "report.html")
    md_path = render_report(analysis, tmp_path / "report.md")

    html = html_path.read_text(encoding="utf-8")
    markdown = md_path.read_text(encoding="utf-8")

    assert "Sender Infrastructure" in html
    assert "Sender Infrastructure" in markdown
    assert "not a trust signal" in html
    assert "not a trust signal" in markdown
