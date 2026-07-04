from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.esp import is_known_esp_domain, is_known_newsletter_tracking_domain
from phishing_triage.privacy import mask_email_address, mask_emails_in_text
from phishing_triage.report import render_report
from phishing_triage.service import UploadedEmail, analyze_email_batch
from phishing_triage.web import templates, upload_limits_context


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def newsletter_eml() -> str:
    return """Return-Path: <bounce-mc.us19_123.456-user=example.com@mail71.atl18.mcdlv.net>
Received: from mail71.atl18.mcdlv.net (mail71.atl18.mcdlv.net [198.2.180.71])
    by mx.example.com with ESMTP id ABC123
    for <iik3ox@gmail.com>; Fri, 03 Jul 2026 12:01:32 +0000
Authentication-Results: mx.google.com;
    spf=pass smtp.mailfrom=mail71.atl18.mcdlv.net;
    dkim=pass header.d=raseedinvest.com;
    dmarc=pass header.from=raseedinvest.com
From: Raseed Invest <newsletter@raseedinvest.com>
Reply-To: Raseed Invest <support@raseedinvest.com>
To: iik3ox@gmail.com
Subject: Important update - تحديث هام
Date: Fri, 03 Jul 2026 12:00:12 +0000
Message-ID: <campaign.123@raseedinvest.com>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Important update for subscribers.</p>
<p><a href="https://raseedinvest.us19.list-manage.com/track/click?u=1&id=2">Read the update</a></p>
<p><a href="https://facebook.com/raseedinvest">Facebook</a></p>
<p><a href="https://instagram.com/raseedinvest">Instagram</a></p>
</body></html>
"""


def failed_auth_mismatch_eml() -> str:
    return newsletter_eml().replace("spf=pass", "spf=fail").replace("dkim=pass", "dkim=none").replace("dmarc=pass", "dmarc=fail")


def credential_phishing_eml() -> str:
    return """Return-Path: <bounce@evil.example>
Authentication-Results: mx.example.com; spf=softfail smtp.mailfrom=evil.example; dkim=none; dmarc=fail header.from=brand.example
From: Security <alerts@brand.example>
Reply-To: support@brand.example
To: victim@gmail.com
Subject: Verify your password now
Content-Type: text/plain; charset="utf-8"

Please verify your password at http://198.51.100.10/login
"""


def test_known_esp_detection_supports_subdomains() -> None:
    assert is_known_esp_domain("mail71.atl18.mcdlv.net")
    assert is_known_newsletter_tracking_domain("raseedinvest.us19.list-manage.com")


def test_authenticated_mailchimp_newsletter_is_not_high_risk(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, newsletter_eml()), enable_dns=False)

    assert analysis.risk.level in {"Low", "Medium"}
    assert analysis.risk.assessment_verdict == "Needs review"
    assert analysis.risk.score < 50
    assert any("Known ESP/SaaS infrastructure detected" in finding for finding in analysis.risk.esp_findings)
    assert any(factor.description == "ESP/SaaS infrastructure may explain sender mismatch" and factor.points == 0 for factor in analysis.risk.factors)


def test_return_path_mismatch_with_auth_failure_remains_suspicious(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, failed_auth_mismatch_eml()), enable_dns=False)

    assert analysis.risk.score >= 50
    assert any(factor.description == "From and Return-Path domain mismatch" and factor.points >= 10 for factor in analysis.risk.factors)


def test_multiple_social_newsletter_links_do_not_create_high_risk(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, newsletter_eml()), enable_dns=False)

    assert not any(factor.description == "Multiple external URL domains with suspicious context" for factor in analysis.risk.factors)
    assert analysis.risk.score < 50


def test_urgency_keyword_alone_is_info_or_low(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, newsletter_eml()), enable_dns=False)

    urgency = [factor for factor in analysis.risk.factors if factor.description == "Business or newsletter urgency wording"]
    assert urgency
    assert urgency[0].points == 0


def test_credential_phishing_wording_plus_suspicious_url_increases_risk(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, credential_phishing_eml()), enable_dns=False)

    assert analysis.risk.score >= 50
    assert analysis.risk.assessment_verdict in {"Suspicious", "Likely phishing"}


def test_mask_email_address() -> None:
    assert mask_email_address("iik3ox@gmail.com") == "i***@gmail.com"
    assert mask_email_address("abdullah@example.com") == "a***@example.com"
    assert mask_email_address("a@example.com") == "a***@example.com"
    assert mask_email_address("not-an-email") == "not-an-email"


def test_mask_emails_in_text_and_mailto() -> None:
    text = "Contact iik3ox@gmail.com or mailto:abdullah@example.com"

    assert mask_emails_in_text(text) == "Contact i***@gmail.com or mailto:a***@example.com"


def test_report_generation_masks_recipient_by_default_and_can_disable(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, newsletter_eml()), enable_dns=False)
    masked_path = tmp_path / "masked.html"
    unmasked_path = tmp_path / "unmasked.html"

    render_report(analysis, masked_path)
    render_report(analysis, unmasked_path, mask_pii=False)

    masked = masked_path.read_text(encoding="utf-8")
    unmasked = unmasked_path.read_text(encoding="utf-8")
    assert "i***@gmail.com" in masked
    assert "iik3ox@gmail.com" not in masked
    assert "newsletter@raseedinvest.com" in masked
    assert "iik3ox@gmail.com" in unmasked


def test_cli_no_mask_pii_preserves_full_recipient(tmp_path: Path) -> None:
    from phishing_triage.cli import main

    input_path = write_eml(tmp_path, newsletter_eml())
    output_path = tmp_path / "unmasked_cli.html"

    assert main([str(input_path), "--output", str(output_path), "--no-dns", "--no-mask-pii"]) == 0
    assert "iik3ox@gmail.com" in output_path.read_text(encoding="utf-8")


def test_batch_summary_masks_personal_emails(tmp_path: Path) -> None:
    batch = analyze_email_batch(
        [UploadedEmail("iik3ox@gmail.com.eml", newsletter_eml().encode("utf-8"))],
        upload_dir=tmp_path / "uploads",
        reports_dir=tmp_path / "reports",
        index_path=tmp_path / "reports" / "index.json",
        enable_dns=False,
        mask_pii=True,
    )

    html = batch.batch_html_summary_path.read_text(encoding="utf-8") if batch.batch_html_summary_path else ""
    markdown = batch.batch_md_summary_path.read_text(encoding="utf-8") if batch.batch_md_summary_path else ""
    assert "i***@gmail.com" in html
    assert "iik3ox@gmail.com" not in html
    assert "i***@gmail.com" in markdown


def test_web_ui_masking_checkbox_enabled_by_default() -> None:
    html = templates.env.get_template("web_index.html.j2").render(
        request=None,
        recent_reports=[],
        limits=upload_limits_context(),
        mask_pii=True,
    )

    assert 'name="mask_pii"' in html
    assert "checked" in html
