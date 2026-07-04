from phishing_triage.models import (
    AlignmentSummary,
    AuthFinding,
    AuthenticationSummary,
    ParsedEmail,
)
from phishing_triage.scoring import calculate_risk
from phishing_triage.urls import extract_urls


def test_risk_scoring_reaches_critical_for_multiple_indicators() -> None:
    parsed = ParsedEmail(
        file_path="message.eml",
        file_name="message.eml",
        raw_bytes=b"",
        headers={},
        from_domain="secure-paypal.example",
        reply_to_domain="evil.example",
        return_path_domain="mailer.evil.example",
        subject="Urgent verify your PayPal account",
        text_body="Click https://bit.ly/reset and http://198.51.100.44/login",
    )
    urls = extract_urls(parsed.text_body, '<a href="https://evil.example/login">https://paypal.com</a>')
    alignment = AlignmentSummary(
        from_domain=parsed.from_domain,
        reply_to_domain=parsed.reply_to_domain,
        return_path_domain=parsed.return_path_domain,
        reply_to_mismatch=True,
        return_path_mismatch=True,
    )
    auth = AuthenticationSummary(
        spf=AuthFinding("SPF", "softfail", "warning"),
        dkim=AuthFinding("DKIM", "missing", "unknown"),
        dmarc=AuthFinding("DMARC", "fail", "fail", properties={"policy": "none"}),
    )

    risk = calculate_risk(parsed, urls, alignment, auth)

    assert risk.score == 100
    assert risk.level == "Critical"
    assert any(factor.description == "Mismatched visible link text and href" for factor in risk.factors)


def test_risk_level_low_without_factors() -> None:
    parsed = ParsedEmail(
        file_path="message.eml",
        file_name="message.eml",
        raw_bytes=b"",
        headers={},
        from_domain="example.com",
        subject="Hello",
    )
    alignment = AlignmentSummary(from_domain="example.com")
    auth = AuthenticationSummary(
        spf=AuthFinding("SPF", "pass", "pass"),
        dkim=AuthFinding("DKIM", "pass", "pass"),
        dmarc=AuthFinding("DMARC", "pass", "pass", properties={"policy": "reject"}),
    )

    risk = calculate_risk(parsed, [], alignment, auth)

    assert risk.score == 0
    assert risk.level == "Low"
