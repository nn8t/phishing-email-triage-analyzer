from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.brand_impersonation import is_expected_brand_domain
from phishing_triage.report import render_report
from phishing_triage.urls import extract_urls


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def eml(from_addr: str, subject: str, body: str, content_type: str = "text/plain") -> str:
    domain = from_addr.rsplit("@", 1)[1]
    return f"""Return-Path: <{from_addr}>
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; dmarc=pass header.from={domain}
From: Sender <{from_addr}>
Reply-To: {from_addr}
To: victim@example.com
Subject: {subject}
Content-Type: {content_type}; charset="utf-8"

{body}
"""


def rule_ids(analysis) -> set[str]:
    return {finding.rule_id for finding in analysis.risk.findings}


def test_trust_wallet_unrelated_sender_and_link_triggers_brand_impersonation(tmp_path: Path) -> None:
    message = eml(
        "notice@example.net",
        "Trust Wallet verification required",
        "Trust Wallet requires wallet verification. Connect wallet at https://trustwallet-login.example.com/connect-wallet",
    )

    analysis = analyze_file(write_eml(tmp_path, message), enable_dns=False)
    ids = rule_ids(analysis)

    assert "brand_mention_unrelated_sender" in ids
    assert "brand_mention_unrelated_link_domain" in ids
    assert "brand_impersonation_high_risk_intent" in ids
    assert "wallet_verification_intent" in ids
    assert analysis.risk.score >= 85
    assert any(signal.brand_name == "Trust Wallet" for signal in analysis.brand_signals)


def test_paypal_and_microsoft_unrelated_domains_trigger_high_risk_brand_findings(tmp_path: Path) -> None:
    paypal = analyze_file(
        write_eml(
            tmp_path,
            eml(
                "billing@example.net",
                "PayPal payment update required",
                "Update payment details at https://paypal-secure-login.example.net/billing/payment",
            ),
            "paypal.eml",
        ),
        enable_dns=False,
    )
    microsoft = analyze_file(
        write_eml(
            tmp_path,
            eml(
                "security@example.net",
                "Microsoft account verification",
                "Verify account login at https://microsoft-security-check.example.org/login",
            ),
            "microsoft.eml",
        ),
        enable_dns=False,
    )

    assert "payment_update_intent" in rule_ids(paypal)
    assert "brand_impersonation_high_risk_intent" in rule_ids(paypal)
    assert "credential_theft_intent" in rule_ids(microsoft)
    assert "brand_impersonation_high_risk_intent" in rule_ids(microsoft)


def test_aligned_brand_sender_and_link_do_not_create_high_risk_impersonation(tmp_path: Path) -> None:
    message = eml(
        "security@paypal.com",
        "PayPal notice",
        "Review your PayPal preferences at https://www.paypal.com/security",
    )

    analysis = analyze_file(write_eml(tmp_path, message), enable_dns=False)
    ids = rule_ids(analysis)

    assert "brand_domain_alignment_observed" in ids
    assert "brand_mention_unrelated_sender" not in ids
    assert "brand_mention_unrelated_link_domain" not in ids
    assert "brand_impersonation_high_risk_intent" not in ids


def test_content_intent_findings_cover_wallet_payment_banking_delivery_and_spam(tmp_path: Path) -> None:
    message = eml(
        "sender@example.net",
        "Account actions required",
        (
            "Verify account login. Wallet verification requires your seed phrase. "
            "Update payment details because your subscription expired. "
            "Banking access blocked, confirm transaction with security key. "
            "Package held, pay delivery fee. Claim your gift card reward."
        ),
    )

    analysis = analyze_file(write_eml(tmp_path, message), enable_dns=False)
    ids = rule_ids(analysis)

    assert "credential_theft_intent" in ids
    assert "wallet_verification_intent" in ids
    assert "payment_update_intent" in ids
    assert "banking_verification_intent" in ids
    assert "delivery_fee_intent" in ids
    assert "spam_commercial_intent" in ids


def test_url_parser_detects_suspicious_tld_redirect_brand_path_and_shortener() -> None:
    indicators = extract_urls(
        "Visit https://paypal-login.xyz/verify?redirect=https%3A%2F%2Fevil.example%2Flogin "
        "and https://bit.ly/reset and http://198.51.100.4/login"
    )

    suspicious = next(item for item in indicators if item.domain == "paypal-login.xyz")
    shortener = next(item for item in indicators if item.domain == "bit.ly")
    ip_url = next(item for item in indicators if item.domain == "198.51.100.4")

    assert suspicious.has_suspicious_tld is True
    assert suspicious.redirect_target_domain == "evil.example"
    assert suspicious.brand_domain_mismatch is True
    assert suspicious.has_credential_path is True
    assert shortener.is_url_shortener is True
    assert ip_url.uses_ip_address is True


def test_visible_link_text_domain_mismatch_is_detected() -> None:
    html = '<a href="https://evil.example/login">https://paypal.com/security</a>'

    href = next(item for item in extract_urls("", html) if item.source == "html_href")

    assert href.visible_domain == "paypal.com"
    assert href.domain == "evil.example"
    assert href.has_mismatched_link_text is True


def test_url_risk_findings_apply_contextual_floors(tmp_path: Path) -> None:
    message = eml(
        "sender@example.net",
        "PayPal verify account",
        "PayPal verify account at http://198.51.100.4/login or https://bit.ly/reset",
    )

    analysis = analyze_file(write_eml(tmp_path, message), enable_dns=False)
    ids = rule_ids(analysis)

    assert "ip_url_sensitive_context" in ids
    assert "url_shortener_sensitive_context" in ids
    assert any(finding.rule_id == "ip_url_sensitive_context" and finding.optional_score_floor == 80 for finding in analysis.risk.findings)


def test_punycode_decodes_and_homoglyph_lookalike_is_reported(tmp_path: Path) -> None:
    punycode_domain = "xn--l-7sba6dbr.com"
    indicators = extract_urls(f"Go to https://{punycode_domain}/login")

    assert indicators[0].is_punycode is True
    assert indicators[0].decoded_hostname
    assert indicators[0].decoded_hostname != punycode_domain
    assert indicators[0].has_homoglyph_lookalike is True

    analysis = analyze_file(
        write_eml(
            tmp_path,
            eml("security@example.net", "PayPal verify account", f"Verify PayPal account at https://{punycode_domain}/login"),
        ),
        enable_dns=False,
    )

    assert "punycode_domain_detected" in rule_ids(analysis)
    assert "homoglyph_brand_lookalike_domain" in rule_ids(analysis)
    assert any(finding.rule_id == "homoglyph_brand_lookalike_domain" and finding.optional_score_floor == 80 for finding in analysis.risk.findings)


def test_invalid_punycode_does_not_crash_and_digit_lookalike_is_detected() -> None:
    invalid = extract_urls("Open https://xn--bad-/login")
    lookalike = extract_urls("Open https://paypa1.com/login and https://micros0ft.com/login")
    real = extract_urls("Open https://paypal.com/login")

    assert invalid[0].is_punycode is True
    assert invalid[0].decoded_hostname == ""
    assert any(item.lookalike_brand == "PayPal" for item in lookalike)
    assert any(item.lookalike_brand == "Microsoft" for item in lookalike)
    assert real[0].has_brand_lookalike is False


def test_brand_domain_alignment_rejects_nested_and_unrelated_domains() -> None:
    assert is_expected_brand_domain("paypal.com", "PayPal") is True
    assert is_expected_brand_domain("login.paypal.com", "PayPal") is True
    assert is_expected_brand_domain("paypal.com.evil.com", "PayPal") is False
    assert is_expected_brand_domain("evil-paypal.com", "PayPal") is False


def test_reports_include_brand_url_and_lookalike_evidence(tmp_path: Path) -> None:
    message = eml(
        "security@example.net",
        "PayPal verify account",
        "PayPal verify account at https://paypa1.com/login?next=https%3A%2F%2Fevil.example",
    )
    analysis = analyze_file(write_eml(tmp_path, message), enable_dns=False)

    html = render_report(analysis, tmp_path / "report.html").read_text(encoding="utf-8")
    markdown = render_report(analysis, tmp_path / "report.md").read_text(encoding="utf-8")

    assert "Brand Impersonation / Brand Alignment" in html
    assert "URL Risk Signals" in html
    assert "Brand lookalike domain" in html
    assert "Score floor applied" in html
    assert "Brand Impersonation / Brand Alignment" in markdown
    assert "URL Risk Signals" in markdown
    assert "Brand lookalike domain" in markdown
