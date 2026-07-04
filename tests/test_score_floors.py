from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.report import render_report
from phishing_triage.rules import CATEGORY_PROVIDER_SECURITY, make_finding
from phishing_triage.scoring import _apply_score_floors, apply_trust_signal_reductions


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _custom_eml(auth_results: str, return_path: str, from_addr: str, subject: str, body: str) -> str:
    return f"""Return-Path: <{return_path}>
Authentication-Results: {auth_results}
From: Sender <{from_addr}>
Reply-To: {from_addr}
To: victim@example.com
Subject: {subject}
Content-Type: text/plain; charset="utf-8"

{body}
"""


def _trusted_pass_eml(extra_headers: str, subject: str, body: str) -> str:
    return f"""Return-Path: <sender@example.com>
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
{extra_headers}
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: {subject}
Content-Type: text/plain; charset="utf-8"

{body}
"""


def test_scl_9_with_junk_email_cannot_be_reduced_below_85(tmp_path: Path) -> None:
    eml = _trusted_pass_eml(
        "X-MS-Exchange-Organization-SCL: 9\nX-Microsoft-Antispam: BCL:0;RF:JunkEmail",
        "Account notice",
        "Please review your account.",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 85
    assert analysis.risk.level == "Critical"


def test_proton_spam_score_102_cannot_be_low_or_medium(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-Pm-Spamscore: 102", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.level not in {"Low", "Medium"}


def test_wallet_phishing_cannot_be_low_even_with_trusted_auth_pass(tmp_path: Path) -> None:
    eml = _custom_eml(
        "mx.google.com; spf=pass smtp.mailfrom=wallet-service.example; dkim=pass header.d=wallet-service.example; dmarc=pass header.from=brandx.example",
        "bounce@wallet-service.example",
        "sender@brandx.example",
        "Wallet locked - action required",
        "Your wallet locked. Please verify your wallet immediately at http://198.51.100.50/unlock",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 85
    assert analysis.risk.level != "Low"


def test_bank_phishing_with_auth_failure_cannot_be_medium(tmp_path: Path) -> None:
    eml = _custom_eml(
        "mx.google.com; spf=fail smtp.mailfrom=example.com; dkim=none; dmarc=fail header.from=example.com",
        "sender@example.com",
        "sender@example.com",
        "Bank account verification required",
        "Your bank account requires verification. Card blocked until you confirm your security key.",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 85
    assert analysis.risk.level not in {"Low", "Medium"}


def test_payment_or_membership_lure_with_unrelated_domain_is_at_least_high(tmp_path: Path) -> None:
    eml = _custom_eml(
        "mx.google.com; spf=pass smtp.mailfrom=billing.example; dkim=pass header.d=billing.example; dmarc=pass header.from=brandy.example",
        "bounce@billing.example",
        "sender@brandy.example",
        "Update your payment details",
        "Please update your payment details, your membership expired.",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75
    assert analysis.risk.level in {"High", "Critical"}


def test_pharmacy_spam_with_auth_failure_is_at_least_high(tmp_path: Path) -> None:
    eml = _custom_eml(
        "mx.google.com; spf=fail smtp.mailfrom=example.com; dkim=none; dmarc=fail header.from=example.com",
        "sender@example.com",
        "sender@example.com",
        "Cheap pharmacy deals",
        "Buy Viagra and Cialis from our online pharmacy today.",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75
    assert analysis.risk.level in {"High", "Critical"}


def test_adult_dating_spam_with_missing_auth_is_not_likely_benign(tmp_path: Path) -> None:
    eml = """Return-Path: <sender@example.com>
From: Sender <sender@example.com>
To: victim@example.com
Subject: Meet singles tonight
Content-Type: text/plain; charset="utf-8"

Try our adult dating service for free.
"""
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.assessment_verdict != "Likely benign"
    assert analysis.risk.score >= 70


def test_insurance_spam_with_scl_8_reaches_higher_floor_than_scl_alone(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-MS-Exchange-Organization-SCL: 8", "Special offer", "Get your insurance quote and win a prize today!")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75
    assert analysis.risk.level in {"High", "Critical"}


def test_forged_authentication_results_with_suspicious_content_has_minimum_score_70(tmp_path: Path) -> None:
    eml = """Return-Path: <sender@evil.example>
Authentication-Results: mx.fake.com; spf=pass; dkim=pass; dmarc=pass
From: Sender <sender@evil.example>
To: victim@example.com
Subject: Verify your password now
Content-Type: text/plain; charset="utf-8"

Please verify your password at http://198.51.100.60/login
"""
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 70


def test_known_esp_saas_abuse_with_high_risk_content_has_minimum_score_75(tmp_path: Path) -> None:
    eml = """Return-Path: <bounce@zendesk.com>
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=zendesk.com; dkim=pass header.d=zendesk.com; dmarc=pass header.from=example.com
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: PayPal account notice
Content-Type: text/plain; charset="utf-8"

Please verify your PayPal account at http://198.51.100.70/login
"""
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75


def test_score_floors_appear_in_scoring_breakdown(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-MS-Exchange-Organization-SCL: 9", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    html = render_report(analysis, tmp_path / "report.html").read_text(encoding="utf-8")

    assert "Scoring Breakdown" in html
    assert analysis.risk.score_floor_applied > 0
    assert str(analysis.risk.score_floor_applied) in html


def test_score_floor_cannot_be_undercut_by_trust_reduction() -> None:
    findings = [
        make_finding(
            "microsoft_scl_9",
            "Microsoft SCL 9",
            CATEGORY_PROVIDER_SECURITY,
            35,
            "Microsoft SCL is 9.",
            optional_score_floor=75,
        )
    ]
    trust_signals = [
        "SPF pass reported by trusted Authentication-Results.",
        "DKIM pass reported by trusted Authentication-Results.",
        "DMARC pass reported by trusted Authentication-Results.",
    ]

    reduced_score, trust_reduction = apply_trust_signal_reductions(35, trust_signals, findings)
    final_score, floor_applied = _apply_score_floors(reduced_score, findings)

    assert trust_reduction.blocked is True
    assert final_score >= 75
    assert floor_applied == 75
