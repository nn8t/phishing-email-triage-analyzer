from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.models import ParsedEmail
from phishing_triage.provider_headers import build_provider_security_signals
from phishing_triage.report import render_report


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _parsed_email(headers: dict[str, list[str]]) -> ParsedEmail:
    return ParsedEmail(file_path="message.eml", file_name="message.eml", raw_bytes=b"", headers=headers)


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


def _failed_auth_eml(extra_headers: str, subject: str, body: str) -> str:
    return f"""Return-Path: <sender@example.com>
Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=example.com; dkim=none; dmarc=fail header.from=example.com
{extra_headers}
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: {subject}
Content-Type: text/plain; charset="utf-8"

{body}
"""


# ---------------------------------------------------------------------------
# Unit tests: header parsing
# ---------------------------------------------------------------------------


def test_microsoft_scl_parses_as_integer() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-ms-exchange-organization-scl": ["9"]}))
    assert signals.microsoft_scl == 9
    assert signals.provider_name == "Microsoft 365 / Exchange Online"


def test_microsoft_scl_missing_is_none() -> None:
    signals = build_provider_security_signals(_parsed_email({}))
    assert signals.microsoft_scl is None
    assert signals.provider_name == ""


def test_microsoft_scl_invalid_value_does_not_crash() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-ms-exchange-organization-scl": ["not-a-number"]}))
    assert signals.microsoft_scl is None


def test_rf_junkemail_is_detected() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-microsoft-antispam": ["BCL:0;RF:JunkEmail;SFV:SPM"]}))
    assert signals.microsoft_junk_email_detected is True


def test_dest_j_is_detected() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-microsoft-antispam-mailbox-delivery": ["ucf:0;jmr:0;auth:0;dest:J;ENG:"]}))
    assert signals.microsoft_dest_j_detected is True


def test_proton_x_spam_yes_parses_true() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-spam": ["Yes"]}))
    assert signals.proton_spam_yes is True
    assert signals.provider_name == "Proton Mail"


def test_proton_x_spam_no_parses_false() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-spam": ["No"]}))
    assert signals.proton_spam_yes is False


def test_proton_spamscore_parses_as_integer() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-pm-spamscore": ["102"]}))
    assert signals.proton_spam_score == 102


def test_proton_spamscore_invalid_value_does_not_crash() -> None:
    signals = build_provider_security_signals(_parsed_email({"x-pm-spamscore": ["not-a-number"]}))
    assert signals.proton_spam_score is None


# ---------------------------------------------------------------------------
# Integration tests: real analyzer/scoring/report flow
# ---------------------------------------------------------------------------


def test_microsoft_scl_9_produces_minimum_score_75(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-MS-Exchange-Organization-SCL: 9", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75


def test_microsoft_scl_9_with_junk_email_produces_minimum_score_85(tmp_path: Path) -> None:
    eml = _trusted_pass_eml(
        "X-MS-Exchange-Organization-SCL: 9\nX-Microsoft-Antispam: BCL:0;RF:JunkEmail",
        "Account notice",
        "Please review your account.",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 85


def test_microsoft_scl_7_8_produces_minimum_score_65(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-MS-Exchange-Organization-SCL: 7", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 65


def test_microsoft_scl_7_8_with_trusted_auth_failure_produces_minimum_score_75(tmp_path: Path) -> None:
    eml = _failed_auth_eml("X-MS-Exchange-Organization-SCL: 8", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75


def test_proton_x_spam_yes_produces_minimum_score_75(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-Spam: Yes", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 75


def test_proton_spamscore_high_produces_minimum_score_85(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-Pm-Spamscore: 102", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 85


def test_proton_spam_action_spam_produces_minimum_score_85(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-Pm-Spam-Action: spam", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)
    assert analysis.risk.score >= 85


def test_provider_signals_appear_in_html_and_markdown_reports(tmp_path: Path) -> None:
    eml = _trusted_pass_eml("X-MS-Exchange-Organization-SCL: 9", "Account notice", "Please review your account.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    html = render_report(analysis, tmp_path / "report.html").read_text(encoding="utf-8")
    markdown = render_report(analysis, tmp_path / "report.md").read_text(encoding="utf-8")

    assert "Provider Security Signals" in html
    assert "Provider Security Signals" in markdown
    assert "Microsoft 365" in html
    assert "Microsoft 365" in markdown
