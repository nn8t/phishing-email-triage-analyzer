from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.auth_trust import classify_authentication_results, is_trusted_authserv_id
from phishing_triage.headers import parse_authentication_results_headers
from phishing_triage.report import render_report


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _eml(auth_results_header: str, subject: str = "Hello") -> str:
    return f"""Return-Path: <sender@evil.example>
Authentication-Results: {auth_results_header}
From: Sender <sender@evil.example>
To: victim@example.com
Subject: {subject}
Content-Type: text/plain; charset="utf-8"

Hello there.
"""


# ---------------------------------------------------------------------------
# Unit tests: parsing and classification
# ---------------------------------------------------------------------------


def test_is_trusted_authserv_id_matches_defaults_case_and_whitespace_insensitively() -> None:
    assert is_trusted_authserv_id("protection.outlook.com")
    assert is_trusted_authserv_id("  PROTECTION.OUTLOOK.COM  ")
    assert is_trusted_authserv_id("mx.google.com.")
    assert is_trusted_authserv_id("mail.protonmail.ch")


def test_is_trusted_authserv_id_rejects_forged_and_lookalike_ids() -> None:
    assert not is_trusted_authserv_id("mx.fake.com")
    assert not is_trusted_authserv_id("evil-google.com")
    assert not is_trusted_authserv_id("notgoogle.com")


def test_comment_mentioning_trusted_provider_does_not_grant_trust() -> None:
    headers = parse_authentication_results_headers(["mx.fake.com (relayed via google.com); spf=pass"])
    summary = classify_authentication_results(headers)

    assert summary.is_trusted is False
    assert headers[0].authserv_id == "mx.fake.com"


def test_parse_authentication_results_headers_extracts_authserv_id_and_results() -> None:
    headers = parse_authentication_results_headers(
        ["mx.google.com; spf=pass smtp.mailfrom=news.example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"]
    )

    assert len(headers) == 1
    header = headers[0]
    assert header.authserv_id == "mx.google.com"
    assert header.spf_result == "pass"
    assert header.dkim_result == "pass"
    assert header.dmarc_result == "pass"
    assert header.smtp_mailfrom_domain == "news.example.com"
    assert header.parse_error == ""


def test_parse_authentication_results_headers_handles_malformed_input_safely() -> None:
    headers = parse_authentication_results_headers(["", ";;; garbage ;;;", "   "])

    assert len(headers) == 3
    for header in headers:
        assert header.trust == "unknown"


def test_classify_prefers_first_trusted_header_and_ignores_untrusted() -> None:
    headers = parse_authentication_results_headers(
        [
            "protection.outlook.com; spf=fail; dkim=fail; dmarc=fail",
            "mx.fake.com; spf=pass; dkim=pass; dmarc=pass",
        ]
    )
    summary = classify_authentication_results(headers)

    assert summary.is_trusted is True
    assert summary.selected_trusted_authserv_id == "protection.outlook.com"
    assert summary.spf_result == "fail"
    assert summary.dkim_result == "fail"
    assert summary.dmarc_result == "fail"
    assert len(summary.untrusted_headers) == 1
    assert len(summary.ignored_headers) == 1


def test_classify_with_no_headers_is_inconclusive() -> None:
    summary = classify_authentication_results([])

    assert summary.is_trusted is False
    assert summary.is_inconclusive is True
    assert summary.authentication_source == "inconclusive"
    assert summary.spf_result == ""


# ---------------------------------------------------------------------------
# Integration tests: through the real analyzer/scoring/report flow
# ---------------------------------------------------------------------------


def test_forged_authentication_results_from_untrusted_authserv_id_is_ignored(tmp_path: Path) -> None:
    eml = _eml("mx.fake.com; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass header.from=evil.example")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.authentication.trust.is_trusted is False
    assert analysis.authentication.trust.authentication_source == "untrusted"
    assert analysis.authentication.spf.result != "pass"
    assert analysis.authentication.dkim.result != "pass"
    assert analysis.authentication.dmarc.result != "pass"
    ignored_finding = next(
        (factor for factor in analysis.risk.factors if factor.description == "Untrusted Authentication-Results ignored"),
        None,
    )
    assert ignored_finding is not None
    assert ignored_finding.evidence == "Untrusted Authentication-Results header observed. It was not used as a trust signal."


def test_trusted_outlook_authentication_results_is_used(tmp_path: Path) -> None:
    eml = _eml("protection.outlook.com; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass header.from=evil.example")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.authentication.trust.is_trusted is True
    assert analysis.authentication.trust.selected_trusted_authserv_id == "protection.outlook.com"
    assert analysis.authentication.spf.result == "pass"
    assert analysis.authentication.dkim.result == "pass"
    assert analysis.authentication.dmarc.result == "pass"


def test_trusted_google_authentication_results_is_used(tmp_path: Path) -> None:
    for authserv_id in ("mx.google.com", "google.com"):
        eml = _eml(f"{authserv_id}; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass header.from=evil.example")
        analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

        assert analysis.authentication.trust.is_trusted is True
        assert analysis.authentication.trust.selected_trusted_authserv_id == authserv_id


def test_trusted_proton_authentication_results_is_used(tmp_path: Path) -> None:
    eml = _eml("mail.protonmail.ch; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass header.from=evil.example")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.authentication.trust.is_trusted is True
    assert analysis.authentication.trust.selected_trusted_authserv_id == "mail.protonmail.ch"


def test_trusted_fail_remains_authoritative_over_untrusted_pass(tmp_path: Path) -> None:
    eml = f"""Return-Path: <sender@evil.example>
Authentication-Results: mx.fake.com; spf=pass; dkim=pass; dmarc=pass
Authentication-Results: protection.outlook.com; spf=fail; dkim=fail; dmarc=fail
From: Sender <sender@evil.example>
To: victim@example.com
Subject: Hello
Content-Type: text/plain; charset="utf-8"

Hello there.
"""
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.authentication.trust.selected_trusted_authserv_id == "protection.outlook.com"
    assert analysis.authentication.spf.result == "fail"
    assert analysis.authentication.dkim.result == "fail"
    assert analysis.authentication.dmarc.result == "fail"
    assert any(factor.description == "DMARC failed" for factor in analysis.risk.factors)
    assert not any(factor.description == "Trusted Authentication-Results used" and "pass" in factor.evidence for factor in analysis.risk.factors)


def test_no_authentication_results_header_is_inconclusive(tmp_path: Path) -> None:
    eml = """Return-Path: <sender@example.com>
From: Sender <sender@example.com>
To: victim@example.com
Subject: Hello
Content-Type: text/plain; charset="utf-8"

Hello there.
"""
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.authentication.trust.is_trusted is False
    assert analysis.authentication.trust.authentication_source == "inconclusive"
    assert not any(factor.description == "Untrusted Authentication-Results ignored" for factor in analysis.risk.factors)
    assert any(factor.description == "No trusted Authentication-Results available" for factor in analysis.risk.factors)


def test_malformed_authentication_results_header_does_not_crash(tmp_path: Path) -> None:
    eml = _eml(";;; not a real header ;;;")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.authentication.trust.is_trusted is False
    assert analysis.authentication.trust.authentication_source in {"unknown", "inconclusive"}


def test_report_includes_authentication_trust_boundary_section(tmp_path: Path) -> None:
    eml = _eml("mx.fake.com; spf=pass; dkim=pass; dmarc=pass")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    html_path = render_report(analysis, tmp_path / "report.html")
    md_path = render_report(analysis, tmp_path / "report.md")

    html = html_path.read_text(encoding="utf-8")
    markdown = md_path.read_text(encoding="utf-8")

    assert "Authentication Trust Boundary" in html
    assert "Authentication Trust Boundary" in markdown
    assert "Untrusted Authentication-Results header observed. It was not used as a trust signal." in html
    assert "Untrusted Authentication-Results header observed. It was not used as a trust signal." in markdown
