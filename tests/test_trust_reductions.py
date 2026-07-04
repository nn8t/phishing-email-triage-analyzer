from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.models import AuthFinding, AuthenticationSummary, AuthenticationTrustSummary, AuthResultHeader
from phishing_triage.scoring import MAX_TRUST_REDUCTION, collect_trust_signals


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def _trusted_authentication(result: str = "pass") -> AuthenticationSummary:
    header = AuthResultHeader(raw="mx.google.com; spf=pass; dkim=pass; dmarc=pass", authserv_id="mx.google.com", trust="trusted")
    trust = AuthenticationTrustSummary(
        selected_trusted_authserv_id="mx.google.com",
        selected_trusted_header=header,
        trusted_headers=[header],
        spf_result=result,
        dkim_result=result,
        dmarc_result=result,
        authentication_source="trusted",
        is_trusted=True,
        is_inconclusive=False,
    )
    return AuthenticationSummary(
        spf=AuthFinding("SPF", result, "pass" if result == "pass" else "fail"),
        dkim=AuthFinding("DKIM", result, "pass" if result == "pass" else "fail"),
        dmarc=AuthFinding("DMARC", result, "pass" if result == "pass" else "fail"),
        trust=trust,
    )


def test_collect_trust_signals_never_reports_absence_of_bad_evidence() -> None:
    signals = collect_trust_signals(_trusted_authentication())

    assert signals
    joined = " ".join(signals).lower()
    for weak_phrase in ("no attachment", "no ip", "no punycode", "no shortener", "no mismatched"):
        assert weak_phrase not in joined


def test_collect_trust_signals_returns_empty_for_untrusted_authentication() -> None:
    untrusted = AuthenticationSummary(
        spf=AuthFinding("SPF", "pass", "pass"),
        dkim=AuthFinding("DKIM", "pass", "pass"),
        dmarc=AuthFinding("DMARC", "pass", "pass"),
    )

    assert collect_trust_signals(untrusted) == []


def _eml(auth_results: str, subject: str, body: str, attachment_block: str = "") -> str:
    if attachment_block:
        return f"""Return-Path: <sender@example.com>
Authentication-Results: {auth_results}
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: {subject}
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain; charset="utf-8"

{body}

{attachment_block}
--BOUNDARY--
"""
    return f"""Return-Path: <sender@example.com>
Authentication-Results: {auth_results}
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: {subject}
Content-Type: text/plain; charset="utf-8"

{body}
"""


TRUSTED_PASS = "mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"

BENIGN_ATTACHMENT = """--BOUNDARY
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"
Content-Transfer-Encoding: base64

SGVsbG8=

"""


def test_no_attachments_alone_does_not_change_trust_reduction(tmp_path: Path) -> None:
    without_attachment = analyze_file(write_eml(tmp_path, _eml(TRUSTED_PASS, "Hello", "Just a note."), "a.eml"), enable_dns=False)
    with_attachment = analyze_file(
        write_eml(tmp_path, _eml(TRUSTED_PASS, "Hello", "Just a note.", BENIGN_ATTACHMENT), "b.eml"), enable_dns=False
    )

    assert without_attachment.risk.trust_reduction.raw_reduction == with_attachment.risk.trust_reduction.raw_reduction
    assert without_attachment.risk.trust_reduction.applied_reduction == with_attachment.risk.trust_reduction.applied_reduction


def test_no_ip_url_no_punycode_no_shortener_no_mismatch_are_not_reported_as_safety(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, _eml(TRUSTED_PASS, "Hello", "Just a note, no links here.")), enable_dns=False)

    joined = " ".join(analysis.risk.trust_signals).lower()
    for weak_phrase in ("no ip", "no punycode", "no shortener", "no mismatched"):
        assert weak_phrase not in joined


def test_trust_reduction_cap_is_enforced(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, _eml(TRUSTED_PASS, "Hello", "Just a note.")), enable_dns=False)

    assert analysis.risk.trust_reduction.raw_reduction == 9
    assert analysis.risk.trust_reduction.applied_reduction == MAX_TRUST_REDUCTION
    assert analysis.risk.trust_reduction.capped is True


def test_strong_content_indicators_block_trust_reduction(tmp_path: Path) -> None:
    eml = _eml(
        TRUSTED_PASS,
        "Wallet verification required",
        "Please verify your password to unlock your wallet at http://198.51.100.30/verify",
    )
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.risk.trust_reduction.blocked is True
    assert analysis.risk.trust_reduction.applied_reduction == 0
    assert analysis.risk.trust_reduction.blocked_reason == "Trust reduction was not applied because suspicious indicators are present."
    assert analysis.risk.level != "Low"
    assert any(factor.description == "IP address used directly in URL" for factor in analysis.risk.factors)


def test_untrusted_authentication_results_pass_does_not_reduce_risk(tmp_path: Path) -> None:
    eml = _eml("mx.fake.com; spf=pass; dkim=pass; dmarc=pass", "Hello", "Just a note.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.risk.trust_reduction.raw_reduction == 0
    assert analysis.risk.trust_reduction.applied_reduction == 0
    assert any(factor.description == "Untrusted Authentication-Results ignored" for factor in analysis.risk.factors)


def test_clean_newsletter_style_message_gets_only_small_trust_reduction(tmp_path: Path) -> None:
    eml = _eml(TRUSTED_PASS, "Your weekly digest", "Here is this week's roundup of updates.")
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.risk.trust_reduction.applied_reduction <= MAX_TRUST_REDUCTION
    assert analysis.risk.level != "Critical"
