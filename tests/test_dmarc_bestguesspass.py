from pathlib import Path

from phishing_triage.analyzer import analyze_file
from phishing_triage.auth_trust import authentication_passes
from phishing_triage.report import render_report
from phishing_triage.scoring import collect_trust_signals


def write_eml(tmp_path: Path, content: str, name: str = "message.eml") -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def trusted_bestguesspass_eml(dkim_result: str = "pass") -> str:
    return f"""Return-Path: <sender@example.com>
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.com; dkim={dkim_result} header.d=example.com; dmarc=bestguesspass header.from=example.com
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: Hello
Content-Type: text/plain; charset="utf-8"

Just a note.
"""


def untrusted_bestguesspass_eml() -> str:
    return """Return-Path: <sender@evil.example>
Authentication-Results: mx.fake.com; spf=pass; dkim=pass; dmarc=bestguesspass
From: Sender <sender@evil.example>
To: victim@example.com
Subject: Hello
Content-Type: text/plain; charset="utf-8"

Just a note.
"""


def test_bestguesspass_is_parsed_distinctly_from_pass(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, trusted_bestguesspass_eml()), enable_dns=False)

    assert analysis.authentication.dmarc.result == "bestguesspass"
    assert analysis.authentication.dmarc.result != "pass"


def test_bestguesspass_does_not_count_as_authentication_pass(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, trusted_bestguesspass_eml()), enable_dns=False)

    assert authentication_passes(analysis.authentication) is False


def test_bestguesspass_does_not_generate_strong_trust_reduction(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, trusted_bestguesspass_eml()), enable_dns=False)

    signals = collect_trust_signals(analysis.authentication)
    assert not any("DMARC pass" in signal for signal in signals)


def test_bestguesspass_cannot_suppress_phishing_indicators(tmp_path: Path) -> None:
    eml = """Return-Path: <sender@example.com>
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=bestguesspass header.from=example.com
From: Sender <sender@example.com>
Reply-To: sender@example.com
To: victim@example.com
Subject: Verify your password now
Content-Type: text/plain; charset="utf-8"

Please verify your password at http://198.51.100.80/login
"""
    analysis = analyze_file(write_eml(tmp_path, eml), enable_dns=False)

    assert analysis.risk.score >= 50


def test_bestguesspass_with_dkim_none_does_not_generate_strong_trust(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, trusted_bestguesspass_eml(dkim_result="none")), enable_dns=False)

    signals = collect_trust_signals(analysis.authentication)
    assert not any("DMARC pass" in signal for signal in signals)
    assert not any("DKIM pass" in signal for signal in signals)


def test_bestguesspass_appears_in_report_as_weak_inferred(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, trusted_bestguesspass_eml()), enable_dns=False)

    html = render_report(analysis, tmp_path / "report.html").read_text(encoding="utf-8")
    markdown = render_report(analysis, tmp_path / "report.md").read_text(encoding="utf-8")

    assert "bestguesspass" in html.lower()
    assert "weak" in html.lower() or "inferred" in html.lower()
    assert "bestguesspass" in markdown.lower()


def test_untrusted_bestguesspass_is_still_ignored(tmp_path: Path) -> None:
    analysis = analyze_file(write_eml(tmp_path, untrusted_bestguesspass_eml()), enable_dns=False)

    assert analysis.authentication.trust.is_trusted is False
    assert analysis.authentication.dmarc.result != "bestguesspass"
    assert any(factor.description == "Untrusted Authentication-Results ignored" for factor in analysis.risk.factors)
