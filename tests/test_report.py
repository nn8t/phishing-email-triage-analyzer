from pathlib import Path

from phishing_triage.cli import analyze_file
from phishing_triage.report import render_report


def test_report_generation_html_and_markdown(tmp_path: Path) -> None:
    sample = Path("samples/sample.eml")
    analysis = analyze_file(sample, enable_dns=False)

    html_path = render_report(analysis, tmp_path / "report.html")
    md_path = render_report(analysis, tmp_path / "report.md")

    html = html_path.read_text(encoding="utf-8")
    markdown = md_path.read_text(encoding="utf-8")

    assert "Phishing Email Triage Report" in html
    assert "Risk Score" in html
    assert "## Remediation Steps" in markdown
    assert "evil-example.net" in markdown


def test_report_renders_when_provider_signals_missing_or_none(tmp_path: Path) -> None:
    sample = Path("samples/sample.eml")

    for state in ("missing", "none"):
        for suffix in ("html", "md"):
            analysis = analyze_file(sample, enable_dns=False)
            if state == "missing":
                delattr(analysis.risk, "provider_signals")
            else:
                analysis.risk.provider_signals = None

            report = render_report(analysis, tmp_path / f"{state}_provider.{suffix}").read_text(encoding="utf-8")

            assert "Provider Security Signals" in report
            assert "No Microsoft or ProtonMail provider spam-filter headers were present" in report


def test_report_renders_when_score_floor_fields_missing_or_none(tmp_path: Path) -> None:
    sample = Path("samples/sample.eml")

    for state in ("missing", "none"):
        for suffix in ("html", "md"):
            analysis = analyze_file(sample, enable_dns=False)
            if state == "missing":
                delattr(analysis.risk, "score_before_floor")
                delattr(analysis.risk, "score_floor_applied")
            else:
                analysis.risk.score_before_floor = None
                analysis.risk.score_floor_applied = None

            report = render_report(analysis, tmp_path / f"{state}_floor.{suffix}").read_text(encoding="utf-8")

            assert "Scoring Breakdown" in report
            assert "Score before floor" in report
            assert "Score floor applied" in report
