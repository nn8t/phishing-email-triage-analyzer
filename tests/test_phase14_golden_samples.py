"""Golden sample regression tests.

These tests replay a fixed set of safe, synthetic `.eml` samples in
samples/golden/ against the real analyzer and compare the result to the
expectations recorded in tests/golden/expected.json. The goal is regression
protection, not exhaustive real-world detection: if a future change breaks
core scoring/rule behavior, these tests should fail with a clear message
pointing at exactly which sample and which expectation broke.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from phishing_triage.analyzer import analyze_file
from phishing_triage.report import render_report

GOLDEN_SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples" / "golden"
EXPECTED_METADATA_PATH = Path(__file__).resolve().parent / "golden" / "expected.json"


def load_expected_samples() -> list[dict[str, Any]]:
    data = json.loads(EXPECTED_METADATA_PATH.read_text(encoding="utf-8"))
    return data["samples"]


EXPECTED_SAMPLES = load_expected_samples()


def rule_ids(analysis) -> set[str]:
    return {finding.rule_id for finding in analysis.risk.findings}


@pytest.mark.parametrize("expected", EXPECTED_SAMPLES, ids=[sample["file"] for sample in EXPECTED_SAMPLES])
def test_golden_sample_matches_expected_regression_metadata(expected: dict[str, Any]) -> None:
    sample_path = GOLDEN_SAMPLES_DIR / expected["file"]
    assert sample_path.is_file(), f"Golden sample {expected['file']} is missing from {GOLDEN_SAMPLES_DIR}"

    analysis = analyze_file(sample_path, enable_dns=False)
    found_rule_ids = rule_ids(analysis)

    score = analysis.risk.score
    level = analysis.risk.level

    assert expected["score_min"] <= score <= expected["score_max"], (
        f"{expected['file']}: score {score} outside expected range "
        f"[{expected['score_min']}, {expected['score_max']}]"
    )
    assert level in expected["expected_risk_levels"], (
        f"{expected['file']}: risk level {level!r} not in expected levels {expected['expected_risk_levels']}"
    )

    missing_required = [rule_id for rule_id in expected["required_rule_ids"] if rule_id not in found_rule_ids]
    assert not missing_required, f"{expected['file']}: missing required rule IDs {missing_required} (found: {sorted(found_rule_ids)})"

    unexpected_forbidden = [rule_id for rule_id in expected["forbidden_rule_ids"] if rule_id in found_rule_ids]
    assert not unexpected_forbidden, f"{expected['file']}: forbidden rule IDs present {unexpected_forbidden}"


def test_all_golden_samples_are_covered_by_expected_metadata() -> None:
    sample_files = {path.name for path in GOLDEN_SAMPLES_DIR.glob("*.eml")}
    expected_files = {sample["file"] for sample in EXPECTED_SAMPLES}
    assert sample_files == expected_files, (
        f"samples/golden/*.eml and tests/golden/expected.json are out of sync. "
        f"Only on disk: {sorted(sample_files - expected_files)}. "
        f"Only in expected.json: {sorted(expected_files - sample_files)}."
    )


def test_golden_samples_parse_and_analyze_without_dns(tmp_path: Path) -> None:
    """Every golden sample must parse and analyze without raising, with DNS disabled."""
    for sample_path in GOLDEN_SAMPLES_DIR.glob("*.eml"):
        analysis = analyze_file(sample_path, enable_dns=False)
        assert analysis.risk.score is not None
        assert analysis.risk.level in {"Low", "Medium", "High", "Critical"}


def test_golden_sample_reports_render_with_default_pii_masking(tmp_path: Path) -> None:
    """Report generation must keep working for a representative golden sample, with PII masking on by default."""
    analysis = analyze_file(GOLDEN_SAMPLES_DIR / "trustwallet_brand_impersonation.eml", enable_dns=False)

    html_path = render_report(analysis, tmp_path / "golden-report.html")
    md_path = render_report(analysis, tmp_path / "golden-report.md")

    html = html_path.read_text(encoding="utf-8")
    markdown = md_path.read_text(encoding="utf-8")

    assert "PII masking is enabled for this report." in html
    assert "PII masking is enabled for this report." in markdown
    assert "Trust Wallet" in html
    assert "Trust Wallet" in markdown


def test_golden_sample_report_can_show_unmasked_pii(tmp_path: Path) -> None:
    analysis = analyze_file(GOLDEN_SAMPLES_DIR / "trustwallet_brand_impersonation.eml", enable_dns=False)

    html_path = render_report(analysis, tmp_path / "golden-report-unmasked.html", mask_pii=False)
    html = html_path.read_text(encoding="utf-8")

    assert "PII masking was disabled for this report" in html
