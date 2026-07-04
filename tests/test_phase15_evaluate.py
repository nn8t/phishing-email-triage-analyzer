"""Tests for the golden sample evaluation command (Phase 15)."""

from __future__ import annotations

import json
from pathlib import Path

from phishing_triage.evaluate import ATTRIBUTION, main, run_evaluation, write_json_report, write_markdown_report

GOLDEN_SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples" / "golden"
EXPECTED_METADATA_PATH = Path(__file__).resolve().parent / "golden" / "expected.json"


def test_run_evaluation_passes_with_current_golden_samples() -> None:
    evaluation = run_evaluation(GOLDEN_SAMPLES_DIR, EXPECTED_METADATA_PATH)

    assert evaluation.summary.total_samples == len(evaluation.results)
    assert evaluation.all_passed, [result.to_record() for result in evaluation.results if not result.passed]
    assert evaluation.summary.failed_count == 0
    assert evaluation.summary.pass_rate == 100.0


def test_markdown_report_is_written_with_expected_content(tmp_path: Path) -> None:
    evaluation = run_evaluation(GOLDEN_SAMPLES_DIR, EXPECTED_METADATA_PATH)
    output_path = write_markdown_report(evaluation, tmp_path / "reports" / "evaluation.md")

    content = output_path.read_text(encoding="utf-8")
    assert output_path.is_file()
    assert "Phishing Email Triage Analyzer — Golden Sample Evaluation" in content
    assert ATTRIBUTION in content
    assert f"Total samples: {evaluation.summary.total_samples}" in content
    assert "PASS" in content


def test_json_report_is_written_with_expected_structure(tmp_path: Path) -> None:
    evaluation = run_evaluation(GOLDEN_SAMPLES_DIR, EXPECTED_METADATA_PATH)
    output_path = write_json_report(evaluation, tmp_path / "reports" / "evaluation.json")

    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert data["attribution"] == ATTRIBUTION
    assert data["summary"]["total_samples"] == evaluation.summary.total_samples
    assert len(data["samples"]) == evaluation.summary.total_samples
    assert all("passed" in sample for sample in data["samples"])


def test_cli_entrypoint_returns_zero_when_all_samples_pass(tmp_path: Path) -> None:
    output_path = tmp_path / "evaluation.md"
    exit_code = main(
        [
            "--samples",
            str(GOLDEN_SAMPLES_DIR),
            "--expected",
            str(EXPECTED_METADATA_PATH),
            "--output",
            str(output_path),
        ]
    )

    assert exit_code == 0
    assert output_path.is_file()


def test_cli_entrypoint_returns_nonzero_when_a_sample_fails(tmp_path: Path) -> None:
    failing_expected_path = tmp_path / "expected-failing.json"
    failing_expected_path.write_text(
        json.dumps(
            {
                "samples": [
                    {
                        "file": "benign_newsletter.eml",
                        "label": "benign",
                        "expected_risk_levels": ["Critical"],
                        "score_min": 90,
                        "score_max": 100,
                        "required_rule_ids": ["executable_or_script_attachment"],
                        "forbidden_rule_ids": [],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    output_path = tmp_path / "evaluation-failing.md"

    exit_code = main(
        [
            "--samples",
            str(GOLDEN_SAMPLES_DIR),
            "--expected",
            str(failing_expected_path),
            "--output",
            str(output_path),
        ]
    )

    assert exit_code == 1
    content = output_path.read_text(encoding="utf-8")
    assert "FAIL" in content


def test_cli_entrypoint_supports_json_format(tmp_path: Path) -> None:
    output_path = tmp_path / "evaluation.json"
    exit_code = main(
        [
            "--samples",
            str(GOLDEN_SAMPLES_DIR),
            "--expected",
            str(EXPECTED_METADATA_PATH),
            "--output",
            str(output_path),
            "--format",
            "json",
        ]
    )

    assert exit_code == 0
    data = json.loads(output_path.read_text(encoding="utf-8"))
    assert data["summary"]["total_samples"] > 0


def test_evaluate_reports_missing_sample_file_without_crashing(tmp_path: Path) -> None:
    expected_path = tmp_path / "expected-missing.json"
    expected_path.write_text(
        json.dumps(
            {
                "samples": [
                    {
                        "file": "does_not_exist.eml",
                        "label": "missing",
                        "expected_risk_levels": ["Low"],
                        "score_min": 0,
                        "score_max": 10,
                        "required_rule_ids": [],
                        "forbidden_rule_ids": [],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    evaluation = run_evaluation(GOLDEN_SAMPLES_DIR, expected_path)

    assert evaluation.results[0].passed is False
    assert "not found" in evaluation.results[0].error
