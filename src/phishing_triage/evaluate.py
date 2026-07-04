# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Golden sample evaluation: runs the analyzer over samples/golden and reports
pass/fail against tests/golden/expected.json for CI and portfolio use.

This module never fetches URLs, executes attachments, or performs DNS/network
lookups - it only replays saved `.eml` fixtures through the existing offline
analyzer.
"""

from __future__ import annotations

import argparse
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analyzer import analyze_file
from .logging_config import configure_logging
from .report import render_report

LOGGER = logging.getLogger(__name__)

ATTRIBUTION = "Created by Abdullah Asiri | Instagram: @0nl | GitHub: nn8t"
DEFAULT_SAMPLES_DIR = Path("samples/golden")
DEFAULT_EXPECTED_PATH = Path("tests/golden/expected.json")


@dataclass
class SampleEvaluationResult:
    file: str
    label: str
    expected_risk_levels: list[str]
    score_min: int
    score_max: int
    required_rule_ids: list[str]
    forbidden_rule_ids: list[str]
    actual_score: int = 0
    actual_risk_level: str = ""
    found_rule_ids: list[str] = field(default_factory=list)
    missing_required_rule_ids: list[str] = field(default_factory=list)
    unexpected_forbidden_rule_ids: list[str] = field(default_factory=list)
    passed: bool = False
    error: str = ""

    def to_record(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "label": self.label,
            "expected_risk_levels": self.expected_risk_levels,
            "score_min": self.score_min,
            "score_max": self.score_max,
            "actual_score": self.actual_score,
            "actual_risk_level": self.actual_risk_level,
            "required_rule_ids": self.required_rule_ids,
            "forbidden_rule_ids": self.forbidden_rule_ids,
            "missing_required_rule_ids": self.missing_required_rule_ids,
            "unexpected_forbidden_rule_ids": self.unexpected_forbidden_rule_ids,
            "passed": self.passed,
            "error": self.error,
        }


@dataclass
class EvaluationSummary:
    total_samples: int
    passed_count: int
    failed_count: int
    pass_rate: float
    labels_covered: list[str]
    highest_score_sample: str
    lowest_score_sample: str

    def to_record(self) -> dict[str, Any]:
        return {
            "total_samples": self.total_samples,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "pass_rate": self.pass_rate,
            "labels_covered": self.labels_covered,
            "highest_score_sample": self.highest_score_sample,
            "lowest_score_sample": self.lowest_score_sample,
        }


@dataclass
class EvaluationResult:
    generated_at: datetime
    samples_dir: Path
    expected_path: Path
    results: list[SampleEvaluationResult]
    summary: EvaluationSummary

    @property
    def all_passed(self) -> bool:
        return all(result.passed for result in self.results)

    def to_record(self) -> dict[str, Any]:
        return {
            "title": "Phishing Email Triage Analyzer — Golden Sample Evaluation",
            "attribution": ATTRIBUTION,
            "generated_at": self.generated_at.isoformat(),
            "samples_dir": str(self.samples_dir),
            "expected_path": str(self.expected_path),
            "summary": self.summary.to_record(),
            "samples": [result.to_record() for result in self.results],
            "notes": list(EVALUATION_NOTES),
            "limitations": list(EVALUATION_LIMITATIONS),
        }


EVALUATION_NOTES = [
    "Offline evaluation only; no network requests are made.",
    "All samples are synthetic, safe .eml fixtures committed to the repository.",
    "No URL fetching is performed.",
    "No attachment execution is performed.",
    "No external reputation or threat-intel lookups are performed.",
]

EVALUATION_LIMITATIONS = [
    "The golden set is regression-focused, not a comprehensive phishing detection benchmark.",
    "Synthetic samples do not represent the full diversity of real-world phishing.",
    "Scores should be interpreted as triage signals, not absolute ground truth.",
]


def load_expected_samples(expected_path: Path) -> list[dict[str, Any]]:
    data = json.loads(expected_path.read_text(encoding="utf-8"))
    return data["samples"]


def evaluate_sample(samples_dir: Path, expected: dict[str, Any]) -> SampleEvaluationResult:
    result = SampleEvaluationResult(
        file=expected["file"],
        label=expected.get("label", ""),
        expected_risk_levels=list(expected["expected_risk_levels"]),
        score_min=expected["score_min"],
        score_max=expected["score_max"],
        required_rule_ids=list(expected["required_rule_ids"]),
        forbidden_rule_ids=list(expected["forbidden_rule_ids"]),
    )
    sample_path = samples_dir / expected["file"]

    if not sample_path.is_file():
        result.error = f"Sample file not found: {sample_path}"
        return result

    try:
        analysis = analyze_file(sample_path, enable_dns=False)
    except Exception as exc:
        result.error = f"Analysis failed: {exc}"
        return result

    found_rule_ids = {finding.rule_id for finding in analysis.risk.findings}
    result.actual_score = analysis.risk.score
    result.actual_risk_level = analysis.risk.level
    result.found_rule_ids = sorted(found_rule_ids)
    result.missing_required_rule_ids = [rule_id for rule_id in result.required_rule_ids if rule_id not in found_rule_ids]
    result.unexpected_forbidden_rule_ids = [rule_id for rule_id in result.forbidden_rule_ids if rule_id in found_rule_ids]

    score_ok = result.score_min <= result.actual_score <= result.score_max
    level_ok = result.actual_risk_level in result.expected_risk_levels
    result.passed = score_ok and level_ok and not result.missing_required_rule_ids and not result.unexpected_forbidden_rule_ids
    return result


def build_summary(results: list[SampleEvaluationResult]) -> EvaluationSummary:
    total = len(results)
    passed = sum(1 for result in results if result.passed)
    scored = [result for result in results if not result.error]
    highest = max(scored, key=lambda result: result.actual_score, default=None)
    lowest = min(scored, key=lambda result: result.actual_score, default=None)
    return EvaluationSummary(
        total_samples=total,
        passed_count=passed,
        failed_count=total - passed,
        pass_rate=round((passed / total) * 100, 1) if total else 0.0,
        labels_covered=sorted({result.label for result in results if result.label}),
        highest_score_sample=highest.file if highest else "",
        lowest_score_sample=lowest.file if lowest else "",
    )


def run_evaluation(samples_dir: Path, expected_path: Path) -> EvaluationResult:
    expected_samples = load_expected_samples(expected_path)
    results = [evaluate_sample(samples_dir, expected) for expected in expected_samples]
    return EvaluationResult(
        generated_at=datetime.now(timezone.utc),
        samples_dir=samples_dir,
        expected_path=expected_path,
        results=results,
        summary=build_summary(results),
    )


def render_markdown(evaluation: EvaluationResult) -> str:
    summary = evaluation.summary
    lines = [
        "# Phishing Email Triage Analyzer — Golden Sample Evaluation",
        "",
        ATTRIBUTION,
        "",
        f"Generated: {evaluation.generated_at.isoformat()}",
        "",
        "## Summary",
        "",
        f"- Total samples: {summary.total_samples}",
        f"- Passed: {summary.passed_count}",
        f"- Failed: {summary.failed_count}",
        f"- Pass rate: {summary.pass_rate}%",
        f"- Labels covered: {', '.join(summary.labels_covered) or 'None'}",
        f"- Highest score sample: {summary.highest_score_sample or 'None'}",
        f"- Lowest score sample: {summary.lowest_score_sample or 'None'}",
        "",
        "## Per-Sample Results",
        "",
        "| Sample | Label | Expected Levels | Actual Level | Expected Score | Actual Score | Result | Missing Required | Unexpected Forbidden |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for result in evaluation.results:
        status = "PASS" if result.passed else "FAIL"
        if result.error:
            lines.append(f"| {result.file} | {result.label} | - | ERROR | - | - | FAIL | {result.error} | - |")
            continue
        lines.append(
            "| {file} | {label} | {levels} | {actual_level} | {score_min}-{score_max} | {actual_score} | {status} | {missing} | {forbidden} |".format(
                file=result.file,
                label=result.label,
                levels=", ".join(result.expected_risk_levels),
                actual_level=result.actual_risk_level,
                score_min=result.score_min,
                score_max=result.score_max,
                actual_score=result.actual_score,
                status=status,
                missing=", ".join(result.missing_required_rule_ids) or "None",
                forbidden=", ".join(result.unexpected_forbidden_rule_ids) or "None",
            )
        )

    lines += ["", "## Notes", ""]
    lines += [f"- {note}" for note in EVALUATION_NOTES]
    lines += ["", "## Limitations", ""]
    lines += [f"- {limitation}" for limitation in EVALUATION_LIMITATIONS]
    lines.append("")
    return "\n".join(lines)


def write_markdown_report(evaluation: EvaluationResult, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown(evaluation), encoding="utf-8")
    return output_path


def write_json_report(evaluation: EvaluationResult, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(evaluation.to_record(), indent=2), encoding="utf-8")
    return output_path


def write_sample_reports(evaluation: EvaluationResult, reports_dir: Path) -> None:
    """Optionally render HTML/Markdown triage reports for each golden sample."""
    for result in evaluation.results:
        if result.error:
            continue
        sample_path = evaluation.samples_dir / result.file
        analysis = analyze_file(sample_path, enable_dns=False)
        stem = Path(result.file).stem
        render_report(analysis, reports_dir / f"{stem}.html")
        render_report(analysis, reports_dir / f"{stem}.md")


def print_console_summary(evaluation: EvaluationResult) -> None:
    summary = evaluation.summary
    print(f"Golden sample evaluation: {summary.passed_count}/{summary.total_samples} passed ({summary.pass_rate}%)")
    for result in evaluation.results:
        if result.passed:
            continue
        if result.error:
            print(f"  FAIL {result.file}: {result.error}")
            continue
        print(
            f"  FAIL {result.file}: score={result.actual_score} (expected {result.score_min}-{result.score_max}), "
            f"level={result.actual_risk_level} (expected {result.expected_risk_levels}), "
            f"missing={result.missing_required_rule_ids}, unexpected={result.unexpected_forbidden_rule_ids}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing_triage.evaluate",
        description="Run the analyzer over golden .eml samples and report pass/fail against expected regression metadata.",
    )
    parser.add_argument("--samples", default=str(DEFAULT_SAMPLES_DIR), help="Directory containing golden .eml samples.")
    parser.add_argument("--expected", default=str(DEFAULT_EXPECTED_PATH), help="Path to the expected metadata JSON file.")
    parser.add_argument("--output", required=True, help="Output report path.")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output report format.")
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Explicit flag for CI scripts; the process already exits non-zero on any failing sample by default.",
    )
    parser.add_argument("--include-reports", action="store_true", help="Also render HTML/Markdown triage reports for each golden sample.")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose)

    samples_dir = Path(args.samples)
    expected_path = Path(args.expected)
    output_path = Path(args.output)

    evaluation = run_evaluation(samples_dir, expected_path)

    if args.format == "json":
        write_json_report(evaluation, output_path)
    else:
        write_markdown_report(evaluation, output_path)

    if args.include_reports:
        write_sample_reports(evaluation, output_path.parent / "golden-reports")

    print_console_summary(evaluation)
    print(f"Report written to {output_path}")

    return 0 if evaluation.all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
