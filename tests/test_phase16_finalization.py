"""Lightweight portfolio-readiness checks (Phase 16).

These are intentionally not brittle text-matching tests against every word of
the documentation - they only confirm the handful of facts that must stay
true for the project to be usable straight from GitHub: a real license file,
and README coverage of the commands a new user or reviewer would try first.
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_license_file_exists_and_is_mit() -> None:
    license_path = PROJECT_ROOT / "LICENSE"
    assert license_path.is_file(), "LICENSE file is missing from the project root."

    content = license_path.read_text(encoding="utf-8")
    assert "MIT License" in content
    assert "Abdullah Asiri" in content


def test_readme_documents_key_commands() -> None:
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")

    for command_fragment in (
        "analyze_email.py samples\\sample.eml --output reports\\report.html",
        "analyze_email.py samples\\sample.eml --output reports\\report.md",
        "--no-mask-pii",
        "-m phishing_triage.web",
        "-m phishing_triage.launcher --start",
        "-m phishing_triage.evaluate --samples samples\\golden --expected tests\\golden\\expected.json",
        "-m pytest -q",
        "http://127.0.0.1:8000",
    ):
        assert command_fragment in readme, f"README.md is missing expected command reference: {command_fragment!r}"


def test_readme_references_license_and_author() -> None:
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")

    assert "LICENSE" in readme
    assert "Abdullah Asiri" in readme
    assert "@0nl" in readme
    assert "nn8t" in readme


def test_golden_sample_directory_and_expected_metadata_exist() -> None:
    golden_dir = PROJECT_ROOT / "samples" / "golden"
    expected_path = PROJECT_ROOT / "tests" / "golden" / "expected.json"

    assert golden_dir.is_dir()
    assert any(golden_dir.glob("*.eml")), "samples/golden/ has no .eml fixtures."
    assert expected_path.is_file()


def test_no_screenshot_files_are_referenced_that_do_not_exist() -> None:
    """README must not point at image files that were never committed."""
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")

    for line in readme.splitlines():
        stripped = line.strip()
        if stripped.lower().endswith((".png", ".jpg", ".jpeg", ".gif")):
            referenced_path = PROJECT_ROOT / stripped
            assert referenced_path.is_file(), f"README references a screenshot that does not exist: {stripped!r}"
