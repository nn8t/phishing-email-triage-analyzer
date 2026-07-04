import asyncio
from io import BytesIO
from pathlib import Path

from fastapi import UploadFile
import pytest
from starlette.requests import Request

from phishing_triage import web
from phishing_triage.service import (
    MAX_BATCH_FILES,
    SkippedFile,
    UploadedEmail,
    analyze_email_batch,
    analyze_email_file,
    analyze_uploaded_email,
    load_recent_reports,
    resolve_batch_metadata_path,
    resolve_report_path,
    sanitize_filename,
    update_recent_reports,
    validate_upload_batch,
    validate_uploaded_email,
)


def sample_bytes() -> bytes:
    return Path("samples/sample.eml").read_bytes()


def request_for_web_test() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/analyze",
            "headers": [],
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("testclient", 50000),
        }
    )


def test_sanitize_filename_removes_path_and_unsafe_characters() -> None:
    assert sanitize_filename(r"..\..\evil invoice?.eml") == "evil_invoice.eml"
    assert sanitize_filename("../../sample.eml") == "sample.eml"
    assert sanitize_filename("   .eml") == "email.eml"


def test_validate_uploaded_email_rejects_non_eml_empty_and_large() -> None:
    assert validate_uploaded_email(UploadedEmail("note.txt", b"hello")) == "Only .eml files are supported."
    assert validate_uploaded_email(UploadedEmail("empty.eml", b"")) == "File is empty."
    assert "larger" in (validate_uploaded_email(UploadedEmail("big.eml", b"x" * 6), max_size=5) or "")


def test_validate_upload_batch_rejects_too_many_and_total_size() -> None:
    too_many = [UploadedEmail(f"{index}.eml", b"x") for index in range(MAX_BATCH_FILES + 1)]
    with pytest.raises(ValueError, match="Too many files"):
        validate_upload_batch(too_many)

    with pytest.raises(ValueError, match="Total upload size"):
        validate_upload_batch([UploadedEmail("one.eml", b"x" * 6)], max_total_size=5)


def test_analyze_email_file_generates_html_and_markdown(tmp_path: Path) -> None:
    input_path = tmp_path / "sample.eml"
    input_path.write_bytes(sample_bytes())
    reports_dir = tmp_path / "reports"
    html_path = reports_dir / "sample_report.html"
    md_path = reports_dir / "sample_report.md"

    result = analyze_email_file(
        input_path,
        html_output=html_path,
        md_output=md_path,
        original_filename="sample.eml",
        enable_dns=False,
        reports_dir=reports_dir,
    )

    assert result.status == "Analyzed"
    assert html_path.exists()
    assert md_path.exists()
    assert "Phishing Email Triage Report" in html_path.read_text(encoding="utf-8")


def test_batch_service_processes_multiple_files_and_skips_invalid(tmp_path: Path) -> None:
    uploads_dir = tmp_path / "uploads"
    reports_dir = tmp_path / "reports"
    index_path = reports_dir / "index.json"
    batch = analyze_email_batch(
        [
            UploadedEmail("one.eml", sample_bytes()),
            UploadedEmail("two.eml", sample_bytes()),
            UploadedEmail("empty.eml", b""),
        ],
        upload_dir=uploads_dir,
        reports_dir=reports_dir,
        index_path=index_path,
        enable_dns=False,
    )

    assert batch.successful_count == 2
    assert batch.failed_count == 1
    assert batch.batch_html_summary_path and batch.batch_html_summary_path.exists()
    assert batch.batch_md_summary_path and batch.batch_md_summary_path.exists()
    assert "Batch Analysis Summary" in batch.batch_html_summary_path.read_text(encoding="utf-8")
    assert "Batch Analysis Summary" in batch.batch_md_summary_path.read_text(encoding="utf-8")
    for result in batch.results:
        if result.status != "Analyzed":
            continue
        assert result.html_report_path and result.html_report_path.exists()
        assert result.md_report_path and result.md_report_path.exists()
        assert "Provider Security Signals" in result.html_report_path.read_text(encoding="utf-8")
        assert "Provider Security Signals" in result.md_report_path.read_text(encoding="utf-8")


def test_web_batch_upload_renders_sample_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    def analyze_batch_with_temp_dirs(uploaded_files, skipped_files=None, mask_pii=True):
        batch = analyze_email_batch(
            uploaded_files,
            upload_dir=tmp_path / "uploads",
            reports_dir=tmp_path / "reports",
            index_path=tmp_path / "reports" / "index.json",
            skipped_files=skipped_files,
            enable_dns=False,
            mask_pii=mask_pii,
            update_recent=False,
        )
        captured["batch"] = batch
        return batch

    monkeypatch.setattr(web, "analyze_email_batch", analyze_batch_with_temp_dirs)

    response = asyncio.run(
        web.analyze_upload(
            request_for_web_test(),
            files=[
                UploadFile(filename="one.eml", file=BytesIO(sample_bytes())),
                UploadFile(filename="two.eml", file=BytesIO(sample_bytes())),
            ],
            mask_pii="on",
        )
    )

    body = response.body.decode("utf-8")
    batch = captured["batch"]
    assert response.status_code == 200
    assert "Batch Results Dashboard" in body
    assert batch.successful_count == 2
    assert batch.failed_count == 0
    for result in batch.results:
        assert result.status == "Analyzed"
        assert result.html_report_path and result.html_report_path.exists()
        assert result.md_report_path and result.md_report_path.exists()


def test_batch_service_accepts_pre_skipped_files(tmp_path: Path) -> None:
    batch = analyze_email_batch(
        [UploadedEmail("valid.eml", sample_bytes())],
        upload_dir=tmp_path / "uploads",
        reports_dir=tmp_path / "reports",
        index_path=tmp_path / "reports" / "index.json",
        skipped_files=[SkippedFile("bad.txt", "Only .eml files are supported.")],
        enable_dns=False,
    )

    assert batch.successful_count == 1
    assert batch.failed_count == 1
    assert batch.skipped_files[0].original_filename == "bad.txt"


def test_report_path_traversal_protection(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    report = reports_dir / "safe.html"
    report.write_text("<h1>safe</h1>", encoding="utf-8")

    assert resolve_report_path("safe.html", reports_dir=reports_dir) == report.resolve()
    with pytest.raises(ValueError):
        resolve_report_path("../secret.txt", reports_dir=reports_dir)
    with pytest.raises(ValueError):
        resolve_report_path("safe.json", reports_dir=reports_dir)


def test_batch_path_traversal_protection(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    batch_id = "batch_20260704_120000_abcd1234"
    metadata = reports_dir / "batches" / batch_id / "metadata.json"
    metadata.parent.mkdir(parents=True)
    metadata.write_text("{}", encoding="utf-8")

    assert resolve_batch_metadata_path(batch_id, reports_dir=reports_dir) == metadata.resolve()
    with pytest.raises(ValueError):
        resolve_batch_metadata_path("../bad", reports_dir=reports_dir)


def test_recent_reports_index_updates_single_and_batch(tmp_path: Path) -> None:
    index_path = tmp_path / "reports" / "index.json"
    update_recent_reports(
        {
            "type": "single",
            "original_filename": "sample.eml",
            "risk_level": "Critical",
            "risk_score": 100,
            "generated_at": "2026-07-04T00:00:00+00:00",
            "html_report_rel": "sample.html",
        },
        index_path=index_path,
    )
    update_recent_reports(
        {
            "type": "batch",
            "batch_id": "batch_20260704_120000_abcd1234",
            "generated_at": "2026-07-04T00:01:00+00:00",
            "successful_count": 2,
            "highest_risk_level": "Critical",
            "average_risk_score": 95,
        },
        index_path=index_path,
    )

    records = load_recent_reports(index_path)
    assert [record["type"] for record in records] == ["batch", "single"]


def test_analyze_uploaded_email_updates_recent_index(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    index_path = reports_dir / "index.json"

    result = analyze_uploaded_email(
        UploadedEmail("uploaded.eml", sample_bytes()),
        upload_dir=tmp_path / "uploads",
        reports_dir=reports_dir,
        index_path=index_path,
        enable_dns=False,
    )

    records = load_recent_reports(index_path)
    assert result.status == "Analyzed"
    assert records[0]["type"] == "single"
    assert records[0]["original_filename"] == "uploaded.eml"


def test_cli_generates_report(tmp_path: Path) -> None:
    from phishing_triage.cli import main

    output = tmp_path / "cli_report.html"
    exit_code = main(["samples/sample.eml", "--output", str(output), "--no-dns"])

    assert exit_code == 0
    assert output.exists()
