# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Reusable services for CLI, Web UI, report indexing, and batch analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import re
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import uuid4

from .analyzer import analyze_file
from .models import AnalysisResult
from .parser import EmailParseError
from .report import render_report, render_template_to_path

LOGGER = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
UPLOADS_DIR = PROJECT_ROOT / "uploads"
REPORTS_DIR = PROJECT_ROOT / "reports"
RECENT_INDEX_PATH = REPORTS_DIR / "index.json"

MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024
MAX_BATCH_FILES = 20
MAX_BATCH_TOTAL_BYTES = 50 * 1024 * 1024
RECENT_INDEX_LIMIT = 20

BATCH_ID_RE = re.compile(r"^batch_\d{8}_\d{6}_[a-f0-9]{8}$")
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


@dataclass
class UploadedEmail:
    original_filename: str
    content: bytes = b""
    source_path: Path | None = None

    @property
    def size_bytes(self) -> int:
        if self.content:
            return len(self.content)
        if self.source_path and self.source_path.exists():
            return self.source_path.stat().st_size
        return 0


@dataclass
class SkippedFile:
    original_filename: str
    reason: str

    def to_record(self) -> dict[str, str]:
        return {"original_filename": self.original_filename, "reason": self.reason}


@dataclass
class EmailAnalysisSummary:
    original_filename: str
    safe_filename: str = ""
    status: str = "Failed"
    error_message: str = ""
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    risk_score: int = 0
    risk_level: str = "Unknown"
    assessment_verdict: str = "Needs review"
    sender_domain: str = ""
    url_count: int = 0
    attachment_count: int = 0
    top_findings: list[dict[str, Any]] = field(default_factory=list)
    top_finding: str = "None"
    html_report_path: Path | None = None
    md_report_path: Path | None = None
    html_report_rel: str = ""
    md_report_rel: str = ""
    stored_email_path: Path | None = None
    analysis: AnalysisResult | None = None

    def to_record(self) -> dict[str, Any]:
        return {
            "type": "single",
            "original_filename": self.original_filename,
            "safe_filename": self.safe_filename,
            "status": self.status,
            "error_message": self.error_message,
            "generated_at": self.generated_at.isoformat(),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "assessment_verdict": self.assessment_verdict,
            "sender_domain": self.sender_domain,
            "url_count": self.url_count,
            "attachment_count": self.attachment_count,
            "top_findings": self.top_findings,
            "top_finding": self.top_finding,
            "html_report_rel": self.html_report_rel,
            "md_report_rel": self.md_report_rel,
        }


@dataclass
class BatchAnalysisResult:
    batch_id: str
    generated_at: datetime
    total_files: int
    results: list[EmailAnalysisSummary] = field(default_factory=list)
    skipped_files: list[SkippedFile] = field(default_factory=list)
    failed_files: list[SkippedFile] = field(default_factory=list)
    batch_dir: Path | None = None
    batch_html_summary_path: Path | None = None
    batch_md_summary_path: Path | None = None
    batch_html_summary_rel: str = ""
    batch_md_summary_rel: str = ""

    @property
    def successful_count(self) -> int:
        return sum(1 for result in self.results if result.status == "Analyzed")

    @property
    def failed_count(self) -> int:
        return len(self.skipped_files) + len(self.failed_files) + sum(1 for result in self.results if result.status != "Analyzed")

    @property
    def critical_count(self) -> int:
        return self._risk_count("Critical")

    @property
    def high_count(self) -> int:
        return self._risk_count("High")

    @property
    def medium_count(self) -> int:
        return self._risk_count("Medium")

    @property
    def low_count(self) -> int:
        return self._risk_count("Low")

    @property
    def average_risk_score(self) -> float:
        analyzed = [result.risk_score for result in self.results if result.status == "Analyzed"]
        if not analyzed:
            return 0.0
        return round(sum(analyzed) / len(analyzed), 1)

    @property
    def highest_risk_result(self) -> EmailAnalysisSummary | None:
        analyzed = [result for result in self.results if result.status == "Analyzed"]
        if not analyzed:
            return None
        return max(analyzed, key=lambda result: result.risk_score)

    @property
    def highest_risk_level(self) -> str:
        highest = self.highest_risk_result
        return highest.risk_level if highest else "Unknown"

    def _risk_count(self, level: str) -> int:
        return sum(1 for result in self.results if result.status == "Analyzed" and result.risk_level == level)

    def to_record(self) -> dict[str, Any]:
        highest = self.highest_risk_result
        return {
            "type": "batch",
            "batch_id": self.batch_id,
            "generated_at": self.generated_at.isoformat(),
            "total_files": self.total_files,
            "successful_count": self.successful_count,
            "failed_count": self.failed_count,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "average_risk_score": self.average_risk_score,
            "highest_risk_level": self.highest_risk_level,
            "highest_risk_email": highest.original_filename if highest else "",
            "batch_html_summary_rel": self.batch_html_summary_rel,
            "batch_md_summary_rel": self.batch_md_summary_rel,
            "results": [result.to_record() for result in self.results],
            "skipped_files": [item.to_record() for item in self.skipped_files],
            "failed_files": [item.to_record() for item in self.failed_files],
        }


def sanitize_filename(filename: str, max_length: int = 120) -> str:
    """Return a readable filename safe for local storage."""
    raw_name = (filename or "").replace("\\", "/").split("/")[-1].strip()
    if not raw_name:
        raw_name = "email.eml"
    if raw_name.lower().endswith(".eml"):
        stem = raw_name[:-4]
        suffix = ".eml"
    else:
        stem = Path(raw_name).stem
        suffix = Path(raw_name).suffix.lower()
    safe_stem = SAFE_FILENAME_RE.sub("_", stem)
    safe_stem = re.sub(r"\s+", "_", safe_stem).strip(" ._")
    if not safe_stem:
        safe_stem = "email"
    safe_suffix = ".eml" if suffix == ".eml" else suffix[:10]
    available = max(1, max_length - len(safe_suffix))
    return f"{safe_stem[:available]}{safe_suffix}"


def validate_uploaded_email(uploaded: UploadedEmail, max_size: int = MAX_UPLOAD_SIZE_BYTES) -> str | None:
    filename = uploaded.original_filename or ""
    if Path(filename.replace("\\", "/")).suffix.lower() != ".eml":
        return "Only .eml files are supported."
    if uploaded.size_bytes == 0:
        return "File is empty."
    if uploaded.size_bytes > max_size:
        return f"File is larger than {format_bytes(max_size)}."
    return None


def validate_upload_batch(
    uploaded_files: list[UploadedEmail],
    max_files: int = MAX_BATCH_FILES,
    max_total_size: int = MAX_BATCH_TOTAL_BYTES,
) -> None:
    if not uploaded_files:
        raise ValueError("No files were uploaded.")
    if len(uploaded_files) > max_files:
        raise ValueError(f"Too many files selected. Upload up to {max_files} files at once.")
    total_size = sum(uploaded.size_bytes for uploaded in uploaded_files)
    if total_size > max_total_size:
        raise ValueError(f"Total upload size is larger than {format_bytes(max_total_size)}.")


def save_uploaded_email(uploaded: UploadedEmail, upload_dir: Path = UPLOADS_DIR, timestamp: str | None = None) -> Path:
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(uploaded.original_filename)
    timestamp = timestamp or timestamp_for_filename()
    output_path = upload_dir / f"{timestamp}_{uuid4().hex[:8]}_{safe_name}"
    content = uploaded.content
    if not content and uploaded.source_path:
        content = uploaded.source_path.read_bytes()
    output_path.write_bytes(content)
    return output_path


def analyze_email_file(
    input_path: Path,
    html_output: Path | None = None,
    md_output: Path | None = None,
    original_filename: str | None = None,
    enable_dns: bool = True,
    mask_pii: bool = True,
    update_recent: bool = False,
    index_path: Path = RECENT_INDEX_PATH,
    reports_dir: Path = REPORTS_DIR,
) -> EmailAnalysisSummary:
    """Analyze one file and optionally generate HTML and Markdown reports."""
    original_filename = original_filename or input_path.name
    safe_filename = sanitize_filename(original_filename)
    summary = EmailAnalysisSummary(
        original_filename=original_filename,
        safe_filename=safe_filename,
        stored_email_path=input_path,
    )

    try:
        analysis = analyze_file(input_path, enable_dns=enable_dns)
        if html_output:
            render_report(analysis, html_output, mask_pii=mask_pii)
            summary.html_report_path = html_output
            summary.html_report_rel = report_relative_path(html_output, reports_dir)
        if md_output:
            render_report(analysis, md_output, mask_pii=mask_pii)
            summary.md_report_path = md_output
            summary.md_report_rel = report_relative_path(md_output, reports_dir)

        summary.status = "Analyzed"
        summary.analysis = analysis
        summary.risk_score = analysis.risk.score
        summary.risk_level = analysis.risk.level
        summary.assessment_verdict = analysis.risk.assessment_verdict
        summary.sender_domain = analysis.parsed_email.from_domain or "Unknown"
        summary.url_count = len(analysis.url_indicators)
        summary.attachment_count = len(analysis.parsed_email.attachments)
        summary.top_findings = top_findings_for_summary(analysis)
        summary.top_finding = summary.top_findings[0]["description"] if summary.top_findings else "None"
    except Exception as exc:
        LOGGER.exception("Failed to analyze %s", original_filename)
        summary.status = "Failed"
        summary.error_message = friendly_error(exc)

    if update_recent and summary.status == "Analyzed":
        update_recent_reports(summary.to_record(), index_path=index_path)
    return summary


def analyze_uploaded_email(
    uploaded: UploadedEmail,
    upload_dir: Path = UPLOADS_DIR,
    reports_dir: Path = REPORTS_DIR,
    index_path: Path = RECENT_INDEX_PATH,
    enable_dns: bool = True,
    mask_pii: bool = True,
    update_recent: bool = True,
) -> EmailAnalysisSummary:
    reason = validate_uploaded_email(uploaded)
    if reason:
        return EmailAnalysisSummary(
            original_filename=uploaded.original_filename,
            safe_filename=sanitize_filename(uploaded.original_filename),
            status="Failed",
            error_message=reason,
        )

    timestamp = timestamp_for_filename()
    stored_path = save_uploaded_email(uploaded, upload_dir=upload_dir, timestamp=timestamp)
    safe_stem = Path(sanitize_filename(uploaded.original_filename)).stem
    unique = uuid4().hex[:8]
    html_output = reports_dir / f"{timestamp}_{safe_stem}_{unique}_report.html"
    md_output = reports_dir / f"{timestamp}_{safe_stem}_{unique}_report.md"
    return analyze_email_file(
        stored_path,
        html_output=html_output,
        md_output=md_output,
        original_filename=uploaded.original_filename,
        enable_dns=enable_dns,
        mask_pii=mask_pii,
        update_recent=update_recent,
        index_path=index_path,
        reports_dir=reports_dir,
    )


def analyze_email_batch(
    uploaded_files: list[UploadedEmail],
    upload_dir: Path = UPLOADS_DIR,
    reports_dir: Path = REPORTS_DIR,
    index_path: Path = RECENT_INDEX_PATH,
    skipped_files: list[SkippedFile] | None = None,
    enable_dns: bool = True,
    mask_pii: bool = True,
    update_recent: bool = True,
) -> BatchAnalysisResult:
    validate_upload_batch(uploaded_files)
    generated_at = datetime.now(timezone.utc)
    batch_id = f"batch_{generated_at.strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:8]}"
    batch_dir = reports_dir / "batches" / batch_id
    batch_dir.mkdir(parents=True, exist_ok=True)
    upload_dir.mkdir(parents=True, exist_ok=True)

    batch = BatchAnalysisResult(
        batch_id=batch_id,
        generated_at=generated_at,
        total_files=len(uploaded_files) + len(skipped_files or []),
        skipped_files=list(skipped_files or []),
        batch_dir=batch_dir,
    )

    for index, uploaded in enumerate(uploaded_files, start=1):
        reason = validate_uploaded_email(uploaded)
        if reason:
            batch.skipped_files.append(SkippedFile(uploaded.original_filename, reason))
            continue

        try:
            stored_path = save_uploaded_email(uploaded, upload_dir=upload_dir, timestamp=generated_at.strftime("%Y%m%d_%H%M%S"))
            safe_stem = Path(sanitize_filename(uploaded.original_filename)).stem
            report_base = f"email-{index:03d}_{safe_stem}_report"
            summary = analyze_email_file(
                stored_path,
                html_output=batch_dir / f"{report_base}.html",
                md_output=batch_dir / f"{report_base}.md",
                original_filename=uploaded.original_filename,
                enable_dns=enable_dns,
                mask_pii=mask_pii,
                update_recent=False,
                reports_dir=reports_dir,
            )
            if summary.status != "Analyzed":
                batch.failed_files.append(SkippedFile(uploaded.original_filename, summary.error_message or "Analysis failed."))
            batch.results.append(summary)
        except Exception as exc:
            LOGGER.exception("Batch analysis failed for %s", uploaded.original_filename)
            batch.failed_files.append(SkippedFile(uploaded.original_filename, friendly_error(exc)))

    render_batch_summary(batch, reports_dir=reports_dir, mask_pii=mask_pii)
    write_batch_metadata(batch)
    if update_recent:
        update_recent_reports(batch.to_record(), index_path=index_path)
    return batch


def render_batch_summary(batch: BatchAnalysisResult, reports_dir: Path = REPORTS_DIR, mask_pii: bool = True) -> None:
    if not batch.batch_dir:
        raise ValueError("Batch directory is not configured.")
    html_path = batch.batch_dir / "batch-summary.html"
    md_path = batch.batch_dir / "batch-summary.md"
    render_template_to_path("batch_summary.html.j2", html_path, batch=batch, mask_pii=mask_pii)
    render_template_to_path("batch_summary.md.j2", md_path, batch=batch, mask_pii=mask_pii)
    batch.batch_html_summary_path = html_path
    batch.batch_md_summary_path = md_path
    batch.batch_html_summary_rel = report_relative_path(html_path, reports_dir)
    batch.batch_md_summary_rel = report_relative_path(md_path, reports_dir)


def write_batch_metadata(batch: BatchAnalysisResult) -> Path:
    if not batch.batch_dir:
        raise ValueError("Batch directory is not configured.")
    metadata_path = batch.batch_dir / "metadata.json"
    metadata_path.write_text(json.dumps(batch.to_record(), indent=2), encoding="utf-8")
    return metadata_path


def load_recent_reports(index_path: Path = RECENT_INDEX_PATH) -> list[dict[str, Any]]:
    if not index_path.exists():
        return []
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        LOGGER.warning("Recent reports index is missing or corrupted; starting with an empty index.")
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def update_recent_reports(record: dict[str, Any], index_path: Path = RECENT_INDEX_PATH) -> None:
    index_path.parent.mkdir(parents=True, exist_ok=True)
    records = load_recent_reports(index_path)
    key = recent_record_key(record)
    records = [item for item in records if recent_record_key(item) != key]
    records.insert(0, record)
    records = records[:RECENT_INDEX_LIMIT]
    index_path.write_text(json.dumps(records, indent=2), encoding="utf-8")


def recent_record_key(record: dict[str, Any]) -> str:
    if record.get("type") == "batch":
        return f"batch:{record.get('batch_id', '')}"
    return f"single:{record.get('html_report_rel', '')}:{record.get('original_filename', '')}"


def resolve_report_path(relative_path: str, reports_dir: Path = REPORTS_DIR) -> Path:
    root = reports_dir.resolve()
    normalized = (relative_path or "").replace("\\", "/").strip("/")
    requested = PurePosixPath(normalized)
    if not normalized or requested.is_absolute() or any(part in {"", ".", ".."} for part in requested.parts):
        raise ValueError("Unsafe report path.")
    resolved = (root / Path(*requested.parts)).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("Unsafe report path.") from exc
    if resolved.suffix.lower() not in {".html", ".md", ".markdown"}:
        raise ValueError("Unsupported report file type.")
    if not resolved.is_file():
        raise FileNotFoundError("Report file was not found.")
    return resolved


def resolve_batch_metadata_path(batch_id: str, reports_dir: Path = REPORTS_DIR) -> Path:
    if not BATCH_ID_RE.fullmatch(batch_id or ""):
        raise ValueError("Unsafe batch ID.")
    metadata_path = (reports_dir / "batches" / batch_id / "metadata.json").resolve()
    root = reports_dir.resolve()
    try:
        metadata_path.relative_to(root)
    except ValueError as exc:
        raise ValueError("Unsafe batch path.") from exc
    if not metadata_path.is_file():
        raise FileNotFoundError("Batch metadata was not found.")
    return metadata_path


def load_batch_metadata(batch_id: str, reports_dir: Path = REPORTS_DIR) -> dict[str, Any]:
    metadata_path = resolve_batch_metadata_path(batch_id, reports_dir=reports_dir)
    return json.loads(metadata_path.read_text(encoding="utf-8"))


def report_relative_path(path: Path, reports_dir: Path = REPORTS_DIR) -> str:
    try:
        return path.resolve().relative_to(reports_dir.resolve()).as_posix()
    except ValueError:
        return path.name


def top_findings_for_summary(analysis: AnalysisResult, limit: int = 5) -> list[dict[str, Any]]:
    ranked = sorted(enumerate(analysis.risk.factors), key=lambda item: (-item[1].points, item[0]))
    return [
        {
            "description": factor.description,
            "points": factor.points,
            "evidence": factor.evidence,
            "category": factor.category,
        }
        for _, factor in ranked[:limit]
    ]


def timestamp_for_filename(value: datetime | None = None) -> str:
    return (value or datetime.now(timezone.utc)).strftime("%Y%m%d_%H%M%S")


def friendly_error(exc: Exception) -> str:
    if isinstance(exc, EmailParseError):
        return str(exc)
    if isinstance(exc, FileNotFoundError):
        return str(exc) or "Required file was not found."
    if isinstance(exc, ValueError):
        return str(exc)
    return "Analysis failed. Check the application logs for technical details."


def format_bytes(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    if size >= 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size} bytes"
