# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Metadata-only attachment risk classification."""

from __future__ import annotations

from pathlib import PurePath
import re

from .models import AttachmentMetadata, ParsedEmail
from .rules import CATEGORY_ATTACHMENT_RISK, SEVERITY_CRITICAL, SEVERITY_HIGH, Finding, make_finding

EXECUTABLE_OR_SCRIPT_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".pif",
    ".msi",
    ".ps1",
    ".jar",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".lnk",
    ".reg",
}
MACRO_CAPABLE_OFFICE_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}
RISKY_DOCUMENT_EXTENSIONS = {".doc", ".xls", ".ppt", ".rtf", ".iso", ".img", ".cab"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".tar.gz"}
DOCUMENT_LURE_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt"}

ATTACHMENT_CONTEXT_RE = re.compile(
    r"\b(invoice|payment|billing|overdue|account verification|bank|payroll|tax|shipment|delivery|customs|signed document|docusign|urgent review|security update)\b",
    re.IGNORECASE,
)

MIME_FAMILIES = {
    ".pdf": {"application/pdf"},
    ".doc": {"application/msword"},
    ".xls": {"application/vnd.ms-excel"},
    ".ppt": {"application/vnd.ms-powerpoint"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    ".xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    ".pptx": {"application/vnd.openxmlformats-officedocument.presentationml.presentation"},
    ".docm": {"application/vnd.ms-word.document.macroenabled.12", "application/vnd.ms-word.document.macroEnabled.12"},
    ".xlsm": {"application/vnd.ms-excel.sheet.macroenabled.12", "application/vnd.ms-excel.sheet.macroEnabled.12"},
    ".pptm": {"application/vnd.ms-powerpoint.presentation.macroenabled.12", "application/vnd.ms-powerpoint.presentation.macroEnabled.12"},
    ".zip": {"application/zip", "application/x-zip-compressed"},
    ".rar": {"application/vnd.rar", "application/x-rar-compressed"},
    ".7z": {"application/x-7z-compressed"},
    ".js": {"application/javascript", "text/javascript"},
    ".vbs": {"text/vbscript", "application/vbscript"},
    ".exe": {"application/vnd.microsoft.portable-executable", "application/x-msdownload"},
}


def classify_attachment(attachment: AttachmentMetadata) -> AttachmentMetadata:
    filename = attachment.filename or ""
    extensions = _extensions(filename)
    extension = extensions[-1] if extensions else ""
    attachment.extension = extension
    attachment.all_extensions = extensions
    attachment.is_executable_or_script = extension in EXECUTABLE_OR_SCRIPT_EXTENSIONS
    attachment.is_macro_capable_office = extension in MACRO_CAPABLE_OFFICE_EXTENSIONS
    attachment.is_risky_document = extension in RISKY_DOCUMENT_EXTENSIONS
    attachment.is_archive = extension in ARCHIVE_EXTENSIONS
    attachment.has_double_extension = len(extensions) >= 2 and extensions[-2] in DOCUMENT_LURE_EXTENSIONS
    attachment.mime_extension_mismatch = _mime_extension_mismatch(extension, attachment.content_type)

    reasons: list[str] = []
    if attachment.is_executable_or_script:
        reasons.append(f"Executable or script extension {extension}.")
    if attachment.has_double_extension:
        reasons.append("Double extension may disguise the true file type.")
    if attachment.is_macro_capable_office:
        reasons.append("Macro-capable Office extension.")
    if attachment.is_archive:
        reasons.append("Archive attachment.")
    if attachment.mime_extension_mismatch:
        reasons.append(f"Declared MIME type {attachment.content_type or 'unknown'} does not match extension {extension or 'unknown'}.")
    if attachment.is_risky_document:
        reasons.append(f"Potentially risky document or disk-image extension {extension}.")

    attachment.risk_reasons = reasons
    attachment.suspicious_extension = any(
        (
            attachment.is_executable_or_script,
            attachment.has_double_extension,
            attachment.is_macro_capable_office,
            attachment.is_risky_document,
            attachment.is_archive,
            attachment.mime_extension_mismatch,
        )
    )
    attachment.suspicious_reason = "; ".join(reasons)
    if attachment.is_executable_or_script:
        attachment.risk_category = "executable_or_script"
    elif attachment.has_double_extension:
        attachment.risk_category = "double_extension"
    elif attachment.is_macro_capable_office:
        attachment.risk_category = "macro_capable_office"
    elif attachment.is_archive:
        attachment.risk_category = "archive"
    elif attachment.mime_extension_mismatch:
        attachment.risk_category = "mime_extension_mismatch"
    elif attachment.is_risky_document:
        attachment.risk_category = "risky_document"
    else:
        attachment.risk_category = ""
    return attachment


def classify_attachments(attachments: list[AttachmentMetadata]) -> list[AttachmentMetadata]:
    return [classify_attachment(attachment) for attachment in attachments]


def has_attachment_lure_context(parsed_email: ParsedEmail) -> bool:
    sample = f"{parsed_email.subject}\n{parsed_email.text_body}\n{parsed_email.html_body}"
    return bool(ATTACHMENT_CONTEXT_RE.search(sample or ""))


def evaluate_attachment_findings(parsed_email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    suspicious_context = has_attachment_lure_context(parsed_email)
    for attachment in parsed_email.attachments:
        classify_attachment(attachment)
        filename = attachment.filename or "(unnamed)"
        extension = attachment.extension or "unknown"

        if attachment.is_executable_or_script:
            findings.append(
                make_finding(
                    "executable_or_script_attachment",
                    "Executable or script attachment",
                    CATEGORY_ATTACHMENT_RISK,
                    40,
                    f"Attachment {filename} has executable or script extension {extension}.",
                    optional_score_floor=85,
                    remediation_hint="Do not open executable or script attachments from email unless independently verified.",
                    severity_override=SEVERITY_CRITICAL,
                )
            )

        if attachment.has_double_extension:
            floor = 85 if attachment.is_executable_or_script else 80
            findings.append(
                make_finding(
                    "double_extension_attachment",
                    "Double extension attachment",
                    CATEGORY_ATTACHMENT_RISK,
                    35,
                    f"Attachment {filename} uses a double extension that may disguise the true file type.",
                    optional_score_floor=floor,
                    remediation_hint="Treat double-extension attachments as high risk.",
                    severity_override=SEVERITY_CRITICAL if attachment.is_executable_or_script else SEVERITY_HIGH,
                )
            )

        if attachment.is_macro_capable_office:
            findings.append(
                make_finding(
                    "macro_capable_office_attachment",
                    "Macro-capable Office attachment",
                    CATEGORY_ATTACHMENT_RISK,
                    30,
                    f"Attachment {filename} is macro-capable Office content.",
                    optional_score_floor=75,
                    remediation_hint="Disable macros and verify the sender through a trusted channel.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if attachment.is_archive and suspicious_context:
            findings.append(
                make_finding(
                    "suspicious_archive_attachment",
                    "Archive attachment in suspicious context",
                    CATEGORY_ATTACHMENT_RISK,
                    20,
                    f"Archive attachment {filename} appears in a suspicious invoice/payment/account/shipping context.",
                    optional_score_floor=70,
                    remediation_hint="Do not extract archives from suspicious emails.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if attachment.mime_extension_mismatch:
            findings.append(
                make_finding(
                    "attachment_mime_extension_mismatch",
                    "Attachment MIME/extension mismatch",
                    CATEGORY_ATTACHMENT_RISK,
                    20,
                    f"Attachment {filename} extension {extension} does not match declared MIME type {attachment.content_type or 'unknown'}.",
                    optional_score_floor=70 if suspicious_context else None,
                    remediation_hint="Verify the file type using trusted tools before opening.",
                    severity_override=SEVERITY_HIGH,
                )
            )
    return _dedupe_findings(findings)


def _extensions(filename: str) -> list[str]:
    suffixes = [suffix.lower() for suffix in PurePath(filename).suffixes]
    if len(suffixes) >= 2 and suffixes[-2:] == [".tar", ".gz"]:
        return [*suffixes[:-2], ".tar.gz"]
    return suffixes


def _mime_extension_mismatch(extension: str, content_type: str) -> bool:
    if not extension or not content_type:
        return False
    normalized_content_type = content_type.split(";", 1)[0].strip().lower()
    if normalized_content_type in {"application/octet-stream", "binary/octet-stream"}:
        return False
    expected = {value.lower() for value in MIME_FAMILIES.get(extension, set())}
    if not expected:
        return False
    return normalized_content_type not in expected


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    deduped: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.evidence_message)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped
