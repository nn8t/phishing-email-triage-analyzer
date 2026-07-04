# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Local FastAPI Web UI for phishing email triage."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates

from .logging_config import configure_logging
from .report import configure_jinja_environment
from .service import (
    MAX_BATCH_FILES,
    MAX_BATCH_TOTAL_BYTES,
    MAX_UPLOAD_SIZE_BYTES,
    SkippedFile,
    UploadedEmail,
    analyze_email_batch,
    analyze_uploaded_email,
    format_bytes,
    load_batch_metadata,
    load_recent_reports,
    resolve_report_path,
    validate_upload_batch,
    validate_uploaded_email,
)

LOGGER = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
configure_jinja_environment(templates.env)

app = FastAPI(title="Phishing Email Triage Analyzer", version="0.1.0")


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "web_index.html.j2",
        {
            "request": request,
            "recent_reports": load_recent_reports()[:5],
            "limits": upload_limits_context(),
        },
    )


@app.post("/analyze", response_class=HTMLResponse)
async def analyze_upload(
    request: Request,
    files: list[UploadFile] = File(default=[]),
    mask_pii: str | None = Form(default=None),
) -> HTMLResponse:
    if not files:
        return error_response(request, "No file uploaded.", "Choose one or more `.eml` files and try again.", status_code=400)
    mask_pii_enabled = mask_pii is not None

    uploaded_files: list[UploadedEmail] = []
    for upload in files:
        content = await upload.read()
        uploaded_files.append(UploadedEmail(original_filename=upload.filename or "uploaded.eml", content=content))

    try:
        validate_upload_batch(uploaded_files)
    except ValueError as exc:
        return error_response(request, "Upload rejected.", str(exc), status_code=400)

    valid_files: list[UploadedEmail] = []
    skipped_files: list[SkippedFile] = []
    for uploaded in uploaded_files:
        reason = validate_uploaded_email(uploaded)
        if reason:
            skipped_files.append(SkippedFile(uploaded.original_filename, reason))
        else:
            valid_files.append(uploaded)

    if not valid_files:
        return error_response(
            request,
            "No valid `.eml` files were uploaded.",
            "Review the skipped files below and upload at least one valid email sample.",
            skipped_files=skipped_files,
            status_code=400,
        )

    try:
        if len(uploaded_files) == 1 and len(valid_files) == 1 and not skipped_files:
            result = analyze_uploaded_email(valid_files[0], mask_pii=mask_pii_enabled)
            if result.status != "Analyzed":
                return error_response(request, "Analysis failed.", result.error_message, status_code=422)
            return templates.TemplateResponse(
                request,
                "web_single_result.html.j2",
                {"request": request, "result": result, "mask_pii": mask_pii_enabled},
            )

        batch = analyze_email_batch(valid_files, skipped_files=skipped_files, mask_pii=mask_pii_enabled)
        return templates.TemplateResponse(request, "web_batch_result.html.j2", {"request": request, "batch": batch, "mask_pii": mask_pii_enabled})
    except Exception as exc:
        LOGGER.exception("Web analysis failed")
        return error_response(request, "Analysis failed.", "The uploaded files could not be analyzed. Check the application logs for details.", status_code=500)


@app.get("/reports/{filename:path}")
async def open_report(filename: str) -> FileResponse:
    path = resolve_report_path(filename)
    media_type = "text/html" if path.suffix.lower() == ".html" else "text/markdown"
    return FileResponse(
        path,
        media_type=media_type,
        headers={"Content-Disposition": f'inline; filename="{path.name}"'},
    )


@app.get("/download/{filename:path}")
async def download_report(filename: str) -> FileResponse:
    path = resolve_report_path(filename)
    media_type = "text/html" if path.suffix.lower() == ".html" else "text/markdown"
    return FileResponse(path, media_type=media_type, filename=path.name)


@app.get("/batch/{batch_id}", response_class=HTMLResponse)
async def show_batch(request: Request, batch_id: str) -> HTMLResponse:
    try:
        batch = load_batch_metadata(batch_id)
    except Exception:
        return error_response(request, "Batch not found.", "The requested batch summary is unavailable.", status_code=404)
    return templates.TemplateResponse(request, "web_batch_result.html.j2", {"request": request, "batch": batch, "mask_pii": True})


def error_response(
    request: Request,
    title: str,
    message: str,
    skipped_files: list[SkippedFile] | None = None,
    status_code: int = 400,
) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "web_error.html.j2",
        {
            "request": request,
            "title": title,
            "message": message,
            "skipped_files": skipped_files or [],
            "recent_reports": load_recent_reports()[:5],
            "limits": upload_limits_context(),
        },
        status_code=status_code,
    )


def upload_limits_context() -> dict[str, str | int]:
    return {
        "max_files": MAX_BATCH_FILES,
        "max_file_size": format_bytes(MAX_UPLOAD_SIZE_BYTES),
        "max_total_size": format_bytes(MAX_BATCH_TOTAL_BYTES),
    }


def main() -> None:
    configure_logging()
    import uvicorn

    uvicorn.run("phishing_triage.web:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
