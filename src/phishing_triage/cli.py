# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""CLI orchestration for the phishing triage workflow."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from .analyzer import analyze_file
from .logging_config import configure_logging
from .parser import EmailParseError
from .service import analyze_email_file

LOGGER = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="analyze_email.py",
        description="Analyze a suspicious .eml file and generate a phishing triage report.",
    )
    parser.add_argument("email_file", help="Path to the .eml file to analyze.")
    parser.add_argument("--output", "-o", required=True, help="Output report path ending in .html or .md.")
    parser.add_argument("--no-dns", action="store_true", help="Skip SPF/DKIM/DMARC DNS TXT lookups.")
    parser.add_argument("--mask-pii", dest="mask_pii", action="store_true", default=True, help="Mask personal email addresses in reports.")
    parser.add_argument("--no-mask-pii", dest="mask_pii", action="store_false", help="Show raw email addresses in reports.")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose)

    try:
        output_path = Path(args.output)
        suffix = output_path.suffix.lower()
        html_output = output_path if suffix == ".html" else None
        md_output = output_path if suffix in {".md", ".markdown"} else None
        if not html_output and not md_output:
            raise ValueError("Unsupported report format. Use .html or .md.")
        analyze_email_file(
            Path(args.email_file),
            html_output=html_output,
            md_output=md_output,
            original_filename=Path(args.email_file).name,
            enable_dns=not args.no_dns,
            mask_pii=args.mask_pii,
            update_recent=False,
        )
        report_path = output_path
    except EmailParseError as exc:
        LOGGER.error("%s", exc)
        return 2
    except ValueError as exc:
        LOGGER.error("%s", exc)
        return 2
    except Exception as exc:
        LOGGER.exception("Analysis failed: %s", exc)
        return 1

    LOGGER.info("Report written to %s", report_path)
    print(f"Report written to {report_path}")
    return 0
