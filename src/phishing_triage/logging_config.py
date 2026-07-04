"""Logging configuration for command-line runs."""

from __future__ import annotations

import logging


def configure_logging(verbose: bool = False) -> None:
    """Configure a concise log format for CLI diagnostics."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(levelname)s %(name)s: %(message)s",
    )
