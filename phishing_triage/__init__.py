# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Local-development package shim for `python -m phishing_triage.web`."""

from __future__ import annotations

from pathlib import Path
import pkgutil


__path__ = pkgutil.extend_path(__path__, __name__)

SRC_PACKAGE = Path(__file__).resolve().parents[1] / "src" / "phishing_triage"
if SRC_PACKAGE.exists():
    __path__.append(str(SRC_PACKAGE))

__version__ = "0.1.0"
__author__ = "Abdullah Asiri"
__instagram__ = "@0nl"
__github__ = "nn8t"
