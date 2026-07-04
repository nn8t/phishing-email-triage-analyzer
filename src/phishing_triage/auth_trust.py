# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Authentication trust-boundary rules.

This module decides how much to trust SPF/DKIM/DMARC evidence and how sender
alignment mismatches should be treated once that trust is factored in - for
example, relaxing a Return-Path mismatch when it points at known ESP
infrastructure and authentication otherwise passes.

Authentication-Results is self-reported: any mail server (including the
attacker's own) can write `Authentication-Results: mx.fake.com; spf=pass` into
a message. A saved `.eml` file can contain such a forged header, so this
module only treats SPF/DKIM/DMARC results as evidence when they come from a
header whose authserv-id matches a known, trusted receiving provider.
"""

from __future__ import annotations

from .models import AlignmentSummary, AuthenticationSummary, AuthenticationTrustSummary, AuthResultHeader
from .rules import CATEGORY_AUTH_TRUST_BOUNDARY, CATEGORY_AUTHENTICATION, CATEGORY_SENDER_INFRASTRUCTURE, Finding, make_finding

# Exact-match only. Suffix matching is intentionally not implemented: an
# attacker forging a header controls the entire authserv-id string, so
# "anything.trusted-domain.com" is exactly as fake as "mx.fake.com" - allowing
# suffix matches would not add real safety, only room for a matching bug.
TRUSTED_AUTHSERV_IDS = frozenset(
    {
        "protection.outlook.com",
        "mx.microsoft.com",
        "mail.protonmail.ch",
        "mx.google.com",
        "google.com",
    }
)


def normalize_authserv_id(authserv_id: str) -> str:
    return " ".join((authserv_id or "").split()).strip().lower().rstrip(".")


def is_trusted_authserv_id(authserv_id: str) -> bool:
    return normalize_authserv_id(authserv_id) in TRUSTED_AUTHSERV_IDS


def classify_authentication_results(headers: list[AuthResultHeader]) -> AuthenticationTrustSummary:
    """Classify each parsed header as trusted/untrusted/unknown and select evidence.

    Only the first trusted header (nearest the receiving boundary - i.e. the
    first Authentication-Results header in the message, since each hop
    prepends its own) is used as the source of SPF/DKIM/DMARC evidence.
    Untrusted and unknown headers are recorded for the report but never
    contribute to `spf_result`/`dkim_result`/`dmarc_result`.
    """
    summary = AuthenticationTrustSummary()

    for header in headers:
        if header.parse_error or not header.authserv_id:
            header.trust = "unknown"
            summary.unknown_headers.append(header)
        elif is_trusted_authserv_id(header.authserv_id):
            header.trust = "trusted"
            summary.trusted_headers.append(header)
        else:
            header.trust = "untrusted"
            summary.untrusted_headers.append(header)

    summary.ignored_headers = summary.untrusted_headers + summary.unknown_headers

    if summary.trusted_headers:
        selected = summary.trusted_headers[0]
        summary.selected_trusted_header = selected
        summary.selected_trusted_authserv_id = selected.authserv_id
        summary.spf_result = selected.spf_result
        summary.dkim_result = selected.dkim_result
        summary.dmarc_result = selected.dmarc_result
        summary.authentication_source = "trusted"
        summary.is_trusted = True
        summary.is_inconclusive = False
        summary.notes.append(f"Using Authentication-Results from trusted authserv-id {selected.authserv_id}.")
    elif summary.untrusted_headers:
        summary.authentication_source = "untrusted"
        summary.notes.append(
            f"{len(summary.untrusted_headers)} untrusted Authentication-Results header(s) observed and ignored for trust decisions."
        )
    elif summary.unknown_headers:
        summary.authentication_source = "unknown"
        summary.notes.append("Authentication-Results header(s) present but could not be classified safely.")
    else:
        summary.notes.append("No Authentication-Results header was present.")

    return summary


def evaluate_trust_boundary_findings(trust: AuthenticationTrustSummary, suspicious_context: bool) -> list[Finding]:
    """Evaluate findings about how much the Authentication-Results evidence can be trusted."""
    findings: list[Finding] = []

    if trust.is_trusted and trust.selected_trusted_header:
        findings.append(
            make_finding(
                "trusted_authentication_results_used",
                "Trusted Authentication-Results used",
                CATEGORY_AUTHENTICATION,
                0,
                f"Trusted Authentication-Results header from {trust.selected_trusted_header.authserv_id} was used for SPF/DKIM/DMARC evidence.",
                remediation_hint="Review aligned authentication together with content, URL, and brand indicators.",
            )
        )

    if trust.untrusted_headers:
        findings.append(
            make_finding(
                "untrusted_authentication_results_ignored",
                "Untrusted Authentication-Results ignored",
                CATEGORY_AUTH_TRUST_BOUNDARY,
                10 if suspicious_context else 0,
                "Untrusted Authentication-Results header observed. It was not used as a trust signal.",
                optional_score_floor=70 if suspicious_context else None,
                remediation_hint="Only trust Authentication-Results added by a configured trusted receiving provider.",
                severity_override="High" if suspicious_context else "Medium",
            )
        )

    if not trust.is_trusted:
        findings.append(
            make_finding(
                "no_trusted_authentication_results",
                "No trusted Authentication-Results available",
                CATEGORY_AUTH_TRUST_BOUNDARY,
                0,
                "No trusted receiving-provider Authentication-Results header was found; authentication status is inconclusive.",
                remediation_hint="Review raw headers from the actual receiving mail gateway before treating SPF/DKIM/DMARC as trusted.",
                severity_override="Medium" if suspicious_context else "Low",
            )
        )

    return findings


def authentication_passes(authentication: AuthenticationSummary) -> bool:
    return all(finding.result.lower() == "pass" for finding in authentication.findings())


def has_auth_failure(authentication: AuthenticationSummary) -> bool:
    return any(finding.result.lower() in {"fail", "softfail", "permerror"} for finding in authentication.findings())


def evaluate_authentication_findings(authentication: AuthenticationSummary, suspicious_context: bool) -> list[Finding]:
    """Evaluate SPF/DKIM/DMARC rules and return any resulting findings."""
    findings: list[Finding] = []
    auth_passes = authentication_passes(authentication)

    dmarc_result = authentication.dmarc.result.lower()
    dmarc_policy = str(authentication.dmarc.properties.get("policy", "")).lower()
    if dmarc_result == "fail":
        findings.append(
            make_finding(
                "auth.dmarc_fail",
                "DMARC failed",
                CATEGORY_AUTHENTICATION,
                20,
                "Authentication-Results reported dmarc=fail.",
            )
        )
    elif suspicious_context and not auth_passes and dmarc_policy not in {"quarantine", "reject"}:
        findings.append(
            make_finding(
                "auth.dmarc_missing_strict_policy",
                "Strict DMARC policy missing on suspicious message",
                CATEGORY_AUTHENTICATION,
                20,
                f"Observed DMARC policy is {dmarc_policy or 'unknown'}.",
            )
        )

    if dmarc_result == "bestguesspass":
        # bestguesspass is the receiving provider's own guess at alignment when
        # no DMARC record exists - it is weaker than a real dmarc=pass and must
        # never be treated as one (see authentication_passes/collect_trust_signals,
        # which already only match the literal string "pass").
        findings.append(
            make_finding(
                "dmarc_bestguesspass_weak",
                "DMARC bestguesspass is weak inferred alignment",
                CATEGORY_AUTHENTICATION,
                10 if suspicious_context else 0,
                "DMARC result is bestguesspass, which is provider-inferred and was not treated as a full DMARC pass.",
                remediation_hint="Review full SPF/DKIM/DMARC alignment before considering the sender authenticated.",
                severity_override="Medium" if suspicious_context else "Low",
            )
        )

    dkim_result = authentication.dkim.result.lower()
    if dkim_result in {"missing", "none", "fail", "permerror"}:
        findings.append(
            make_finding(
                "auth.dkim_missing_or_failed",
                "DKIM missing or failed",
                CATEGORY_AUTHENTICATION,
                15,
                f"DKIM result is {authentication.dkim.result}.",
            )
        )

    spf_result = authentication.spf.result.lower()
    if spf_result in {"fail", "softfail", "permerror"}:
        findings.append(
            make_finding(
                "auth.spf_failed_or_suspicious",
                "SPF failed or suspicious",
                CATEGORY_AUTHENTICATION,
                15,
                f"SPF result is {authentication.spf.result}.",
            )
        )

    return findings


def evaluate_alignment_findings(
    alignment: AlignmentSummary,
    auth_failure: bool,
    strong_url_indicators: bool,
    known_esp_saas_return_path: bool,
    suspicious_context: bool,
) -> list[Finding]:
    """Evaluate sender-alignment rules.

    A known ESP/SaaS Return-Path can explain a mismatch (see `esp.py`), but
    only when nothing else about the message already looks suspicious - known
    infrastructure must not silently absorb a mismatch penalty on a message
    that also has strong phishing indicators.
    """
    findings: list[Finding] = []

    if alignment.reply_to_mismatch:
        findings.append(
            make_finding(
                "alignment.reply_to_mismatch",
                "From and Reply-To domain mismatch",
                CATEGORY_SENDER_INFRASTRUCTURE,
                15,
                f"{alignment.from_domain} != {alignment.reply_to_domain}",
            )
        )

    if alignment.return_path_mismatch:
        explained_by_esp = known_esp_saas_return_path and not suspicious_context
        if not explained_by_esp:
            points = 15 if auth_failure or strong_url_indicators else 10
            findings.append(
                make_finding(
                    "alignment.return_path_mismatch",
                    "From and Return-Path domain mismatch",
                    CATEGORY_SENDER_INFRASTRUCTURE,
                    points,
                    f"{alignment.from_domain} != {alignment.return_path_domain}",
                )
            )

    return findings
