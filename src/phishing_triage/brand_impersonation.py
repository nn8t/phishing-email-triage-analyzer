# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Offline brand registry, brand-signal extraction, and lookalike helpers."""

from __future__ import annotations

import re
import unicodedata

from .domains import get_registered_domain, normalize_domain
from .models import BrandSignal, ParsedEmail, URLIndicator
from .rules import CATEGORY_BRAND_IMPERSONATION, SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_INFO, Finding, make_finding


BRAND_REGISTRY: dict[str, tuple[str, ...]] = {
    "Trust Wallet": ("trustwallet.com",),
    "MetaMask": ("metamask.io",),
    "Binance": ("binance.com",),
    "Coinbase": ("coinbase.com",),
    "Ledger": ("ledger.com",),
    "Phantom": ("phantom.app",),
    "PayPal": ("paypal.com",),
    "Microsoft": ("microsoft.com", "outlook.com", "office.com", "live.com"),
    "Apple": ("apple.com", "icloud.com"),
    "Google": ("google.com", "gmail.com"),
    "Netflix": ("netflix.com",),
    "DHL": ("dhl.com",),
    "Aramex": ("aramex.com",),
    "Bradesco": ("bradesco.com.br",),
    "Livelo": ("livelo.com.br",),
    "STC": ("stc.com.sa",),
    "Al Rajhi": ("alrajhibank.com.sa",),
    "Absher": ("absher.sa",),
}

BRAND_ALIASES: dict[str, tuple[str, ...]] = {
    "Trust Wallet": ("trust wallet", "trustwallet"),
    "MetaMask": ("metamask", "meta mask"),
    "Binance": ("binance",),
    "Coinbase": ("coinbase",),
    "Ledger": ("ledger",),
    "Phantom": ("phantom",),
    "PayPal": ("paypal", "pay pal"),
    "Microsoft": ("microsoft", "office 365", "outlook", "office"),
    "Apple": ("apple", "icloud"),
    "Google": ("google", "gmail"),
    "Netflix": ("netflix",),
    "DHL": ("dhl",),
    "Aramex": ("aramex",),
    "Bradesco": ("bradesco",),
    "Livelo": ("livelo",),
    "STC": ("stc",),
    "Al Rajhi": ("al rajhi", "alrajhi"),
    "Absher": ("absher",),
}

SUSPICIOUS_BRAND_AFFIXES = {
    "account",
    "billing",
    "connect",
    "login",
    "secure",
    "security",
    "support",
    "update",
    "verify",
    "wallet",
}

HOMOGLYPH_TRANSLATION = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ӏ": "l",
        "Α": "a",
        "А": "a",
        "Е": "e",
        "О": "o",
        "Р": "p",
        "С": "c",
        "Х": "x",
        "ο": "o",
        "α": "a",
        "ρ": "p",
        "с": "c",
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "7": "t",
    }
)


def _brand_pattern(alias: str) -> re.Pattern[str]:
    words = [re.escape(part) for part in alias.split()]
    if len(words) > 1:
        body = r"\s*".join(words)
    else:
        body = words[0]
    return re.compile(rf"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])", re.IGNORECASE)


BRAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (brand, _brand_pattern(alias))
    for brand, aliases in BRAND_ALIASES.items()
    for alias in aliases
)


def expected_domains_for_brand(brand_name: str) -> list[str]:
    return list(BRAND_REGISTRY.get(brand_name, ()))


def mentions_known_brand(text: str) -> bool:
    return bool(detect_brand_mentions(text))


def detect_brand_mentions(text: str | None, source: str = "") -> list[tuple[str, str, str]]:
    if not text:
        return []
    matches: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for brand_name, pattern in BRAND_PATTERNS:
        match = pattern.search(text)
        if match and brand_name not in seen:
            matches.append((brand_name, match.group(0), source))
            seen.add(brand_name)
    return matches


def detect_brand_signals(parsed_email: ParsedEmail, urls: list[URLIndicator]) -> list[BrandSignal]:
    mentions: dict[str, BrandSignal] = {}
    link_domains = _unique([indicator.registered_domain or indicator.domain for indicator in urls if indicator.registered_domain or indicator.domain])

    def add_mentions(text: str, source: str) -> None:
        for brand_name, matched_text, matched_source in detect_brand_mentions(text, source):
            signal = mentions.get(brand_name)
            if not signal:
                signal = BrandSignal(
                    brand_name=brand_name,
                    matched_text=matched_text,
                    matched_source=matched_source,
                    expected_domains=expected_domains_for_brand(brand_name),
                    sender_domain=parsed_email.from_domain,
                    link_domains=list(link_domains),
                )
                mentions[brand_name] = signal
            elif source not in signal.notes:
                signal.notes.append(source)

    add_mentions(parsed_email.subject, "Subject")
    add_mentions(parsed_email.from_name or parsed_email.from_header, "From display name")
    add_mentions(parsed_email.text_body, "Text body")
    add_mentions(_strip_html(parsed_email.html_body), "HTML body")
    add_mentions(parsed_email.from_domain, "Sender domain")

    for indicator in urls:
        add_mentions(indicator.visible_text, "Visible link text")
        add_mentions(indicator.normalized_url, "URL")
        if indicator.brand_mentioned and indicator.brand_mentioned not in mentions:
            mentions[indicator.brand_mentioned] = BrandSignal(
                brand_name=indicator.brand_mentioned,
                matched_text=indicator.brand_mentioned,
                matched_source="URL",
                expected_domains=expected_domains_for_brand(indicator.brand_mentioned),
                sender_domain=parsed_email.from_domain,
                link_domains=list(link_domains),
            )

    for expected_brand in _brand_from_expected_domain(parsed_email.from_domain):
        if expected_brand not in mentions:
            mentions[expected_brand] = BrandSignal(
                brand_name=expected_brand,
                matched_text=parsed_email.from_domain,
                matched_source="Sender domain",
                expected_domains=expected_domains_for_brand(expected_brand),
                sender_domain=parsed_email.from_domain,
                link_domains=list(link_domains),
            )

    signals = list(mentions.values())
    for signal in signals:
        signal.aligned_sender = is_expected_brand_domain(signal.sender_domain, signal.brand_name)
        signal.aligned_links = any(is_expected_brand_domain(domain, signal.brand_name) for domain in signal.link_domains)
        signal.unrelated_sender = bool(signal.sender_domain and not signal.aligned_sender)
        signal.unrelated_links = [
            domain
            for domain in signal.link_domains
            if domain and not is_expected_brand_domain(domain, signal.brand_name)
        ]
        signal.impersonation_suspected = signal.unrelated_sender or bool(signal.unrelated_links)
        if signal.aligned_sender or signal.aligned_links:
            signal.notes.append("Mentioned brand appears aligned with at least one sender or link domain.")
        if signal.impersonation_suspected:
            signal.notes.append("Mentioned brand has sender or link domains outside the expected brand domains.")
    return signals


def evaluate_brand_impersonation_findings(brand_signals: list[BrandSignal], high_risk_intent: bool) -> list[Finding]:
    findings: list[Finding] = []
    for signal in brand_signals:
        expected = ", ".join(signal.expected_domains)
        if signal.unrelated_sender:
            findings.append(
                make_finding(
                    "brand_mention_unrelated_sender",
                    "Brand mentioned with unrelated sender domain",
                    CATEGORY_BRAND_IMPERSONATION,
                    20,
                    f"The message references {signal.brand_name}, but the sender domain {signal.sender_domain or 'Unknown'} does not match expected brand domains: {expected}.",
                    optional_score_floor=70 if high_risk_intent else None,
                    remediation_hint="Verify the sender domain against the brand's legitimate domains and inspect link targets.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if signal.unrelated_links:
            domain = signal.unrelated_links[0]
            findings.append(
                make_finding(
                    "brand_mention_unrelated_link_domain",
                    "Brand mentioned with unrelated link domain",
                    CATEGORY_BRAND_IMPERSONATION,
                    25,
                    f"The message references {signal.brand_name}, but links point to unrelated domain {domain}. Expected domains: {expected}.",
                    optional_score_floor=80 if high_risk_intent else None,
                    remediation_hint="Do not interact with links until the target domain is verified against the brand's legitimate domains.",
                    severity_override=SEVERITY_HIGH,
                )
            )

        if signal.impersonation_suspected and high_risk_intent:
            findings.append(
                make_finding(
                    "brand_impersonation_high_risk_intent",
                    "Brand impersonation with high-risk content intent",
                    CATEGORY_BRAND_IMPERSONATION,
                    40,
                    "Brand impersonation indicators are combined with credential, payment, account, banking, or wallet-related intent.",
                    optional_score_floor=85,
                    remediation_hint="Treat the email as likely phishing until verified through an independent trusted channel.",
                    severity_override=SEVERITY_CRITICAL,
                )
            )

        if not signal.impersonation_suspected and (signal.aligned_sender or signal.aligned_links):
            findings.append(
                make_finding(
                    "brand_domain_alignment_observed",
                    "Brand domain alignment observed",
                    CATEGORY_BRAND_IMPERSONATION,
                    0,
                    f"{signal.brand_name} appears aligned with sender or link domains. Alignment alone does not prove safety.",
                    remediation_hint="Continue reviewing authentication, URL, and content indicators; alignment alone does not prove safety.",
                    severity_override=SEVERITY_INFO,
                )
            )
    return findings


def is_expected_brand_domain(domain: str | None, brand_name: str) -> bool:
    registered = get_registered_domain(domain)
    if not registered:
        return False
    return any(get_registered_domain(expected) == registered for expected in expected_domains_for_brand(brand_name))


def find_brand_in_unrelated_url(hostname: str, path: str, registered_domain: str) -> str:
    text = f"{hostname} {path}".replace(".", " ").replace("-", " ")
    for brand_name, _, _ in detect_brand_mentions(text, "URL"):
        if not is_expected_brand_domain(registered_domain, brand_name):
            return brand_name
    return ""


def find_lookalike_brand_domain(domain: str | None) -> tuple[str, str, bool]:
    registered = normalize_domain(get_registered_domain(domain))
    if not registered:
        return "", "", False
    for brand_name, expected_domains in BRAND_REGISTRY.items():
        if is_expected_brand_domain(registered, brand_name):
            continue
        for expected_domain in expected_domains:
            if _domain_looks_like(registered, expected_domain):
                return brand_name, expected_domain, _has_homoglyph_character(registered)
    return "", "", False


def lookalike_skeleton(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value or "").lower()
    skeleton = normalized.translate(HOMOGLYPH_TRANSLATION)
    return skeleton.replace("rn", "m")


def _domain_looks_like(domain: str, expected_domain: str) -> bool:
    domain_label = domain.split(".", 1)[0]
    expected_label = expected_domain.split(".", 1)[0]
    clean_domain = re.sub(r"[^a-z0-9]", "", domain_label.lower())
    clean_expected = re.sub(r"[^a-z0-9]", "", expected_label.lower())
    skeleton_domain = re.sub(r"[^a-z0-9]", "", lookalike_skeleton(domain_label))
    skeleton_expected = re.sub(r"[^a-z0-9]", "", lookalike_skeleton(expected_label))

    if clean_expected and clean_expected in clean_domain and clean_domain != clean_expected:
        return _has_suspicious_brand_affix(domain_label, expected_label)
    if skeleton_expected and skeleton_expected in skeleton_domain and skeleton_domain != skeleton_expected:
        return True

    max_distance = 1 if len(skeleton_expected) <= 6 else 2
    return _levenshtein_distance_at_most(skeleton_domain, skeleton_expected, max_distance)


def _has_suspicious_brand_affix(domain_label: str, expected_label: str) -> bool:
    parts = [part for part in re.split(r"[-_.]+", domain_label.lower()) if part]
    if expected_label.lower() in parts:
        return any(part in SUSPICIOUS_BRAND_AFFIXES for part in parts if part != expected_label.lower())
    return any(domain_label.lower().startswith(f"{affix}{expected_label.lower()}") for affix in SUSPICIOUS_BRAND_AFFIXES) or any(
        domain_label.lower().endswith(f"{expected_label.lower()}{affix}") for affix in SUSPICIOUS_BRAND_AFFIXES
    )


def _levenshtein_distance_at_most(left: str, right: str, max_distance: int) -> bool:
    if abs(len(left) - len(right)) > max_distance:
        return False
    previous = list(range(len(right) + 1))
    for index, left_char in enumerate(left, start=1):
        current = [index]
        best = current[0]
        for right_index, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            value = min(previous[right_index] + 1, current[right_index - 1] + 1, previous[right_index - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > max_distance:
            return False
        previous = current
    return previous[-1] <= max_distance


def _brand_from_expected_domain(domain: str | None) -> list[str]:
    return [brand_name for brand_name in BRAND_REGISTRY if is_expected_brand_domain(domain, brand_name)]


def _has_homoglyph_character(value: str) -> bool:
    normalized = unicodedata.normalize("NFKC", value or "")
    return any(ord(char) > 127 for char in normalized)


def _strip_html(value: str) -> str:
    return re.sub(r"<[^>]+>", " ", value or "")


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        normalized = normalize_domain(value)
        if normalized and normalized not in seen:
            result.append(normalized)
            seen.add(normalized)
    return result
