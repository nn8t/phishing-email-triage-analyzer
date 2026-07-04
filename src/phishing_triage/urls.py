"""URL extraction and suspicious URL indicators."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlparse

from bs4 import BeautifulSoup

from .brand_impersonation import find_brand_in_unrelated_url, find_lookalike_brand_domain
from .domains import (
    domains_align,
    extract_domain_from_url,
    find_domain_in_text,
    get_registered_domain,
    is_ip_address,
    is_punycode_domain,
)
from .models import URLIndicator


URL_RE = re.compile(r"(?i)\b((?:hxxps?|https?|ftp)://[^\s<>'\"{}|\\^`]+|www\.[^\s<>'\"{}|\\^`]+)")
TRAILING_URL_PUNCTUATION = ".,;:!?)]}'\""
SUSPICIOUS_TLDS = {
    "top",
    "xyz",
    "click",
    "shop",
    "live",
    "mom",
    "monster",
    "icu",
    "buzz",
    "cam",
    "cfd",
    "cyou",
    "quest",
    "rest",
    "sbs",
    "skin",
}
URL_SHORTENERS = {
    "aka.ms",
    "bit.ly",
    "bitly.com",
    "buff.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "lnkd.in",
    "ow.ly",
    "rb.gy",
    "rebrand.ly",
    "s.id",
    "shorturl.at",
    "t.co",
    "tinyurl.com",
}
REDIRECT_QUERY_PARAMETERS = {
    "continue",
    "dest",
    "destination",
    "link",
    "next",
    "r",
    "redirect",
    "redirect_url",
    "return",
    "return_url",
    "target",
    "u",
    "url",
}
CREDENTIAL_PATH_RE = re.compile(r"\b(login|signin|sign-in|verify|validate|secure|account|password|reset|recovery|seed|phrase)\b", re.IGNORECASE)
PAYMENT_PATH_RE = re.compile(r"\b(payment|billing|invoice|renew|subscription|membership|card)\b", re.IGNORECASE)
WALLET_PATH_RE = re.compile(r"\b(wallet|connect|seed|phrase|recovery)\b", re.IGNORECASE)


def extract_urls(text_body: str = "", html_body: str = "") -> list[URLIndicator]:
    indicators: list[URLIndicator] = []
    seen: set[tuple[str, str, str]] = set()

    def add(indicator: URLIndicator) -> None:
        key = (indicator.url, indicator.source, indicator.visible_text)
        if key not in seen:
            indicators.append(indicator)
            seen.add(key)

    for url in _find_url_strings(text_body):
        add(build_url_indicator(url, source="text"))

    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for anchor in soup.find_all("a", href=True):
            href = str(anchor.get("href", "")).strip()
            if not href:
                continue
            visible_text = anchor.get_text(" ", strip=True)
            add(build_url_indicator(href, source="html_href", visible_text=visible_text))

        html_text = soup.get_text(" ", strip=True)
        for url in _find_url_strings(html_text):
            add(build_url_indicator(url, source="html_text"))

    return indicators


def build_url_indicator(url: str, source: str, visible_text: str = "") -> URLIndicator:
    original_url = url or ""
    cleaned_url = _clean_url(url)
    normalized_url = normalize_url_for_parsing(cleaned_url)
    parsed = urlparse(normalized_url)
    domain = extract_domain_from_url(normalized_url)
    registered_domain = get_registered_domain(domain)
    visible_domain = _visible_domain(visible_text)
    decoded_url = unquote(cleaned_url)
    path = unquote(parsed.path or "")
    query = unquote(parsed.query or "")

    uses_ip = is_ip_address(domain)
    shortener = is_url_shortener(domain)
    punycode = is_punycode_domain(domain)
    decoded_hostname = decode_punycode_domain(domain) if punycode else domain
    mismatch = bool(visible_domain and domain and not domains_align(visible_domain, domain))
    suspicious_tld = _suspicious_tld(domain)
    has_credential_path = bool(CREDENTIAL_PATH_RE.search(f"{path} {query}"))
    has_payment_path = bool(PAYMENT_PATH_RE.search(f"{path} {query}"))
    has_wallet_path = bool(WALLET_PATH_RE.search(f"{path} {query}"))
    redirect_target, redirect_target_domain = _redirect_target_from_query(parsed.query)
    brand_mentioned = find_brand_in_unrelated_url(decoded_hostname or domain, f"{path} {query}", registered_domain)
    lookalike_brand, lookalike_target, homoglyph = find_lookalike_brand_domain(decoded_hostname or domain)

    reasons: list[str] = []
    notes: list[str] = []
    if uses_ip:
        reasons.append("URL uses an IP address instead of a domain.")
    if shortener:
        reasons.append("URL uses a known URL shortener.")
    if punycode:
        decoded = decoded_hostname or "decode failed"
        reasons.append(f"URL contains a Punycode domain. Decoded form: {decoded}.")
    if mismatch:
        reasons.append(f"Visible link text domain {visible_domain} does not match href domain {domain}.")
    if suspicious_tld:
        reasons.append(f"URL uses suspicious top-level domain .{suspicious_tld}.")
    if has_credential_path:
        notes.append("URL path or query contains credential/account-action wording.")
    if has_payment_path:
        notes.append("URL path or query contains payment/billing wording.")
    if has_wallet_path:
        notes.append("URL path or query contains wallet/recovery wording.")
    if redirect_target_domain:
        reasons.append(f"URL contains a redirect parameter targeting {redirect_target_domain}.")
    if brand_mentioned:
        reasons.append(f"URL references {brand_mentioned} while using unrelated registered domain {registered_domain or domain}.")
    if lookalike_brand:
        lookalike_type = "homoglyph/lookalike" if homoglyph else "lookalike"
        reasons.append(f"Domain appears to imitate {lookalike_brand} ({lookalike_target}) using a {lookalike_type} pattern.")

    return URLIndicator(
        url=cleaned_url,
        normalized_url=normalized_url,
        source=source,
        original_url=original_url,
        decoded_url=decoded_url,
        domain=domain,
        hostname=domain,
        registered_domain=registered_domain,
        scheme=parsed.scheme,
        path=path,
        query=query,
        visible_text=visible_text,
        visible_domain=visible_domain,
        decoded_hostname=decoded_hostname,
        uses_ip_address=uses_ip,
        is_url_shortener=shortener,
        is_punycode=punycode,
        has_mismatched_link_text=mismatch,
        has_suspicious_tld=bool(suspicious_tld),
        suspicious_tld=suspicious_tld,
        has_credential_path=has_credential_path,
        has_payment_path=has_payment_path,
        has_wallet_path=has_wallet_path,
        is_redirector=shortener or bool(redirect_target_domain),
        redirect_target=redirect_target,
        redirect_target_domain=redirect_target_domain,
        brand_mentioned=brand_mentioned,
        brand_domain_mismatch=bool(brand_mentioned),
        lookalike_brand=lookalike_brand,
        lookalike_target_domain=lookalike_target,
        has_brand_lookalike=bool(lookalike_brand),
        has_homoglyph_lookalike=bool(lookalike_brand and homoglyph),
        reasons=reasons,
        notes=notes,
    )


def normalize_url_for_parsing(url: str) -> str:
    lower = url.lower()
    if lower.startswith("hxxps://"):
        return "https://" + url[8:]
    if lower.startswith("hxxp://"):
        return "http://" + url[7:]
    if lower.startswith("www."):
        return f"http://{url}"
    return url


def is_url_shortener(domain: str) -> bool:
    registered = get_registered_domain(domain)
    return registered in URL_SHORTENERS or domain in URL_SHORTENERS


def decode_punycode_domain(domain: str | None) -> str:
    domain = (domain or "").strip().strip(".").lower()
    if not domain:
        return ""
    decoded_labels: list[str] = []
    for label in domain.split("."):
        if not label:
            continue
        if label.startswith("xn--"):
            try:
                decoded_labels.append(label.encode("ascii").decode("idna"))
            except (UnicodeError, ValueError):
                return ""
        else:
            decoded_labels.append(label)
    return ".".join(decoded_labels)


def has_strong_url_indicators(urls: list[URLIndicator]) -> bool:
    return any(
        indicator.uses_ip_address
        or indicator.is_punycode
        or indicator.is_url_shortener
        or indicator.has_mismatched_link_text
        or indicator.has_suspicious_tld
        or indicator.redirect_target_domain
        or indicator.brand_domain_mismatch
        or indicator.has_brand_lookalike
        or indicator.has_homoglyph_lookalike
        for indicator in urls
    )


def _find_url_strings(text: str | None) -> list[str]:
    if not text:
        return []
    return [_clean_url(match.group(1)) for match in URL_RE.finditer(text)]


def _clean_url(url: str) -> str:
    cleaned = (url or "").strip()
    while cleaned and cleaned[-1] in TRAILING_URL_PUNCTUATION:
        cleaned = cleaned[:-1]
    return cleaned


def _visible_domain(visible_text: str) -> str:
    if not visible_text:
        return ""
    urls = _find_url_strings(visible_text)
    if urls:
        return extract_domain_from_url(normalize_url_for_parsing(urls[0]))
    return find_domain_in_text(visible_text)


def _suspicious_tld(domain: str) -> str:
    if not domain or is_ip_address(domain):
        return ""
    labels = [label for label in domain.split(".") if label]
    if not labels:
        return ""
    tld = labels[-1].lower()
    return tld if tld in SUSPICIOUS_TLDS else ""


def _redirect_target_from_query(query: str) -> tuple[str, str]:
    if not query:
        return "", ""
    for key, value in parse_qsl(query, keep_blank_values=False):
        if key.lower() not in REDIRECT_QUERY_PARAMETERS or not value:
            continue
        target = unquote(value.strip())
        target_domain = _domain_from_redirect_value(target)
        if target_domain:
            return target, target_domain
    return "", ""


def _domain_from_redirect_value(value: str) -> str:
    if not value:
        return ""
    candidate = value.strip()
    if candidate.startswith("//"):
        candidate = f"http:{candidate}"
    if re.match(r"(?i)^(?:hxxps?|https?|ftp)://", candidate) or candidate.lower().startswith("www."):
        return extract_domain_from_url(normalize_url_for_parsing(candidate))
    domain = find_domain_in_text(candidate)
    return domain
