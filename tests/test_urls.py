from phishing_triage.urls import extract_urls


def test_extract_urls_from_text_detects_shortener_and_ip() -> None:
    indicators = extract_urls("Visit https://bit.ly/reset and http://198.51.100.44/login")

    assert any(item.url == "https://bit.ly/reset" for item in indicators)
    assert any(item.is_url_shortener for item in indicators)
    assert any(item.uses_ip_address for item in indicators)


def test_extract_urls_from_html_detects_mismatched_visible_text() -> None:
    html = '<a href="https://evil.example/login">https://www.paypal.com/security</a>'

    indicators = extract_urls("", html)

    href = next(item for item in indicators if item.source == "html_href")
    assert href.domain == "evil.example"
    assert href.visible_domain == "www.paypal.com"
    assert href.has_mismatched_link_text is True


def test_extract_urls_detects_punycode() -> None:
    indicators = extract_urls("Go to https://xn--paypa1-l2c.example/login")

    assert indicators[0].is_punycode is True
