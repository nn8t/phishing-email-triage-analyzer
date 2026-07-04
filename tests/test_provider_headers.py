from phishing_triage.models import ParsedEmail
from phishing_triage.provider_headers import detect_provider_headers


def _parsed_email(headers: dict[str, list[str]]) -> ParsedEmail:
    return ParsedEmail(
        file_path="message.eml",
        file_name="message.eml",
        raw_bytes=b"",
        headers=headers,
    )


def test_detect_provider_headers_matches_known_marker() -> None:
    parsed = _parsed_email({"x-ses-outgoing": ["1.0-1.2.3.4"]})

    assert detect_provider_headers(parsed) == ["Amazon SES"]


def test_detect_provider_headers_returns_empty_without_markers() -> None:
    parsed = _parsed_email({"subject": ["Hello"]})

    assert detect_provider_headers(parsed) == []
