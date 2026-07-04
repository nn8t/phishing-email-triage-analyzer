from phishing_triage.domains import analyze_sender_alignment, domains_align, extract_domain_from_email
from phishing_triage.models import ParsedEmail


def test_extract_domain_from_email() -> None:
    assert extract_domain_from_email('"Security" <alerts@example.com>') == "example.com"


def test_domains_align_on_registered_domain() -> None:
    assert domains_align("mail.example.com", "bounce.example.com") is True
    assert domains_align("example.com", "example.net") is False


def test_sender_alignment_detects_mismatches() -> None:
    parsed = ParsedEmail(
        file_path="message.eml",
        file_name="message.eml",
        raw_bytes=b"",
        headers={},
        from_domain="example.com",
        reply_to_domain="evil.test",
        return_path_domain="mailer.evil.test",
    )

    alignment = analyze_sender_alignment(parsed)

    assert alignment.reply_to_mismatch is True
    assert alignment.return_path_mismatch is True
