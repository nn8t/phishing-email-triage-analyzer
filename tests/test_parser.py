from pathlib import Path

from phishing_triage.parser import parse_eml


def test_parse_basic_eml_extracts_sender_fields(tmp_path: Path) -> None:
    eml = tmp_path / "message.eml"
    eml.write_text(
        """Return-Path: <bounce@example.net>
From: "Example Sender" <sender@example.com>
Reply-To: reply@example.net
To: analyst@example.org
Subject: Test message
Date: Fri, 03 Jul 2026 12:00:00 +0000
Message-ID: <abc@example.com>
Content-Type: text/plain; charset="utf-8"

Hello from https://example.com
""",
        encoding="utf-8",
    )

    parsed = parse_eml(eml)

    assert parsed.from_name == "Example Sender"
    assert parsed.from_email == "sender@example.com"
    assert parsed.from_domain == "example.com"
    assert parsed.reply_to_domain == "example.net"
    assert parsed.return_path_domain == "example.net"
    assert parsed.subject == "Test message"
    assert "https://example.com" in parsed.text_body


def test_parse_attachment_metadata(tmp_path: Path) -> None:
    eml = tmp_path / "attachment.eml"
    eml.write_text(
        """From: sender@example.com
To: analyst@example.org
Subject: Attachment
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain; charset="utf-8"

See attached.

--BOUNDARY
Content-Type: application/octet-stream; name="payload.exe"
Content-Disposition: attachment; filename="payload.exe"
Content-Transfer-Encoding: base64

SGVsbG8=

--BOUNDARY--
""",
        encoding="utf-8",
    )

    parsed = parse_eml(eml)

    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].filename == "payload.exe"
    assert parsed.attachments[0].suspicious_extension is True
