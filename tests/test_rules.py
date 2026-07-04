from phishing_triage.models import AlignmentSummary, AuthFinding, AuthenticationSummary, ParsedEmail
from phishing_triage.rules import Finding, make_finding, severity_from_score_delta
from phishing_triage.scoring import assessment_verdict, calculate_risk, risk_level


def test_make_finding_derives_severity_from_score_delta() -> None:
    high = make_finding("test.high", "High rule", "url_risk", 20, "evidence")
    medium = make_finding("test.medium", "Medium rule", "url_risk", 10, "evidence")
    low = make_finding("test.low", "Low rule", "url_risk", 5, "evidence")
    info = make_finding("test.info", "Info rule", "url_risk", 0, "evidence")

    assert high.severity == "High"
    assert medium.severity == "Medium"
    assert low.severity == "Low"
    assert info.severity == "Info"
    assert isinstance(high, Finding)


def test_severity_from_score_delta_boundaries() -> None:
    assert severity_from_score_delta(-5) == "Info"
    assert severity_from_score_delta(0) == "Info"
    assert severity_from_score_delta(1) == "Low"
    assert severity_from_score_delta(9) == "Low"
    assert severity_from_score_delta(10) == "Medium"
    assert severity_from_score_delta(19) == "Medium"
    assert severity_from_score_delta(20) == "High"


def test_risk_level_mapping_boundaries() -> None:
    assert risk_level(0) == "Low"
    assert risk_level(24) == "Low"
    assert risk_level(25) == "Medium"
    assert risk_level(49) == "Medium"
    assert risk_level(50) == "High"
    assert risk_level(74) == "High"
    assert risk_level(75) == "Critical"
    assert risk_level(100) == "Critical"


def test_assessment_verdict_maps_score_ranges_to_labels() -> None:
    assert (
        assessment_verdict(
            score=80,
            auth_passes=False,
            strong_url_indicators=True,
            suspicious_attachments=False,
            auth_failure=True,
            alignment_ok=False,
            known_newsletter_context=False,
        )
        == "Likely phishing"
    )
    assert (
        assessment_verdict(
            score=60,
            auth_passes=False,
            strong_url_indicators=False,
            suspicious_attachments=False,
            auth_failure=False,
            alignment_ok=False,
            known_newsletter_context=False,
        )
        == "Suspicious"
    )
    assert (
        assessment_verdict(
            score=5,
            auth_passes=True,
            strong_url_indicators=False,
            suspicious_attachments=False,
            auth_failure=False,
            alignment_ok=True,
            known_newsletter_context=False,
        )
        == "Likely benign"
    )


def _clean_authentication() -> AuthenticationSummary:
    return AuthenticationSummary(
        spf=AuthFinding("SPF", "pass", "pass"),
        dkim=AuthFinding("DKIM", "pass", "pass"),
        dmarc=AuthFinding("DMARC", "pass", "pass", properties={"policy": "reject"}),
    )


def test_calculate_risk_produces_matching_findings_and_factors() -> None:
    parsed = ParsedEmail(
        file_path="message.eml",
        file_name="message.eml",
        raw_bytes=b"",
        headers={},
        from_domain="evil.example",
        subject="Verify your password now",
        text_body="Click http://198.51.100.5/login to verify your password.",
    )
    alignment = AlignmentSummary(from_domain="evil.example")
    authentication = AuthenticationSummary(
        spf=AuthFinding("SPF", "fail", "fail"),
        dkim=AuthFinding("DKIM", "missing", "unknown"),
        dmarc=AuthFinding("DMARC", "fail", "fail", properties={"policy": "none"}),
    )

    risk = calculate_risk(parsed, [], alignment, authentication)

    assert len(risk.findings) == len(risk.factors)
    for finding, factor in zip(risk.findings, risk.factors):
        assert finding.title == factor.description
        assert finding.score_delta == factor.points
        assert finding.evidence_message == factor.evidence
    assert 0 <= risk.score <= 100


def test_calculate_risk_clamps_score_between_zero_and_hundred() -> None:
    parsed = ParsedEmail(
        file_path="message.eml",
        file_name="message.eml",
        raw_bytes=b"",
        headers={},
        from_domain="example.com",
        subject="Hello",
    )
    alignment = AlignmentSummary(from_domain="example.com")

    risk = calculate_risk(parsed, [], alignment, _clean_authentication())

    assert risk.score == 0
    assert 0 <= risk.score <= 100
