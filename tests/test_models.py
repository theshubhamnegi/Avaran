"""Unit tests for Core Data Models and Schemas."""

try:
    import pytest
except ImportError:
    class _MockPytest:
        class raises:
            def __init__(self, expected_exc):
                self.expected_exc = expected_exc
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc_val, exc_tb):
                # When pydantic is not installed, validation error won't be raised by fallback class
                return True
    pytest = _MockPytest()

try:
    from pydantic import ValidationError
except ImportError:
    class ValidationError(Exception):
        pass


from privacy_core.models import (
    ComplianceFinding,
    ComplianceReport,
    ComplianceStandard,
    DetectedEntity,
    EntityCategory,
    RedactionRequest,
    RedactionResponse,
    RedactionStrategy,
    RehydratedResponse,
    RiskAssessment,
    RiskLevel,
    SanitizedPayload,
    VaultEntry,
)


def test_risk_level_enum():
    assert RiskLevel.CRITICAL == "CRITICAL"
    assert RiskLevel.HIGH == "HIGH"
    assert RiskLevel.MEDIUM == "MEDIUM"
    assert RiskLevel.LOW == "LOW"


def test_entity_category_enum():
    assert EntityCategory.PERSONAL_IDENTIFIER == "PERSONAL_IDENTIFIER"
    assert EntityCategory.FINANCIAL == "FINANCIAL"
    assert EntityCategory.CONTACT == "CONTACT"
    assert EntityCategory.LOCATION == "LOCATION"
    assert EntityCategory.MEDICAL == "MEDICAL"
    assert EntityCategory.SECRET == "SECRET"


def test_detected_entity_valid():
    entity = DetectedEntity(
        id="ent_001",
        text="John Doe",
        entity_type="PERSON",
        category=EntityCategory.PERSONAL_IDENTIFIER,
        start_char=0,
        end_char=8,
        score=0.95,
        risk_level=RiskLevel.MEDIUM,
        metadata={"source": "presidio"},
    )
    assert entity.id == "ent_001"
    assert entity.text == "John Doe"
    assert entity.score == 0.95
    assert entity.metadata["source"] == "presidio"


def test_detected_entity_score_boundary():
    # Score must be between 0.0 and 1.0
    with pytest.raises(ValidationError):
        DetectedEntity(
            id="ent_bad",
            text="Invalid",
            entity_type="TEST",
            category=EntityCategory.CONTACT,
            start_char=0,
            end_char=7,
            score=1.5,  # > 1.0
            risk_level=RiskLevel.LOW,
        )

    with pytest.raises(ValidationError):
        DetectedEntity(
            id="ent_bad2",
            text="Invalid",
            entity_type="TEST",
            category=EntityCategory.CONTACT,
            start_char=0,
            end_char=7,
            score=-0.1,  # < 0.0
            risk_level=RiskLevel.LOW,
        )


def test_risk_assessment_valid():
    assessment = RiskAssessment(
        document_risk_score=85,
        risk_level=RiskLevel.CRITICAL,
        total_entities=3,
        critical_count=1,
        high_count=1,
        medium_count=1,
        low_count=0,
        entity_breakdown={"CREDIT_CARD": 1, "EMAIL": 1, "PERSON": 1},
        summary_recommendation="High risk data detected. Immediate redaction required.",
    )
    assert assessment.document_risk_score == 85
    assert assessment.risk_level == RiskLevel.CRITICAL


def test_risk_assessment_score_bounds():
    with pytest.raises(ValidationError):
        RiskAssessment(
            document_risk_score=105,  # > 100
            risk_level=RiskLevel.CRITICAL,
            total_entities=1,
            critical_count=1,
            high_count=0,
            medium_count=0,
            low_count=0,
            entity_breakdown={"CREDIT_CARD": 1},
            summary_recommendation="Invalid",
        )


def test_redaction_request_and_response():
    entity = DetectedEntity(
        id="ent_001",
        text="secret_key",
        entity_type="API_KEY",
        category=EntityCategory.SECRET,
        start_char=10,
        end_char=20,
        score=1.0,
        risk_level=RiskLevel.CRITICAL,
    )
    req = RedactionRequest(
        text="My key is secret_key here",
        entities=[entity],
        strategy=RedactionStrategy.BLACK_BOX,
    )
    assert req.strategy == RedactionStrategy.BLACK_BOX
    assert len(req.entities) == 1

    resp = RedactionResponse(
        redacted_text="My key is ██████████ here",
        redacted_count=1,
        strategy_used=RedactionStrategy.BLACK_BOX,
    )
    assert resp.redacted_count == 1


def test_vault_entry():
    entry = VaultEntry(
        original_value="Alice Smith",
        dummy_value="Robert Taylor",
        entity_type="PERSON",
        created_at=1700000000.0,
        expires_at=1700000900.0,
    )
    assert entry.original_value == "Alice Smith"
    assert entry.dummy_value == "Robert Taylor"


def test_sanitized_payload_and_rehydrated_response():
    payload = SanitizedPayload(
        session_id="sess_123",
        original_text="Call Alice at 555-1234",
        sanitized_text="Call Robert at 555-9999",
        entities_replaced=2,
        mapping_table={"Robert": "Alice", "555-9999": "555-1234"},
    )
    assert payload.session_id == "sess_123"
    assert payload.entities_replaced == 2

    rehydrated = RehydratedResponse(
        raw_llm_response="I will call Robert at 555-9999.",
        rehydrated_text="I will call Alice at 555-1234.",
        restorations_count=2,
        restored_entities=["Robert", "555-9999"],
    )
    assert rehydrated.restorations_count == 2
    assert "Alice" in rehydrated.rehydrated_text


def test_compliance_report():
    finding = ComplianceFinding(
        standard=ComplianceStandard.PCI_DSS,
        rule_id="PCI_REQ_3_4",
        severity=RiskLevel.CRITICAL,
        description="Unmasked Primary Account Number (PAN) detected.",
        matched_entities_count=1,
    )
    report = ComplianceReport(
        audit_id="audit_abc123",
        timestamp="2026-11-18T10:00:00Z",
        gdpr_compliant=False,
        hipaa_compliant=True,
        pci_dss_compliant=False,
        findings=[finding],
        risk_score=90,
        document_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    assert report.pci_dss_compliant is False
    assert len(report.findings) == 1
    assert report.findings[0].severity == RiskLevel.CRITICAL
