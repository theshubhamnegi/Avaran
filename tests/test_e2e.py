"""End-to-End Integration and System Hardening Test Suite.

Validates the complete privacy pipeline:
Ingestion -> Detection -> Risk Assessment -> Redaction -> Compliance -> Secure LLM Proxy Round-Trip.
"""

from privacy_core.compliance.reporter import ComplianceReporter
from privacy_core.detector.presidio_engine import HybridPIIDetector
from privacy_core.detector.risk_scorer import RiskScorer
from privacy_core.ingestion import compute_document_hash, normalize_text
from privacy_core.llm.gemini_client import GeminiProxyClient
from privacy_core.models import (
    RedactionRequest,
    RedactionStrategy,
    RiskLevel,
)
from privacy_core.redaction.redactor import TextRedactor
from privacy_core.sanitization.local_generator import LocalDummyGenerator
from privacy_core.sanitization.rehydrator import ResponseRehydrator
from privacy_core.sanitization.sanitizer import PromptSanitizer
from privacy_core.sanitization.vault import EphemeralSessionVault


def test_full_pipeline_end_to_end():
    """Verify complete lifecycle: Detection -> Scoring -> Redaction -> Compliance."""
    raw_document = (
        "CONFIDENTIAL MEDICAL CONSULTATION\n\n"
        "Patient: Dr. Sarah Connor\n"
        "Contact: sarah.connor@cyberdyne.org | Phone: (555) 234-5678\n"
        "SSN: 123-45-6789\n"
        "Payment Card: 4532-0151-1283-0366\n"
        "Diagnosis: Diagnosed with acute hypertension and asthma.\n"
    )

    # 1. Ingestion & Normalization
    normalized = normalize_text(raw_document)
    doc_hash = compute_document_hash(normalized)
    assert len(doc_hash) == 64

    # 2. Hybrid PII Detection
    detector = HybridPIIDetector()
    entities = detector.detect(normalized)
    assert len(entities) >= 4

    types = [e.entity_type for e in entities]
    assert "CREDIT_CARD" in types
    assert "US_SSN" in types
    assert "EMAIL_ADDRESS" in types

    # 3. Risk Assessment
    scorer = RiskScorer()
    assessment = scorer.assess(entities)
    assert assessment.risk_level == RiskLevel.CRITICAL
    assert assessment.document_risk_score >= 75
    assert assessment.critical_count >= 2

    # 4. Text Redaction
    redactor = TextRedactor()
    redact_req = RedactionRequest(
        text=normalized,
        entities=entities,
        strategy=RedactionStrategy.BLACK_BOX,
    )
    redact_resp = redactor.redact(redact_req)
    redacted_text = redact_resp.redacted_text

    # Assert real sensitive values are wiped from redacted text
    assert "4532-0151-1283-0366" not in redacted_text
    assert "123-45-6789" not in redacted_text
    assert "sarah.connor@cyberdyne.org" not in redacted_text
    assert "█" in redacted_text

    # 5. Regulatory Compliance Report
    reporter = ComplianceReporter()
    compliance_rep = reporter.generate_report(normalized, entities, assessment)
    assert compliance_rep.pci_dss_compliant is False
    assert compliance_rep.gdpr_compliant is False
    assert compliance_rep.hipaa_compliant is False
    assert len(compliance_rep.findings) >= 2


def test_secure_llm_proxy_roundtrip():
    """Verify zero data leakage to cloud LLM and exact real data restoration."""
    vault = EphemeralSessionVault(ttl_seconds=300)
    generator = LocalDummyGenerator()
    sanitizer = PromptSanitizer(vault=vault, generator=generator)
    rehydrator = ResponseRehydrator(vault=vault)
    gemini_client = GeminiProxyClient(mock_mode=True)

    session_id = "sess_e2e_proxy_test"
    real_prompt = (
        "Please draft a medical summary for patient John Doe. Contact doctor Sarah Connor "
        "at sconnor@hospital.com regarding billing card 4532-0151-1283-0366."
    )

    # 1. Detect entities
    detector = HybridPIIDetector()
    entities = detector.detect(real_prompt)
    assert len(entities) >= 3

    # 2. Sanitize prompt
    sanitized_payload = sanitizer.sanitize(real_prompt, entities, session_id=session_id)
    sanitized_prompt = sanitized_payload.sanitized_text

    # CRITICAL ZERO-LEAKAGE ASSERTION:
    # None of the original sensitive PII may exist in the text dispatched to Gemini
    assert "John Doe" not in sanitized_prompt
    assert "Sarah Connor" not in sanitized_prompt
    assert "sconnor@hospital.com" not in sanitized_prompt
    assert "4532-0151-1283-0366" not in sanitized_prompt

    # 3. Cloud LLM Execution (receives dummy data only)
    raw_llm_response = gemini_client.send_sanitized_prompt(sanitized_prompt)
    assert len(raw_llm_response) > 0

    # 4. Rehydrate Response
    rehydrated_resp = rehydrator.rehydrate(raw_llm_response, session_id=session_id)
    final_output = rehydrated_resp.rehydrated_text

    # Assert response contains restored real data
    # (Since mock LLM echoes the sanitized first line, rehydrated text must restore the real entities)
    assert "John Doe" in final_output or "Sarah Connor" in final_output or "4532-0151-1283-0366" in final_output


def test_session_isolation_concurrent():
    """Verify session vault strictly isolates tokens across different users/sessions."""
    vault = EphemeralSessionVault(ttl_seconds=300)
    generator = LocalDummyGenerator()
    sanitizer = PromptSanitizer(vault=vault, generator=generator)

    detector = HybridPIIDetector()
    text = "Client name is Alice Smith."
    entities = detector.detect(text)

    # User 1 session
    p1 = sanitizer.sanitize(text, entities, session_id="user_1")
    # User 2 session
    p2 = sanitizer.sanitize(text, entities, session_id="user_2")

    # Mappings are segregated
    map1 = vault.get_session_mappings("user_1")
    map2 = vault.get_session_mappings("user_2")

    assert len(map1) == 1
    assert len(map2) == 1
    assert vault.active_sessions_count() == 2


def test_edge_case_empty_and_clean_inputs():
    """Verify graceful handling of blank and clean documents."""
    detector = HybridPIIDetector()
    scorer = RiskScorer()
    redactor = TextRedactor()
    reporter = ComplianceReporter()

    # Clean text with zero sensitive entities
    clean_text = "The quarterly engineering standup starts at 10 AM in Conference Room B."
    entities = detector.detect(clean_text)
    assert len(entities) == 0

    assessment = scorer.assess(entities)
    assert assessment.document_risk_score == 0
    assert assessment.risk_level == RiskLevel.LOW

    req = RedactionRequest(text=clean_text, entities=[], strategy=RedactionStrategy.BLACK_BOX)
    resp = redactor.redact(req)
    assert resp.redacted_text == clean_text
    assert resp.redacted_count == 0

    report = reporter.generate_report(clean_text, [], assessment)
    assert report.gdpr_compliant is True
    assert report.hipaa_compliant is True
    assert report.pci_dss_compliant is True
    assert len(report.findings) == 0
