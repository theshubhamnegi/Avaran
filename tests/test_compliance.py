"""Unit tests for Privacy Compliance Reporting Engine."""

import json

from privacy_core.compliance.reporter import ComplianceReporter


class MockEntity:
    def __init__(self, text: str, entity_type: str, category: str):
        self.text = text
        self.entity_type = entity_type
        self.category = category


class MockRiskAssessment:
    def __init__(self, score: int):
        self.document_risk_score = score


def test_compliance_clean_document():
    reporter = ComplianceReporter()
    text = "The quarterly financial meeting is scheduled for tomorrow afternoon."
    entities = []
    risk = MockRiskAssessment(score=0)

    report = reporter.generate_report(text, entities, risk)

    assert report.gdpr_compliant is True
    assert report.hipaa_compliant is True
    assert report.pci_dss_compliant is True
    assert len(report.findings) == 0
    assert report.risk_score == 0
    assert len(report.document_hash) == 64

    # Markdown format check
    md = reporter.format_markdown_report(report)
    assert "✅ COMPLIANT" in md
    assert "❌ NON-COMPLIANT" not in md


def test_compliance_pci_dss_violation():
    reporter = ComplianceReporter()
    text = "Customer card is 4532-0151-1283-0366."
    entities = [MockEntity("4532-0151-1283-0366", "CREDIT_CARD", "FINANCIAL")]
    risk = MockRiskAssessment(score=75)

    report = reporter.generate_report(text, entities, risk)

    assert report.pci_dss_compliant is False
    assert any(f.rule_id == "PCI_REQ_3_4" for f in report.findings)

    md = reporter.format_markdown_report(report)
    assert "PCI-DSS" in md
    assert "❌ NON-COMPLIANT" in md


def test_compliance_hipaa_and_gdpr_art9_violation():
    reporter = ComplianceReporter()
    text = "Patient Alice Smith has been diagnosed with Hypertension."
    entities = [
        MockEntity("Alice Smith", "PERSON", "PERSONAL_IDENTIFIER"),
        MockEntity("Hypertension", "MEDICAL", "MEDICAL"),
    ]
    risk = MockRiskAssessment(score=65)

    report = reporter.generate_report(text, entities, risk)

    assert report.hipaa_compliant is False
    assert report.gdpr_compliant is False

    rule_ids = [f.rule_id for f in report.findings]
    assert "HIPAA_SAFE_HARBOR_18" in rule_ids
    assert "GDPR_ARTICLE_9" in rule_ids


def test_compliance_json_export():
    reporter = ComplianceReporter()
    text = "Test doc"
    report = reporter.generate_report(text, [], MockRiskAssessment(score=0))

    json_str = reporter.export_json_report(report)
    parsed = json.loads(json_str)

    assert parsed["audit_id"] == report.audit_id
    assert parsed["gdpr_compliant"] is True
    assert parsed["document_hash"] == report.document_hash
