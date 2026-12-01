"""Privacy Compliance Reporting Engine.

Assesses document contents against GDPR (Articles 4 & 9), HIPAA Safe Harbor (18 identifiers),
and PCI-DSS Requirement 3.4 (Cardholder PAN protection), producing audit reports.
"""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional
import uuid

from privacy_core.ingestion import compute_document_hash

try:
    from privacy_core.models import (
        ComplianceFinding,
        ComplianceReport,
        ComplianceStandard,
        DetectedEntity,
        EntityCategory,
        RiskAssessment,
        RiskLevel,
    )
except ImportError:
    from dataclasses import asdict, dataclass
    from enum import Enum

    class ComplianceStandard(str, Enum):
        GDPR = "GDPR"
        HIPAA = "HIPAA"
        PCI_DSS = "PCI_DSS"

    class RiskLevel(str, Enum):
        CRITICAL = "CRITICAL"
        HIGH = "HIGH"
        MEDIUM = "MEDIUM"
        LOW = "LOW"

    class EntityCategory(str, Enum):
        PERSONAL_IDENTIFIER = "PERSONAL_IDENTIFIER"
        FINANCIAL = "FINANCIAL"
        CONTACT = "CONTACT"
        LOCATION = "LOCATION"
        MEDICAL = "MEDICAL"
        SECRET = "SECRET"

    @dataclass
    class ComplianceFinding:
        standard: ComplianceStandard
        rule_id: str
        severity: RiskLevel
        description: str
        matched_entities_count: int

    @dataclass
    class ComplianceReport:
        audit_id: str
        timestamp: str
        gdpr_compliant: bool
        hipaa_compliant: bool
        pci_dss_compliant: bool
        findings: List[ComplianceFinding]
        risk_score: int
        document_hash: str


class ComplianceReporter:
    """Evaluates regulatory privacy compliance and formats audit reports."""

    def __init__(self):
        pass

    def generate_report(
        self,
        text: str,
        entities: List,
        risk_assessment: Any,
    ) -> ComplianceReport:
        """Generate a full compliance evaluation report.

        Args:
            text: Raw or redacted source text.
            entities: Detected sensitive entities present in text.
            risk_assessment: RiskAssessment object or dict with risk score.

        Returns:
            ComplianceReport object.
        """
        doc_hash = compute_document_hash(text or "")
        audit_id = f"audit_{uuid.uuid4().hex[:12]}"
        timestamp = datetime.now(timezone.utc).isoformat()
        risk_score = (
            risk_assessment.document_risk_score
            if hasattr(risk_assessment, "document_risk_score")
            else (risk_assessment.get("document_risk_score", 0) if isinstance(risk_assessment, dict) else 0)
        )

        findings: List[ComplianceFinding] = []

        # 1. Evaluate GDPR
        gdpr_compliant = True
        # Check Article 9: Special Category Data (Health/Medical)
        medical_entities = [
            e for e in entities
            if (e.category if hasattr(e, "category") else e.get("category")) == EntityCategory.MEDICAL
        ]
        if medical_entities:
            gdpr_compliant = False
            findings.append(
                ComplianceFinding(
                    standard=ComplianceStandard.GDPR,
                    rule_id="GDPR_ARTICLE_9",
                    severity=RiskLevel.HIGH,
                    description=(
                        "Special Category Data detected: Health or medical condition references identified. "
                        "Processing requires explicit consent or lawful basis under Article 9(2)."
                    ),
                    matched_entities_count=len(medical_entities),
                )
            )

        # Check Article 4: General Personal Identifiers & Contact info
        personal_data_entities = [
            e for e in entities
            if (e.category if hasattr(e, "category") else e.get("category")) in (
                EntityCategory.PERSONAL_IDENTIFIER,
                EntityCategory.CONTACT,
                EntityCategory.LOCATION,
            )
        ]
        if personal_data_entities:
            gdpr_compliant = False
            findings.append(
                ComplianceFinding(
                    standard=ComplianceStandard.GDPR,
                    rule_id="GDPR_ARTICLE_4",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        "Personal Data identified: Direct personal identifiers (names, contacts, or locations) "
                        "detected under GDPR Article 4."
                    ),
                    matched_entities_count=len(personal_data_entities),
                )
            )

        # 2. Evaluate HIPAA Safe Harbor
        hipaa_compliant = True
        safe_harbor_categories = (
            EntityCategory.PERSONAL_IDENTIFIER,
            EntityCategory.CONTACT,
            EntityCategory.LOCATION,
        )
        safe_harbor_matches = [
            e for e in entities
            if (e.category if hasattr(e, "category") else e.get("category")) in safe_harbor_categories
        ]

        if medical_entities and safe_harbor_matches:
            # Co-occurrence of medical health data and individual identifiers violates HIPAA Safe Harbor
            hipaa_compliant = False
            findings.append(
                ComplianceFinding(
                    standard=ComplianceStandard.HIPAA,
                    rule_id="HIPAA_SAFE_HARBOR_18",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        "HIPAA Safe Harbor Breach: Protected Health Information (PHI) co-occurs with direct "
                        "identifiers (names, contact info, or locations) without de-identification."
                    ),
                    matched_entities_count=len(medical_entities) + len(safe_harbor_matches),
                )
            )
        elif medical_entities:
            hipaa_compliant = False
            findings.append(
                ComplianceFinding(
                    standard=ComplianceStandard.HIPAA,
                    rule_id="HIPAA_INDIVIDUALLY_IDENTIFIABLE_HEALTH",
                    severity=RiskLevel.HIGH,
                    description="Health condition data present in document.",
                    matched_entities_count=len(medical_entities),
                )
            )

        # 3. Evaluate PCI-DSS (Requirement 3.4 - Cardholder Data)
        pci_dss_compliant = True
        card_entities = [
            e for e in entities
            if (e.entity_type if hasattr(e, "entity_type") else e.get("entity_type")) in (
                "CREDIT_CARD",
                "IBAN_CODE",
                "BANK_ACCOUNT",
            )
        ]
        if card_entities:
            pci_dss_compliant = False
            findings.append(
                ComplianceFinding(
                    standard=ComplianceStandard.PCI_DSS,
                    rule_id="PCI_REQ_3_4",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        "PCI-DSS Requirement 3.4 Non-Compliance: Unencrypted Primary Account Numbers (PAN) "
                        "or payment credentials detected in plain text."
                    ),
                    matched_entities_count=len(card_entities),
                )
            )

        return ComplianceReport(
            audit_id=audit_id,
            timestamp=timestamp,
            gdpr_compliant=gdpr_compliant,
            hipaa_compliant=hipaa_compliant,
            pci_dss_compliant=pci_dss_compliant,
            findings=findings,
            risk_score=risk_score,
            document_hash=doc_hash,
        )

    def format_markdown_report(self, report: ComplianceReport) -> str:
        """Format a ComplianceReport into publication-ready Markdown."""
        gdpr_badge = "✅ COMPLIANT" if report.gdpr_compliant else "❌ NON-COMPLIANT"
        hipaa_badge = "✅ COMPLIANT" if report.hipaa_compliant else "❌ NON-COMPLIANT"
        pci_badge = "✅ COMPLIANT" if report.pci_dss_compliant else "❌ NON-COMPLIANT"

        lines = [
            f"# Privacy Compliance Audit Report",
            f"**Audit ID**: `{report.audit_id}`  ",
            f"**Timestamp (UTC)**: `{report.timestamp}`  ",
            f"**Document SHA-256 Hash**: `{report.document_hash}`  ",
            f"**Overall Privacy Risk Score**: **{report.risk_score} / 100**\n",
            "---",
            "## Regulatory Standards Summary",
            "| Regulation / Standard | Compliance Status | Key Mandate |",
            "| :--- | :---: | :--- |",
            f"| **GDPR (EU 2016/679)** | {gdpr_badge} | Personal Data (Art. 4) & Special Category Data (Art. 9) |",
            f"| **HIPAA (45 CFR § 164.514)** | {hipaa_badge} | 18 Safe Harbor Protected Health Identifiers (PHI) |",
            f"| **PCI-DSS (v4.0)** | {pci_badge} | Requirement 3.4: Cardholder PAN Protection |",
            "\n---",
            "## Audit Findings Breakdown",
        ]

        if not report.findings:
            lines.append("🎉 **No regulatory non-compliance findings detected. Document satisfies baseline privacy checks.**")
        else:
            lines.append("| Standard | Rule ID | Severity | Entities | Finding Details |")
            lines.append("| :--- | :--- | :---: | :---: | :--- |")
            for f in report.findings:
                std = f.standard.value if hasattr(f.standard, "value") else str(f.standard)
                sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
                lines.append(
                    f"| **{std}** | `{f.rule_id}` | `{sev}` | {f.matched_entities_count} | {f.description} |"
                )

        lines.append("\n---")
        lines.append("*Generated by AI-Based Privacy Risk Detector & Secure LLM Proxy.*")
        return "\n".join(lines)

    def export_json_report(self, report: ComplianceReport) -> str:
        """Serialize ComplianceReport to formatted JSON string."""
        if hasattr(report, "model_dump"):
            data = report.model_dump()
        else:
            # Dataclass fallback
            from dataclasses import asdict
            data = asdict(report)

        return json.dumps(data, indent=2, default=str)
