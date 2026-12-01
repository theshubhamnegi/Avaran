"""Core Data Models and Schemas for Privacy Risk Detector."""

from enum import Enum
from typing import Any, Dict, List, Optional

try:
    from pydantic import BaseModel, Field
except ImportError:
    from dataclasses import dataclass, field

    class BaseModel:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

        def model_dump(self) -> Dict[str, Any]:
            return {
                k: (v.value if hasattr(v, "value") else v)
                for k, v in self.__dict__.items()
            }

    def Field(*args, default=None, default_factory=None, **kwargs):
        if default_factory is not None:
            return default_factory()
        return default



class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class EntityCategory(str, Enum):
    PERSONAL_IDENTIFIER = "PERSONAL_IDENTIFIER"  # Name, SSN, Passport
    FINANCIAL = "FINANCIAL"                      # Credit card, Bank account, IBAN
    CONTACT = "CONTACT"                          # Email, Phone
    LOCATION = "LOCATION"                        # Address, City, Zip
    MEDICAL = "MEDICAL"                          # Health conditions, Diagnoses
    SECRET = "SECRET"                            # API keys, Passwords, Tokens


class DetectedEntity(BaseModel):
    id: str
    text: str
    entity_type: str
    category: EntityCategory
    start_char: int
    end_char: int
    score: float = Field(ge=0.0, le=1.0)
    risk_level: RiskLevel
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    document_risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    total_entities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    entity_breakdown: Dict[str, int]
    summary_recommendation: str


class RedactionStrategy(str, Enum):
    BLACK_BOX = "BLACK_BOX"      # e.g., ████████
    TAGGED = "TAGGED"            # e.g., [REDACTED: CREDIT_CARD]
    PARTIAL = "PARTIAL"          # e.g., ***-**-1234
    SURROGATE = "SURROGATE"      # e.g., Alice Smith -> Robert Johnson


class RedactionRequest(BaseModel):
    text: str
    entities: List[DetectedEntity]
    strategy: RedactionStrategy = RedactionStrategy.BLACK_BOX
    selected_entity_ids: Optional[List[str]] = None


class RedactionResponse(BaseModel):
    redacted_text: str
    redacted_count: int
    strategy_used: RedactionStrategy


class VaultEntry(BaseModel):
    original_value: str
    dummy_value: str
    entity_type: str
    created_at: float
    expires_at: float


class SanitizedPayload(BaseModel):
    session_id: str
    original_text: str
    sanitized_text: str
    entities_replaced: int
    mapping_table: Dict[str, str]  # dummy -> original for reverse lookup


class RehydratedResponse(BaseModel):
    raw_llm_response: str
    rehydrated_text: str
    restorations_count: int
    restored_entities: List[str]


class ComplianceStandard(str, Enum):
    GDPR = "GDPR"
    HIPAA = "HIPAA"
    PCI_DSS = "PCI_DSS"


class ComplianceFinding(BaseModel):
    standard: ComplianceStandard
    rule_id: str
    severity: RiskLevel
    description: str
    matched_entities_count: int


class ComplianceReport(BaseModel):
    audit_id: str
    timestamp: str
    gdpr_compliant: bool
    hipaa_compliant: bool
    pci_dss_compliant: bool
    findings: List[ComplianceFinding]
    risk_score: int
    document_hash: str
