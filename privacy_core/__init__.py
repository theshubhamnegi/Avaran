"""Privacy Core package - Decoupled privacy risk detection and secure LLM proxy middleware."""

from privacy_core.ingestion import (
    compute_document_hash,
    extract_context_snippet,
    normalize_text,
    read_uploaded_txt,
)

try:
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
except ImportError:
    # Packages like pydantic may not be installed yet during initial bootstrap
    pass


__version__ = "0.1.0"

__all__ = [
    # Models
    "RiskLevel",
    "EntityCategory",
    "DetectedEntity",
    "RiskAssessment",
    "RedactionStrategy",
    "RedactionRequest",
    "RedactionResponse",
    "VaultEntry",
    "SanitizedPayload",
    "RehydratedResponse",
    "ComplianceStandard",
    "ComplianceFinding",
    "ComplianceReport",
    # Ingestion
    "normalize_text",
    "read_uploaded_txt",
    "compute_document_hash",
    "extract_context_snippet",
]
