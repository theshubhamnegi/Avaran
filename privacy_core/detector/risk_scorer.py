"""Risk Classification and Severity Scoring Engine.

Computes a normalized 0-100 privacy risk score, evaluates entity co-occurrence
risk factors, and categorizes overall document risk level.
"""

from collections import Counter
from typing import Dict, List

from privacy_core.models import DetectedEntity, EntityCategory, RiskAssessment, RiskLevel

# Base point weights per risk level
RISK_WEIGHTS: Dict[RiskLevel, int] = {
    RiskLevel.CRITICAL: 35,
    RiskLevel.HIGH: 20,
    RiskLevel.MEDIUM: 10,
    RiskLevel.LOW: 3,
}


class RiskScorer:
    """Evaluates privacy risks and computes document risk metrics."""

    def __init__(self):
        pass

    def assess(self, entities: List[DetectedEntity]) -> RiskAssessment:
        """Assess overall privacy risk from a list of detected entities.

        Args:
            entities: Detected entities in the document.

        Returns:
            RiskAssessment object containing score, counts, breakdown, and recommendation.
        """
        if not entities:
            return RiskAssessment(
                document_risk_score=0,
                risk_level=RiskLevel.LOW,
                total_entities=0,
                critical_count=0,
                high_count=0,
                medium_count=0,
                low_count=0,
                entity_breakdown={},
                summary_recommendation="No sensitive entities detected. Document appears clean.",
            )

        # 1. Count occurrences by risk tier and entity type
        critical_count = sum(1 for e in entities if e.risk_level == RiskLevel.CRITICAL)
        high_count = sum(1 for e in entities if e.risk_level == RiskLevel.HIGH)
        medium_count = sum(1 for e in entities if e.risk_level == RiskLevel.MEDIUM)
        low_count = sum(1 for e in entities if e.risk_level == RiskLevel.LOW)

        type_counts = Counter(e.entity_type for e in entities)
        entity_breakdown = dict(type_counts)

        # 2. Compute base weighted score
        raw_score = (
            critical_count * RISK_WEIGHTS[RiskLevel.CRITICAL]
            + high_count * RISK_WEIGHTS[RiskLevel.HIGH]
            + medium_count * RISK_WEIGHTS[RiskLevel.MEDIUM]
            + low_count * RISK_WEIGHTS[RiskLevel.LOW]
        )

        # 3. Evaluate Co-occurrence & Breadth Multipliers
        categories = {e.category for e in entities}
        multiplier = 1.0

        # Multiplier 1: PII identity paired with financial/secret data enables identity theft
        has_identity = EntityCategory.PERSONAL_IDENTIFIER in categories
        has_financial_or_secret = (
            EntityCategory.FINANCIAL in categories or EntityCategory.SECRET in categories
        )
        if has_identity and has_financial_or_secret:
            multiplier *= 1.35

        # Multiplier 2: High breadth of sensitive types (> 4 distinct types)
        if len(type_counts) > 4:
            multiplier *= 1.20

        adjusted_score = raw_score * multiplier
        final_score = min(100, int(round(adjusted_score)))

        # 4. Determine overall document risk level
        if critical_count > 0 or final_score >= 75:
            overall_risk = RiskLevel.CRITICAL
            recommendation = (
                "CRITICAL PRIVACY RISK: Direct financial credentials, government IDs, or secrets "
                "detected. Document MUST NOT be shared externally without full redaction."
            )
        elif high_count > 0 or final_score >= 50:
            overall_risk = RiskLevel.HIGH
            recommendation = (
                "HIGH PRIVACY RISK: Sensitive health or residential location details identified. "
                "Redaction strongly recommended prior to distribution."
            )
        elif final_score >= 25:
            overall_risk = RiskLevel.MEDIUM
            recommendation = (
                "MEDIUM PRIVACY RISK: Personal contact details or names detected. "
                "Review and redact before public release."
            )
        else:
            overall_risk = RiskLevel.LOW
            recommendation = (
                "LOW PRIVACY RISK: Minimal sensitive data identified. Low exposure risk."
            )

        return RiskAssessment(
            document_risk_score=final_score,
            risk_level=overall_risk,
            total_entities=len(entities),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            entity_breakdown=entity_breakdown,
            summary_recommendation=recommendation,
        )
