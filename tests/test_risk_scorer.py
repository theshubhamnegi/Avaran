"""Unit tests for Risk Classification and Severity Scoring Engine."""

from privacy_core.detector.risk_scorer import RiskScorer
from privacy_core.models import DetectedEntity, EntityCategory, RiskLevel


def create_entity(
    entity_type: str,
    category: EntityCategory,
    risk_level: RiskLevel,
    text: str = "sample",
) -> DetectedEntity:
    return DetectedEntity(
        id="test_id",
        text=text,
        entity_type=entity_type,
        category=category,
        start_char=0,
        end_char=len(text),
        score=0.9,
        risk_level=risk_level,
    )


def test_risk_scorer_empty():
    scorer = RiskScorer()
    assessment = scorer.assess([])
    assert assessment.document_risk_score == 0
    assert assessment.risk_level == RiskLevel.LOW
    assert assessment.total_entities == 0
    assert assessment.critical_count == 0


def test_risk_scorer_single_low():
    scorer = RiskScorer()
    entity = create_entity("ORGANIZATION", EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.LOW, "Acme Corp")
    assessment = scorer.assess([entity])
    assert assessment.document_risk_score == 3
    assert assessment.risk_level == RiskLevel.LOW
    assert assessment.low_count == 1


def test_risk_scorer_medium_entities():
    scorer = RiskScorer()
    # 3 emails (10 pts each = 30 pts) -> RiskLevel.MEDIUM
    entities = [
        create_entity("EMAIL_ADDRESS", EntityCategory.CONTACT, RiskLevel.MEDIUM, f"user{i}@example.com")
        for i in range(3)
    ]
    assessment = scorer.assess(entities)
    assert assessment.document_risk_score == 30
    assert assessment.risk_level == RiskLevel.MEDIUM
    assert assessment.medium_count == 3


def test_risk_scorer_high_medical():
    scorer = RiskScorer()
    entity = create_entity("MEDICAL", EntityCategory.MEDICAL, RiskLevel.HIGH, "hypertension")
    assessment = scorer.assess([entity])
    assert assessment.document_risk_score == 20
    assert assessment.risk_level == RiskLevel.HIGH
    assert assessment.high_count == 1


def test_risk_scorer_critical_entity():
    scorer = RiskScorer()
    entity = create_entity("CREDIT_CARD", EntityCategory.FINANCIAL, RiskLevel.CRITICAL, "4532-0151-1283-0366")
    assessment = scorer.assess([entity])
    # Single critical entity must trigger RiskLevel.CRITICAL
    assert assessment.risk_level == RiskLevel.CRITICAL
    assert assessment.critical_count == 1
    assert assessment.document_risk_score == 35


def test_risk_scorer_co_occurrence_multiplier():
    scorer = RiskScorer()
    # Person (10 pts) + Credit card (35 pts) = 45 pts * 1.35 = 60.75 -> 61
    entities = [
        create_entity("PERSON", EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.MEDIUM, "John Doe"),
        create_entity("CREDIT_CARD", EntityCategory.FINANCIAL, RiskLevel.CRITICAL, "4532-0151-1283-0366"),
    ]
    assessment = scorer.assess(entities)
    assert assessment.document_risk_score == 61
    assert assessment.risk_level == RiskLevel.CRITICAL


def test_risk_scorer_score_capped_at_100():
    scorer = RiskScorer()
    # 5 critical items (35 * 5 = 175) -> capped at 100
    entities = [
        create_entity("CREDIT_CARD", EntityCategory.FINANCIAL, RiskLevel.CRITICAL, f"card_{i}")
        for i in range(5)
    ]
    assessment = scorer.assess(entities)
    assert assessment.document_risk_score == 100
    assert assessment.risk_level == RiskLevel.CRITICAL
