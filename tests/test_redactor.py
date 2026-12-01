"""Unit tests for Permanent Text Redaction Engine."""

try:
    from privacy_core.models import (
        DetectedEntity,
        EntityCategory,
        RedactionRequest,
        RedactionStrategy,
        RiskLevel,
    )
except ImportError:
    from dataclasses import dataclass
    from enum import Enum

    class RedactionStrategy(str, Enum):
        BLACK_BOX = "BLACK_BOX"
        TAGGED = "TAGGED"
        PARTIAL = "PARTIAL"
        SURROGATE = "SURROGATE"

    class EntityCategory(str, Enum):
        PERSONAL_IDENTIFIER = "PERSONAL_IDENTIFIER"

    class RiskLevel(str, Enum):
        MEDIUM = "MEDIUM"


    @dataclass
    class DetectedEntity:
        id: str
        text: str
        entity_type: str
        category: str
        start_char: int
        end_char: int
        score: float
        risk_level: str

    @dataclass
    class RedactionRequest:
        text: str
        entities: list
        strategy: RedactionStrategy = RedactionStrategy.BLACK_BOX
        selected_entity_ids: list = None

from privacy_core.redaction.redactor import TextRedactor


def create_entity(
    eid: str,
    text: str,
    etype: str,
    start: int,
    end: int,
) -> DetectedEntity:
    return DetectedEntity(
        id=eid,
        text=text,
        entity_type=etype,
        category=EntityCategory.PERSONAL_IDENTIFIER,
        start_char=start,
        end_char=end,
        score=0.95,
        risk_level=RiskLevel.MEDIUM,
    )


def test_redact_black_box():
    redactor = TextRedactor(black_box_char="█")
    text = "Contact John Doe at work."
    # "John Doe" is at 8 to 16
    entity = create_entity("e1", "John Doe", "PERSON", 8, 16)

    req = RedactionRequest(text=text, entities=[entity], strategy=RedactionStrategy.BLACK_BOX)
    resp = redactor.redact(req)

    assert resp.redacted_text == "Contact ████ ███ at work."
    assert resp.redacted_count == 1
    assert len(resp.redacted_text) == len(text)


def test_redact_tagged():
    redactor = TextRedactor()
    text = "SSN is 123-45-6789."
    entity = create_entity("e1", "123-45-6789", "US_SSN", 7, 18)

    req = RedactionRequest(text=text, entities=[entity], strategy=RedactionStrategy.TAGGED)
    resp = redactor.redact(req)

    assert resp.redacted_text == "SSN is [REDACTED: US SSN]."
    assert resp.redacted_count == 1


def test_redact_partial_credit_card():
    redactor = TextRedactor()
    text = "Card 4532-0151-1283-0366 charged."
    entity = create_entity("e1", "4532-0151-1283-0366", "CREDIT_CARD", 5, 24)

    req = RedactionRequest(text=text, entities=[entity], strategy=RedactionStrategy.PARTIAL)
    resp = redactor.redact(req)

    assert resp.redacted_text == "Card ****-****-****-0366 charged."


def test_redact_partial_email():
    redactor = TextRedactor()
    text = "Email john.doe@example.org today."
    entity = create_entity("e1", "john.doe@example.org", "EMAIL_ADDRESS", 6, 26)

    req = RedactionRequest(text=text, entities=[entity], strategy=RedactionStrategy.PARTIAL)
    resp = redactor.redact(req)

    assert "@example.org" in resp.redacted_text
    assert "john.doe" not in resp.redacted_text
    assert "j" in resp.redacted_text.split("@")[0]


def test_redact_partial_phone_and_ssn():
    redactor = TextRedactor()
    text = "Phone +1-555-123-4567, SSN 123-45-6789."
    entities = [
        create_entity("e1", "+1-555-123-4567", "PHONE_NUMBER", 6, 21),
        create_entity("e2", "123-45-6789", "US_SSN", 27, 38),
    ]

    req = RedactionRequest(text=text, entities=[entities[0], entities[1]], strategy=RedactionStrategy.PARTIAL)
    resp = redactor.redact(req)

    assert "(***) ***-**67" in resp.redacted_text
    assert "***-**-6789" in resp.redacted_text


def test_redact_selective_filtering():
    redactor = TextRedactor()
    text = "Doctor Alice Smith treated patient Bob Jones."
    entities = [
        create_entity("e1", "Alice Smith", "PERSON", 7, 18),
        create_entity("e2", "Bob Jones", "PERSON", 35, 44),
    ]

    # Only redact e2 ("Bob Jones"), leave e1 ("Alice Smith") unredacted
    req = RedactionRequest(
        text=text,
        entities=entities,
        strategy=RedactionStrategy.BLACK_BOX,
        selected_entity_ids=["e2"],
    )
    resp = redactor.redact(req)

    assert "Alice Smith" in resp.redacted_text  # Untouched
    assert "Bob Jones" not in resp.redacted_text  # Redacted
    assert "███ █████" in resp.redacted_text
    assert resp.redacted_count == 1
