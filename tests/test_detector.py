"""Unit tests for Hybrid Sensitive Information Detection Engine."""

from privacy_core.detector.pattern_rules import (
    validate_iban,
    validate_luhn,
    validate_phone,
    validate_us_ssn,
)
from privacy_core.detector.presidio_engine import HybridPIIDetector
from privacy_core.models import EntityCategory, RiskLevel


# --- Checksum & Pattern Rule Tests ---

def test_luhn_algorithm_valid():
    # Standard valid test card numbers (test numbers only)
    assert validate_luhn("4532 0151 1283 0366") is True
    assert validate_luhn("4532-0151-1283-0366") is True
    assert validate_luhn("5424000000000007") is True



def test_luhn_algorithm_invalid():
    # Invalid checksum
    assert validate_luhn("4532 0151 1283 0367") is False
    assert validate_luhn("1234") is False  # too short
    assert validate_luhn("abcdefghijklm") is False


def test_iban_validation():
    # Valid test IBANs (e.g. standard sample test IBAN from Wikipedia)
    assert validate_iban("GB82 WEST 1234 5698 7654 32") is True
    # Invalid IBAN
    assert validate_iban("GB82 WEST 1234 5698 7654 33") is False
    assert validate_iban("INVALID_IBAN") is False


def test_us_ssn_validation():
    assert validate_us_ssn("123-45-6789") is True
    # Prohibited prefix 000, 666, 900+
    assert validate_us_ssn("000-12-3456") is False
    assert validate_us_ssn("666-12-3456") is False
    assert validate_us_ssn("950-12-3456") is False


def test_phone_validation():
    assert validate_phone("+1-555-123-4567") is True
    assert validate_phone("(555) 123-4567") is True
    assert validate_phone("invalid-phone") is False


# --- HybridPIIDetector Tests ---

def test_detector_empty_and_whitespace():
    detector = HybridPIIDetector()
    assert detector.detect("") == []
    assert detector.detect("   \n\t  ") == []


def test_detector_credit_card_and_email():
    detector = HybridPIIDetector()
    text = "Please charge 4532-0151-1283-0366 and send invoice to client.billing@example.org"
    entities = detector.detect(text)

    types = [e.entity_type for e in entities]
    assert "CREDIT_CARD" in types
    assert "EMAIL_ADDRESS" in types

    cc_ent = next(e for e in entities if e.entity_type == "CREDIT_CARD")
    assert cc_ent.risk_level == RiskLevel.CRITICAL
    assert cc_ent.category == EntityCategory.FINANCIAL

    email_ent = next(e for e in entities if e.entity_type == "EMAIL_ADDRESS")
    assert email_ent.risk_level == RiskLevel.MEDIUM
    assert email_ent.text == "client.billing@example.org"


def test_detector_ssn_and_name():
    detector = HybridPIIDetector()
    text = "Employee John Doe has SSN 123-45-6789 on record."
    entities = detector.detect(text)

    types = [e.entity_type for e in entities]
    assert "US_SSN" in types
    assert "PERSON" in types

    ssn_ent = next(e for e in entities if e.entity_type == "US_SSN")
    assert ssn_ent.risk_level == RiskLevel.CRITICAL

    name_ent = next(e for e in entities if e.entity_type == "PERSON")
    assert "John Doe" in name_ent.text


def test_detector_api_keys():
    detector = HybridPIIDetector()
    text = "Deploying with AWS access key AKIAIOSFODNN7EXAMPLE into production."
    entities = detector.detect(text)

    assert any(e.entity_type == "API_KEY" for e in entities)
    key_ent = next(e for e in entities if e.entity_type == "API_KEY")
    assert key_ent.risk_level == RiskLevel.CRITICAL
    assert key_ent.category == EntityCategory.SECRET


def test_detector_overlap_resolution():
    detector = HybridPIIDetector()
    # Credit card contains numbers that could match other patterns
    text = "Payment card is 4532-0151-1283-0366."
    entities = detector.detect(text)

    # Must resolve into exactly 1 credit card entity, not overlapping fragments
    assert len(entities) == 1
    assert entities[0].entity_type == "CREDIT_CARD"
    assert entities[0].text == "4532-0151-1283-0366"
