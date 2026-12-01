"""Unit tests for LiteRT Gemma & Fallback Dummy Generator."""

from privacy_core.sanitization.local_generator import (
    FakerDummyGenerator,
    LocalDummyGenerator,
)


class MockEntity:
    def __init__(self, text: str, entity_type: str):
        self.text = text
        self.entity_type = entity_type


def test_faker_dummy_generator_types():
    gen = FakerDummyGenerator(seed=42)

    person = gen.generate("PERSON", "Alice Smith")
    assert person != "Alice Smith"
    assert len(person) > 3

    email = gen.generate("EMAIL_ADDRESS", "real_alice@secret.com")
    assert email != "real_alice@secret.com"
    assert "@" in email

    phone = gen.generate("PHONE_NUMBER", "+1-555-123-4567")
    assert phone != "+1-555-123-4567"
    assert "555" in phone or len(phone) >= 10

    card = gen.generate("CREDIT_CARD", "4532015112830366")
    assert card != "4532015112830366"
    assert any(c.isdigit() for c in card)

    ssn = gen.generate("US_SSN", "123-45-6789")
    assert ssn != "123-45-6789"

    medical = gen.generate("MEDICAL", "Chemotherapy")
    assert medical != "Chemotherapy"


def test_faker_dummy_generator_consistency():
    gen = FakerDummyGenerator(seed=123)
    orig = "Dr. John Watson"

    dummy1 = gen.generate("PERSON", orig)
    dummy2 = gen.generate("PERSON", orig)

    # Identical original entity must produce identical surrogate within the same session
    assert dummy1 == dummy2


def test_local_dummy_generator_fallback():
    # Non-existent model path triggers safe fallback
    generator = LocalDummyGenerator(litert_model_path="non_existent/path/to/model.bin")

    assert generator.is_using_litert is False
    assert "Faker" in generator.active_backend_name

    entities = [
        MockEntity("Dr. Robert Bruce", "PERSON"),
        MockEntity("secret@corp.org", "EMAIL_ADDRESS"),
    ]

    surrogates = generator.generate_surrogates(entities, "Context string")
    assert "Dr. Robert Bruce" in surrogates
    assert "secret@corp.org" in surrogates
    assert surrogates["Dr. Robert Bruce"] != "Dr. Robert Bruce"
    assert "@" in surrogates["secret@corp.org"]


def test_local_dummy_generator_empty():
    generator = LocalDummyGenerator()
    assert generator.generate_surrogates([]) == {}
