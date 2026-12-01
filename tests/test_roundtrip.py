"""Unit tests for Reversible Prompt Sanitizer & Response Rehydrator Round-Trip."""

from privacy_core.sanitization.local_generator import LocalDummyGenerator
from privacy_core.sanitization.rehydrator import ResponseRehydrator
from privacy_core.sanitization.sanitizer import PromptSanitizer
from privacy_core.sanitization.vault import EphemeralSessionVault


class SimpleEntity:
    def __init__(self, text: str, entity_type: str, start_char: int, end_char: int):
        self.text = text
        self.entity_type = entity_type
        self.start_char = start_char
        self.end_char = end_char


def test_roundtrip_sanitization_and_rehydration():
    vault = EphemeralSessionVault(ttl_seconds=300)
    generator = LocalDummyGenerator()
    sanitizer = PromptSanitizer(vault=vault, generator=generator)
    rehydrator = ResponseRehydrator(vault=vault)

    session_id = "sess_roundtrip_001"
    original_prompt = (
        "Please email Dr. Sarah Connor at sconnor@med.org regarding patient John Doe's treatment."
    )

    # Entities: "Dr. Sarah Connor", "sconnor@med.org", "John Doe"
    entities = [
        SimpleEntity("Dr. Sarah Connor", "PERSON", 13, 29),
        SimpleEntity("sconnor@med.org", "EMAIL_ADDRESS", 33, 48),
        SimpleEntity("John Doe", "PERSON", 67, 75),
    ]

    # 1. Sanitize
    payload = sanitizer.sanitize(original_prompt, entities, session_id)
    sanitized_text = payload.sanitized_text

    # Assert real PII does NOT exist in sanitized prompt
    assert "Dr. Sarah Connor" not in sanitized_text
    assert "sconnor@med.org" not in sanitized_text
    assert "John Doe" not in sanitized_text
    assert payload.entities_replaced == 3

    # Retrieve the dummy values assigned
    dummy_sarah = vault.get_dummy(session_id, "Dr. Sarah Connor")
    dummy_email = vault.get_dummy(session_id, "sconnor@med.org")
    dummy_john = vault.get_dummy(session_id, "John Doe")

    assert dummy_sarah in sanitized_text
    assert dummy_email in sanitized_text
    assert dummy_john in sanitized_text

    # 2. Simulate Gemini's response (which uses the dummy values, including possessive form)
    mock_llm_response = (
        f"I have reviewed {dummy_john}'s records and dispatched an email to {dummy_sarah} "
        f"at {dummy_email}. All lab tests for {dummy_john} are satisfactory."
    )

    # 3. Rehydrate
    rehydrated = rehydrator.rehydrate(mock_llm_response, session_id)
    final_text = rehydrated.rehydrated_text

    # Assert real PII is 100% restored
    assert "John Doe's records" in final_text
    assert "Dr. Sarah Connor" in final_text
    assert "sconnor@med.org" in final_text
    assert "All lab tests for John Doe are satisfactory" in final_text

    # Assert dummy data is completely gone
    assert dummy_sarah not in final_text
    assert dummy_email not in final_text
    assert dummy_john not in final_text

    assert rehydrated.restorations_count >= 3


def test_sanitizer_empty_inputs():
    vault = EphemeralSessionVault(ttl_seconds=300)
    sanitizer = PromptSanitizer(vault=vault)
    rehydrator = ResponseRehydrator(vault=vault)

    payload = sanitizer.sanitize("", [], "sess_empty")
    assert payload.sanitized_text == ""
    assert payload.entities_replaced == 0

    rehydrated = rehydrator.rehydrate("", "sess_empty")
    assert rehydrated.rehydrated_text == ""
    assert rehydrated.restorations_count == 0


def test_consistent_repeated_entities():
    vault = EphemeralSessionVault(ttl_seconds=300)
    sanitizer = PromptSanitizer(vault=vault)
    rehydrator = ResponseRehydrator(vault=vault)

    session_id = "sess_repeat"
    text = "Alice Smith met with Alice Smith again."
    entities = [
        SimpleEntity("Alice Smith", "PERSON", 0, 11),
        SimpleEntity("Alice Smith", "PERSON", 21, 32),
    ]

    payload = sanitizer.sanitize(text, entities, session_id)
    dummy_name = vault.get_dummy(session_id, "Alice Smith")

    # Both occurrences replaced with the exact same dummy
    assert payload.sanitized_text == f"{dummy_name} met with {dummy_name} again."

    # Rehydrate
    rehydrated = rehydrator.rehydrate(payload.sanitized_text, session_id)
    assert rehydrated.rehydrated_text == text


def test_rehydration_first_name_salutation():
    vault = EphemeralSessionVault(ttl_seconds=300)
    rehydrator = ResponseRehydrator(vault=vault)

    sid = "sess_salutation"
    # LLM mapped "krishna" to "John Kelley"
    vault.store_mapping(sid, "krishna", "John Kelley", "PERSON")
    vault.store_mapping(sid, "kishan@gmail.com", "martinezchelsea@example.net", "EMAIL_ADDRESS")

    # LLM responded with only the first name in the salutation ("Hi John,")
    llm_resp = "Subject: Refund Bill\nHi John,\nPlease check the bill sent to martinezchelsea@example.net."
    rehydrated = rehydrator.rehydrate(llm_resp, sid)

    assert "Hi Krishna," in rehydrated.rehydrated_text or "Hi krishna," in rehydrated.rehydrated_text
    assert "kishan@gmail.com" in rehydrated.rehydrated_text
    assert "John" not in rehydrated.rehydrated_text

