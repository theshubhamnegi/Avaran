"""Prompt Sanitizer Engine.

Replaces sensitive entities with dummy surrogates in back-to-front order
to preserve character offsets, and registers mappings in the Ephemeral Vault.
"""

from typing import Dict, List, Optional

try:
    from privacy_core.models import DetectedEntity, SanitizedPayload
except ImportError:
    from dataclasses import dataclass

    @dataclass
    class SanitizedPayload:
        session_id: str
        original_text: str
        sanitized_text: str
        entities_replaced: int
        mapping_table: Dict[str, str]

from privacy_core.sanitization.local_generator import LocalDummyGenerator
from privacy_core.sanitization.vault import EphemeralSessionVault


class PromptSanitizer:
    """Sanitizes prompts and documents by replacing PII with local dummy surrogates."""

    def __init__(
        self,
        vault: EphemeralSessionVault,
        generator: Optional[LocalDummyGenerator] = None,
    ):
        self.vault = vault
        self.generator = generator or LocalDummyGenerator()

    def sanitize(
        self,
        text: str,
        entities: List,
        session_id: str,
    ) -> SanitizedPayload:
        """Sanitize text by replacing sensitive entities with synthetic surrogates.

        Args:
            text: Raw prompt or document text.
            entities: Detected entities with start_char and end_char.
            session_id: Unique session ID.

        Returns:
            SanitizedPayload with sanitized text and dummy->original mapping table.
        """
        if not text or not entities:
            return SanitizedPayload(
                session_id=session_id,
                original_text=text or "",
                sanitized_text=text or "",
                entities_replaced=0,
                mapping_table={},
            )

        # 1. Determine surrogate for each unique original entity
        unmapped_entities = []
        for ent in entities:
            orig_text = ent.text if hasattr(ent, "text") else ent.get("text", "")
            if not self.vault.get_dummy(session_id, orig_text):
                unmapped_entities.append(ent)

        if unmapped_entities:
            generated_surrogates = self.generator.generate_surrogates(
                unmapped_entities, text_context=text
            )
            for ent in unmapped_entities:
                orig_text = ent.text if hasattr(ent, "text") else ent.get("text", "")
                etype = ent.entity_type if hasattr(ent, "entity_type") else ent.get("entity_type", "UNKNOWN")
                dummy = generated_surrogates.get(orig_text)
                if dummy:
                    self.vault.store_mapping(session_id, orig_text, dummy, etype)

        # 2. Sort entities by start_char in descending order (back-to-front)
        def get_start(ent) -> int:
            return ent.start_char if hasattr(ent, "start_char") else ent.get("start_char", 0)

        def get_end(ent) -> int:
            return ent.end_char if hasattr(ent, "end_char") else ent.get("end_char", 0)

        def get_text(ent) -> str:
            return ent.text if hasattr(ent, "text") else ent.get("text", "")

        sorted_entities = sorted(entities, key=get_start, reverse=True)

        # 3. Perform string replacements from back to front
        sanitized = text
        replaced_count = 0
        seen_spans = set()

        for ent in sorted_entities:
            start = get_start(ent)
            end = get_end(ent)
            orig = get_text(ent)

            # Prevent duplicate overlapping replacements on the exact same span
            span_key = (start, end)
            if span_key in seen_spans:
                continue
            seen_spans.add(span_key)

            dummy = self.vault.get_dummy(session_id, orig)
            if dummy:
                sanitized = sanitized[:start] + dummy + sanitized[end:]
                replaced_count += 1

        mapping_table = self.vault.get_session_mappings(session_id)

        return SanitizedPayload(
            session_id=session_id,
            original_text=text,
            sanitized_text=sanitized,
            entities_replaced=replaced_count,
            mapping_table=mapping_table,
        )
