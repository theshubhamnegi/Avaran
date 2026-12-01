"""Permanent Text Redaction Engine.

Supports Black-Box masking (████), Tagged placeholders ([REDACTED: TYPE]),
Partial masking (e.g., ***-**-1234), and selective user entity filtering.
"""

import re
from typing import List, Optional

try:
    from privacy_core.models import (
        DetectedEntity,
        RedactionRequest,
        RedactionResponse,
        RedactionStrategy,
    )
except ImportError:
    from dataclasses import dataclass
    from enum import Enum

    class RedactionStrategy(str, Enum):
        BLACK_BOX = "BLACK_BOX"
        TAGGED = "TAGGED"
        PARTIAL = "PARTIAL"
        SURROGATE = "SURROGATE"

    @dataclass
    class RedactionRequest:
        text: str
        entities: List
        strategy: RedactionStrategy = RedactionStrategy.BLACK_BOX
        selected_entity_ids: Optional[List[str]] = None

    @dataclass
    class RedactionResponse:
        redacted_text: str
        redacted_count: int
        strategy_used: RedactionStrategy


class TextRedactor:
    """Applies permanent redactions to documents and strings."""

    def __init__(self, black_box_char: str = "█"):
        self.black_box_char = black_box_char

    def redact(self, request: RedactionRequest) -> RedactionResponse:
        """Redact text based on the requested strategy and selected entity IDs.

        Args:
            request: RedactionRequest with text, entities, strategy, and optional IDs.

        Returns:
            RedactionResponse containing redacted text and statistics.
        """
        text = request.text or ""
        entities = request.entities or []
        strategy = request.strategy or RedactionStrategy.BLACK_BOX

        if not text or not entities:
            return RedactionResponse(
                redacted_text=text,
                redacted_count=0,
                strategy_used=strategy,
            )

        # 1. Filter entities if selected_entity_ids is provided
        if request.selected_entity_ids is not None:
            selected_ids = set(request.selected_entity_ids)
            filtered_entities = [
                e for e in entities
                if (e.id if hasattr(e, "id") else e.get("id")) in selected_ids
            ]
        else:
            filtered_entities = list(entities)

        if not filtered_entities:
            return RedactionResponse(
                redacted_text=text,
                redacted_count=0,
                strategy_used=strategy,
            )

        # 2. Sort entities by start_char descending (back-to-front)
        def get_start(ent) -> int:
            return ent.start_char if hasattr(ent, "start_char") else ent.get("start_char", 0)

        def get_end(ent) -> int:
            return ent.end_char if hasattr(ent, "end_char") else ent.get("end_char", 0)

        def get_text(ent) -> str:
            return ent.text if hasattr(ent, "text") else ent.get("text", "")

        def get_type(ent) -> str:
            return ent.entity_type if hasattr(ent, "entity_type") else ent.get("entity_type", "SENSITIVE")

        sorted_entities = sorted(filtered_entities, key=get_start, reverse=True)

        # 3. Perform string replacements from back to front
        redacted_text = text
        redacted_count = 0
        seen_spans = set()

        for ent in sorted_entities:
            start = get_start(ent)
            end = get_end(ent)
            orig = get_text(ent)
            etype = get_type(ent)

            span_key = (start, end)
            if span_key in seen_spans:
                continue
            seen_spans.add(span_key)

            replacement = self._generate_replacement(orig, etype, strategy)
            redacted_text = redacted_text[:start] + replacement + redacted_text[end:]
            redacted_count += 1

        return RedactionResponse(
            redacted_text=redacted_text,
            redacted_count=redacted_count,
            strategy_used=strategy,
        )

    def _generate_replacement(
        self,
        original: str,
        entity_type: str,
        strategy: RedactionStrategy,
    ) -> str:
        """Compute the replacement text according to the selected strategy."""
        if strategy == RedactionStrategy.BLACK_BOX:
            # Replace characters while preserving original length and whitespace
            return "".join(" " if c in " \t\r\n" else self.black_box_char for c in original)

        elif strategy == RedactionStrategy.TAGGED:
            clean_type = entity_type.upper().replace("_", " ")
            return f"[REDACTED: {clean_type}]"

        elif strategy == RedactionStrategy.PARTIAL:
            return self._partial_mask(original, entity_type)

        # Default fallback
        return "".join(self.black_box_char for _ in original)

    def _partial_mask(self, original: str, entity_type: str) -> str:
        """Apply contextual partial masking."""
        t = entity_type.upper()

        # Credit card: keep last 4 digits
        if "CREDIT_CARD" in t or "CARD" in t:
            digits = re.sub(r"\D", "", original)
            last4 = digits[-4:] if len(digits) >= 4 else digits
            return f"****-****-****-{last4}"

        # SSN: keep last 4 digits
        if "SSN" in t:
            clean = re.sub(r"\D", "", original)
            last4 = clean[-4:] if len(clean) >= 4 else clean
            return f"***-**-{last4}"

        # Email: mask user portion
        if "EMAIL" in t and "@" in original:
            parts = original.split("@", 1)
            user, domain = parts[0], parts[1]
            if len(user) <= 2:
                masked_user = "*" * len(user)
            else:
                masked_user = user[0] + ("*" * (len(user) - 2)) + user[-1]
            return f"{masked_user}@{domain}"

        # Phone: keep last 2 digits
        if "PHONE" in t:
            digits = re.sub(r"\D", "", original)
            last2 = digits[-2:] if len(digits) >= 2 else digits
            return f"(***) ***-**{last2}"

        # Generic string: mask first 60% of characters
        length = len(original)
        if length <= 3:
            return "*" * length
        mask_len = int(round(length * 0.6))
        return ("*" * mask_len) + original[mask_len:]
