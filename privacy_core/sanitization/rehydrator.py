"""Response Rehydrator Engine.

Restores real sensitive data into the LLM response by mapping dummy surrogates
back to their original values with boundary and possessive preservation.
"""

import re
from typing import Dict, List, Optional

try:
    from privacy_core.models import RehydratedResponse
except ImportError:
    from dataclasses import dataclass

    @dataclass
    class RehydratedResponse:
        raw_llm_response: str
        rehydrated_text: str
        restorations_count: int
        restored_entities: List[str]

from privacy_core.sanitization.vault import EphemeralSessionVault


class ResponseRehydrator:
    """Restores real sensitive entities into raw LLM responses."""

    def __init__(self, vault: EphemeralSessionVault):
        self.vault = vault

    def rehydrate(self, raw_response: str, session_id: str) -> RehydratedResponse:
        """Rehydrate the LLM response by replacing dummy data with original values.

        Args:
            raw_response: The text response received from Gemini containing dummy data.
            session_id: Session identifier.

        Returns:
            RehydratedResponse with original PII restored.
        """
        if not raw_response or not session_id:
            return RehydratedResponse(
                raw_llm_response=raw_response or "",
                rehydrated_text=raw_response or "",
                restorations_count=0,
                restored_entities=[],
            )

        mappings = self.vault.get_session_mappings(session_id)
        if not mappings:
            return RehydratedResponse(
                raw_llm_response=raw_response,
                rehydrated_text=raw_response,
                restorations_count=0,
                restored_entities=[],
            )

        # Sort dummy tokens by length descending (longest first)
        # to prevent prefix/substring collisions (e.g. 'John Miller' before 'John')
        sorted_dummies = sorted(mappings.keys(), key=len, reverse=True)

        rehydrated = raw_response
        restorations_count = 0
        restored_entities = []

        for dummy in sorted_dummies:
            original = mappings[dummy]

            # 1. Handle possessive form: e.g. "Dummy's" -> "Original's"
            possessive_pattern = re.compile(
                r"(?<!\w)" + re.escape(dummy) + r"('s|’s)(?!\w)",
                re.IGNORECASE,
            )
            matches_possessive = list(possessive_pattern.finditer(rehydrated))
            if matches_possessive:
                rehydrated = possessive_pattern.sub(f"{original}'s", rehydrated)
                restorations_count += len(matches_possessive)
                if original not in restored_entities:
                    restored_entities.append(original)

            # 2. Standard boundary match: handles quotes, punctuation, brackets
            standard_pattern = re.compile(
                r"(?<![\w@])" + re.escape(dummy) + r"(?![\w@])",
                re.IGNORECASE,
            )
            matches_standard = list(standard_pattern.finditer(rehydrated))
            if matches_standard:
                rehydrated = standard_pattern.sub(original, rehydrated)
                restorations_count += len(matches_standard)
                if original not in restored_entities:
                    restored_entities.append(original)

        # Pass 2: Name Component Decomposition
        # If the LLM referred to a person using only their first name (e.g. "Hi John,"
        # from full dummy "John Kelley"), rehydrate that first name back to original.
        for dummy in sorted_dummies:
            original = mappings[dummy]
            dummy_parts = dummy.strip().split()
            orig_parts = original.strip().split()

            # Check if dummy looks like a multi-token name (e.g. "John Kelley")
            if len(dummy_parts) >= 2 and all(p.isalpha() and len(p) >= 2 for p in dummy_parts):
                dummy_first = dummy_parts[0]
                dummy_last = dummy_parts[-1]

                orig_first = orig_parts[0]
                orig_last = orig_parts[-1] if len(orig_parts) >= 2 else orig_parts[0]

                # Match first name possessive (e.g. "John's" -> "Krishna's")
                fn_possessive = re.compile(r"(?<![\w@])" + re.escape(dummy_first) + r"('s|’s)(?![\w@])")
                matches_fn_pos = list(fn_possessive.finditer(rehydrated))
                if matches_fn_pos:
                    rep_name = orig_first.capitalize() if dummy_first[0].isupper() else orig_first
                    rehydrated = fn_possessive.sub(f"{rep_name}'s", rehydrated)
                    restorations_count += len(matches_fn_pos)
                    if orig_first not in restored_entities:
                        restored_entities.append(orig_first)

                # Match standalone first name (e.g. "Hi John," -> "Hi Krishna,")
                fn_pattern = re.compile(r"(?<![\w@])" + re.escape(dummy_first) + r"(?![\w@])")
                matches_fn = list(fn_pattern.finditer(rehydrated))
                if matches_fn:
                    rep_name = orig_first.capitalize() if dummy_first[0].isupper() else orig_first
                    rehydrated = fn_pattern.sub(rep_name, rehydrated)
                    restorations_count += len(matches_fn)
                    if orig_first not in restored_entities:
                        restored_entities.append(orig_first)

                # Match standalone last name (e.g. "Mr. Kelley" -> "Mr. Sharma")
                ln_pattern = re.compile(r"(?<![\w@])" + re.escape(dummy_last) + r"(?![\w@])")
                matches_ln = list(ln_pattern.finditer(rehydrated))
                if matches_ln:
                    rep_last = orig_last.capitalize() if dummy_last[0].isupper() else orig_last
                    rehydrated = ln_pattern.sub(rep_last, rehydrated)
                    restorations_count += len(matches_ln)
                    if orig_last not in restored_entities:
                        restored_entities.append(orig_last)

        return RehydratedResponse(

            raw_llm_response=raw_response,
            rehydrated_text=rehydrated,
            restorations_count=restorations_count,
            restored_entities=restored_entities,
        )
