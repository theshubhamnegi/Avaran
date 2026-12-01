"""Hybrid PII Detector Engine.

Combines Microsoft Presidio Analyzer and Spacy NLP with deterministic
rules and checksum algorithms (Luhn, Modulo-97, RFC Email, Phone validation).
"""

import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

from privacy_core.detector.pattern_rules import (
    API_KEYS_PATTERNS,
    CREDIT_CARD_CANDIDATE,
    EMAIL_PATTERN,
    IBAN_PATTERN,
    MEDICAL_KEYWORDS,
    PHONE_CANDIDATE,
    US_SSN_PATTERN,
    validate_iban,
    validate_luhn,
    validate_phone,
    validate_us_ssn,
)
from privacy_core.models import DetectedEntity, EntityCategory, RiskLevel

# Try to import Presidio; fallback gracefully if not installed
try:
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    PRESIDIO_AVAILABLE = True
except ImportError:
    PRESIDIO_AVAILABLE = False


# Mapping of entity types to categories and risk levels
ENTITY_TAXONOMY: Dict[str, Tuple[EntityCategory, RiskLevel]] = {
    "CREDIT_CARD": (EntityCategory.FINANCIAL, RiskLevel.CRITICAL),
    "IBAN_CODE": (EntityCategory.FINANCIAL, RiskLevel.CRITICAL),
    "BANK_ACCOUNT": (EntityCategory.FINANCIAL, RiskLevel.CRITICAL),
    "US_SSN": (EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.CRITICAL),
    "PASSPORT": (EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.CRITICAL),
    "SECRET_KEY": (EntityCategory.SECRET, RiskLevel.CRITICAL),
    "API_KEY": (EntityCategory.SECRET, RiskLevel.CRITICAL),
    "MEDICAL": (EntityCategory.MEDICAL, RiskLevel.HIGH),
    "LOCATION": (EntityCategory.LOCATION, RiskLevel.HIGH),
    "ADDRESS": (EntityCategory.LOCATION, RiskLevel.HIGH),
    "PERSON": (EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.MEDIUM),
    "PHONE_NUMBER": (EntityCategory.CONTACT, RiskLevel.MEDIUM),
    "EMAIL_ADDRESS": (EntityCategory.CONTACT, RiskLevel.MEDIUM),
    "IP_ADDRESS": (EntityCategory.SECRET, RiskLevel.LOW),
    "DATE_TIME": (EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.LOW),
    "ORGANIZATION": (EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.LOW),
}


class HybridPIIDetector:
    """Hybrid Sensitive Information Detector."""

    def __init__(self, confidence_threshold: float = 0.50):
        self.confidence_threshold = confidence_threshold
        self.analyzer: Optional[Any] = None

        if PRESIDIO_AVAILABLE:
            try:
                self.analyzer = AnalyzerEngine()
                self._register_custom_recognizers()
            except Exception:
                # If Spacy model en_core_web_sm is not loaded or initialization fails
                self.analyzer = None

    def _register_custom_recognizers(self) -> None:
        """Register custom pattern recognizers into Presidio Analyzer."""
        if not self.analyzer:
            return

        # 1. API Keys Recognizer
        for key_name, pattern_regex in API_KEYS_PATTERNS:
            pattern = Pattern(name=key_name, regex=pattern_regex.pattern, score=0.95)
            recognizer = PatternRecognizer(
                supported_entity="API_KEY",
                patterns=[pattern],
                name=f"{key_name}_recognizer",
            )
            self.analyzer.registry.add_recognizer(recognizer)

        # 2. Medical keywords recognizer
        medical_pattern = Pattern(name="MedicalTerm", regex=MEDICAL_KEYWORDS.pattern, score=0.85)
        medical_recognizer = PatternRecognizer(
            supported_entity="MEDICAL",
            patterns=[medical_pattern],
            name="MedicalKeywordsRecognizer",
        )
        self.analyzer.registry.add_recognizer(medical_recognizer)

    def detect(self, text: str) -> List[DetectedEntity]:
        """Detect all sensitive entities in the provided text.

        Args:
            text: Raw input string to analyze.

        Returns:
            List of DetectedEntity objects, sorted by start_char, with overlaps resolved.
        """
        if not text or not text.strip():
            return []

        candidates: List[DetectedEntity] = []

        # 1. Run deterministic checksum and regex rules
        candidates.extend(self._scan_deterministic_rules(text))

        # 2. Run Presidio Analyzer if available
        if self.analyzer:
            try:
                presidio_results = self.analyzer.analyze(
                    text=text,
                    language="en",
                    score_threshold=self.confidence_threshold,
                )
                for res in presidio_results:
                    entity_type = res.entity_type
                    # If entity_type is already detected deterministically (e.g. credit card / email), skip duplicate
                    extracted_text = text[res.start:res.end]
                    category, risk_level = ENTITY_TAXONOMY.get(
                        entity_type, (EntityCategory.PERSONAL_IDENTIFIER, RiskLevel.MEDIUM)
                    )
                    candidates.append(
                        DetectedEntity(
                            id=f"ent_{uuid.uuid4().hex[:8]}",
                            text=extracted_text,
                            entity_type=entity_type,
                            category=category,
                            start_char=res.start,
                            end_char=res.end,
                            score=round(float(res.score), 2),
                            risk_level=risk_level,
                            metadata={"source": "presidio"},
                        )
                    )
            except Exception:
                pass
        else:
            # Standalone NLP / Regex fallback for names, organizations, and locations
            candidates.extend(self._scan_standalone_nlp_fallback(text))

        # 3. Resolve overlaps and sort
        resolved = self._resolve_overlaps(candidates)
        return resolved

    def _scan_deterministic_rules(self, text: str) -> List[DetectedEntity]:
        """Scan text using deterministic checksums and pattern rules."""
        entities: List[DetectedEntity] = []

        # Credit Cards with Luhn Check
        for match in CREDIT_CARD_CANDIDATE.finditer(text):
            candidate = match.group(0)
            if validate_luhn(candidate):
                entities.append(
                    DetectedEntity(
                        id=f"ent_{uuid.uuid4().hex[:8]}",
                        text=candidate,
                        entity_type="CREDIT_CARD",
                        category=EntityCategory.FINANCIAL,
                        start_char=match.start(),
                        end_char=match.end(),
                        score=1.0,
                        risk_level=RiskLevel.CRITICAL,
                        metadata={"algorithm": "Luhn_verified"},
                    )
                )

        # IBAN with Modulo-97
        for match in IBAN_PATTERN.finditer(text):
            candidate = match.group(0)
            if validate_iban(candidate):
                entities.append(
                    DetectedEntity(
                        id=f"ent_{uuid.uuid4().hex[:8]}",
                        text=candidate,
                        entity_type="IBAN_CODE",
                        category=EntityCategory.FINANCIAL,
                        start_char=match.start(),
                        end_char=match.end(),
                        score=1.0,
                        risk_level=RiskLevel.CRITICAL,
                        metadata={"algorithm": "Modulo97_verified"},
                    )
                )

        # US SSN
        for match in US_SSN_PATTERN.finditer(text):
            candidate = match.group(0)
            if validate_us_ssn(candidate):
                entities.append(
                    DetectedEntity(
                        id=f"ent_{uuid.uuid4().hex[:8]}",
                        text=candidate,
                        entity_type="US_SSN",
                        category=EntityCategory.PERSONAL_IDENTIFIER,
                        start_char=match.start(),
                        end_char=match.end(),
                        score=0.98,
                        risk_level=RiskLevel.CRITICAL,
                        metadata={"rule": "US_SSN"},
                    )
                )

        # Emails
        for match in EMAIL_PATTERN.finditer(text):
            candidate = match.group(0)
            entities.append(
                DetectedEntity(
                    id=f"ent_{uuid.uuid4().hex[:8]}",
                    text=candidate,
                    entity_type="EMAIL_ADDRESS",
                    category=EntityCategory.CONTACT,
                    start_char=match.start(),
                    end_char=match.end(),
                    score=0.95,
                    risk_level=RiskLevel.MEDIUM,
                    metadata={"rule": "RFC5322_Email"},
                )
            )

        # Phone Numbers
        for match in PHONE_CANDIDATE.finditer(text):
            candidate = match.group(0)
            if validate_phone(candidate):
                entities.append(
                    DetectedEntity(
                        id=f"ent_{uuid.uuid4().hex[:8]}",
                        text=candidate,
                        entity_type="PHONE_NUMBER",
                        category=EntityCategory.CONTACT,
                        start_char=match.start(),
                        end_char=match.end(),
                        score=0.90,
                        risk_level=RiskLevel.MEDIUM,
                        metadata={"rule": "Phone_Number"},
                    )
                )

        # API Keys & Secrets
        for key_name, pattern in API_KEYS_PATTERNS:
            for match in pattern.finditer(text):
                candidate = match.group(0)
                entities.append(
                    DetectedEntity(
                        id=f"ent_{uuid.uuid4().hex[:8]}",
                        text=candidate,
                        entity_type="API_KEY",
                        category=EntityCategory.SECRET,
                        start_char=match.start(),
                        end_char=match.end(),
                        score=0.95,
                        risk_level=RiskLevel.CRITICAL,
                        metadata={"key_type": key_name},
                    )
                )

        # Medical Keywords
        for match in MEDICAL_KEYWORDS.finditer(text):
            candidate = match.group(0)
            entities.append(
                DetectedEntity(
                    id=f"ent_{uuid.uuid4().hex[:8]}",
                    text=candidate,
                    entity_type="MEDICAL",
                    category=EntityCategory.MEDICAL,
                    start_char=match.start(),
                    end_char=match.end(),
                    score=0.85,
                    risk_level=RiskLevel.HIGH,
                    metadata={"rule": "Medical_Keyword"},
                )
            )

        return entities

    def _scan_standalone_nlp_fallback(self, text: str) -> List[DetectedEntity]:
        """Lightweight regex pattern recognizers for names and organizations when Presidio is absent."""
        entities: List[DetectedEntity] = []

        # Matches optional Title/Role prefix + Firstname Lastname
        name_pattern = re.compile(
            r"\b(?:(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Employee|Patient|Doctor|Client|User)\s+)?([A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,20})\b"
        )
        for match in name_pattern.finditer(text):
            candidate = match.group(1)
            # Exclude known false positives like days of week, months, locations, and common nouns
            common_non_person = [
                "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
                "January", "February", "March", "April", "May", "June", "July", "August",
                "September", "October", "November", "December",
                "Room", "Street", "Avenue", "Road", "Floor", "Building", "Hall", "Park",
                "Station", "Office", "Center", "Suite", "Standup", "Meeting", "Report",
                "Project", "Conference", "Department", "Team", "Division"
            ]

            if any(term in candidate for term in common_non_person):
                continue

            entities.append(
                DetectedEntity(
                    id=f"ent_{uuid.uuid4().hex[:8]}",
                    text=candidate,
                    entity_type="PERSON",
                    category=EntityCategory.PERSONAL_IDENTIFIER,
                    start_char=match.start(1),
                    end_char=match.end(1),
                    score=0.75,
                    risk_level=RiskLevel.MEDIUM,
                    metadata={"source": "heuristic_nlp"},
                )
            )

        return entities

    def _resolve_overlaps(self, entities: List[DetectedEntity]) -> List[DetectedEntity]:
        """Resolve overlapping entities giving priority to high-specificity and high-risk types."""
        if not entities:
            return []

        # Priority weights for entity types
        type_priority = {
            "CREDIT_CARD": 100,
            "IBAN_CODE": 95,
            "US_SSN": 90,
            "API_KEY": 85,
            "EMAIL_ADDRESS": 80,
            "PHONE_NUMBER": 75,
            "MEDICAL": 70,
            "PERSON": 60,
            "LOCATION": 50,
            "ADDRESS": 50,
            "ORGANIZATION": 40,
            "DEFAULT": 10,
        }

        # Sort by priority desc, score desc, length desc
        def sort_key(ent: DetectedEntity) -> Tuple[int, float, int]:
            priority = type_priority.get(ent.entity_type, 10)
            length = ent.end_char - ent.start_char
            return (priority, ent.score, length)

        sorted_candidates = sorted(entities, key=sort_key, reverse=True)
        accepted: List[DetectedEntity] = []

        for candidate in sorted_candidates:
            # Check overlap with already accepted entities
            overlaps = False
            for accepted_ent in accepted:
                # Two spans overlap if max(start1, start2) < min(end1, end2)
                if max(candidate.start_char, accepted_ent.start_char) < min(candidate.end_char, accepted_ent.end_char):
                    overlaps = True
                    break

            if not overlaps:
                accepted.append(candidate)

        # Return final accepted list ordered by start_char ascending
        accepted.sort(key=lambda e: e.start_char)
        return accepted
