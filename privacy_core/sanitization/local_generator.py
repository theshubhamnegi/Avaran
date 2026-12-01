"""Local AI Dummy Data Generator.

Generates realistic, context-aware synthetic surrogates using on-device
LiteRT-LM (Gemma 2B) with a seamless, resilient Faker-based fallback engine.
"""

import json
import logging
import os
import random
import re
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# Try importing Faker; fallback to curated dictionaries if not installed
try:
    from faker import Faker
    FAKER_AVAILABLE = True
except ImportError:
    FAKER_AVAILABLE = False


# Curated synthetic medical terms
SYNTHETIC_MEDICAL_TERMS = [
    "Mild Seasonal Rhinitis",
    "Vitamin D Deficiency",
    "Minor Sprain",
    "Tension Headache",
    "Routine Wellness Checkup",
    "Slight Iron Deficiency",
    "Contact Dermatitis",
]


class FakerDummyGenerator:
    """Generates synthetic surrogates using Faker with fallback dictionaries."""

    def __init__(self, seed: Optional[int] = None):
        self._faker = Faker() if FAKER_AVAILABLE else None
        if self._faker and seed is not None:
            self._faker.seed_instance(seed)

        self._local_cache: Dict[str, str] = {}

    def generate(self, entity_type: str, original_value: str) -> str:
        """Generate a realistic surrogate matching the entity type and format.

        Args:
            entity_type: Category/Type string (e.g. PERSON, CREDIT_CARD).
            original_value: Original sensitive string.

        Returns:
            Realistic dummy surrogate string.
        """
        if original_value in self._local_cache:
            return self._local_cache[original_value]

        surrogate = self._create_surrogate(entity_type, original_value)
        self._local_cache[original_value] = surrogate
        return surrogate

    def _create_surrogate(self, entity_type: str, original: str) -> str:
        t = entity_type.upper()

        is_single_word = len(original.strip().split()) == 1

        if self._faker:
            if t in ("PERSON", "NAME"):
                return self._faker.first_name() if is_single_word else self._faker.name()
            elif t in ("EMAIL_ADDRESS", "EMAIL"):
                return self._faker.safe_email()

            elif t in ("PHONE_NUMBER", "PHONE"):
                # Preserve rough formatting if possible
                return f"+1-555-{random.randint(100, 999):03d}-{random.randint(1000, 9999):04d}"
            elif t in ("CREDIT_CARD",):
                return self._faker.credit_card_number()
            elif t in ("LOCATION", "ADDRESS"):
                return self._faker.address().replace("\n", ", ")
            elif t in ("IBAN_CODE", "BANK_ACCOUNT"):
                return self._faker.bban()
            elif t in ("US_SSN", "SSN"):
                return f"9{random.randint(10, 99):02d}-{random.randint(10, 99):02d}-{random.randint(1000, 9999):04d}"
            elif t in ("ORGANIZATION", "COMPANY"):
                return self._faker.company()
            elif t in ("API_KEY", "SECRET_KEY", "SECRET"):
                return f"DUMMY_KEY_{''.join(random.choices('0123456789ABCDEF', k=24))}"
            elif t in ("MEDICAL", "DIAGNOSIS"):
                return random.choice(SYNTHETIC_MEDICAL_TERMS)

        # Fallback when Faker is not yet installed
        return self._create_dictionary_fallback(t, original)

    def _create_dictionary_fallback(self, t: str, original: str) -> str:
        is_single_word = len(original.strip().split()) == 1
        first_names = ["Marcus", "David", "Elena", "Sarah", "Alex", "Jordan", "Taylor", "Morgan"]
        last_names = ["Vance", "Miller", "Chen", "Novak", "Patel", "Johnson", "Smith", "Taylor"]

        if t in ("PERSON", "NAME"):
            if is_single_word:
                return random.choice(first_names)
            return f"{random.choice(first_names)} {random.choice(last_names)}"

        elif t in ("EMAIL_ADDRESS", "EMAIL"):
            return f"user.{random.randint(100, 999)}@example.com"
        elif t in ("PHONE_NUMBER", "PHONE"):
            return f"+1-555-01{random.randint(10, 99):02d}"
        elif t in ("CREDIT_CARD",):
            return "4000-1234-5678-9010"
        elif t in ("LOCATION", "ADDRESS"):
            return "100 Innovation Way, Suite 400, Chicago, IL"
        elif t in ("IBAN_CODE", "BANK_ACCOUNT"):
            return "GB29NWBK60161331926819"
        elif t in ("US_SSN", "SSN"):
            return f"900-{random.randint(10, 99):02d}-{random.randint(1000, 9999):04d}"
        elif t in ("MEDICAL", "DIAGNOSIS"):
            return random.choice(SYNTHETIC_MEDICAL_TERMS)
        elif t in ("API_KEY", "SECRET_KEY", "SECRET"):
            return "DUMMY_KEY_0000000000000000"
        elif t in ("ORGANIZATION", "COMPANY"):
            return "Apex Technologies Corp"

        return f"Dummy_{t}"


class LiteRTGemmaGenerator:
    """LiteRT-LM Gemma on-device surrogate generator and fallback LLM."""

    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path or os.getenv("LITERT_GEMMA_MODEL_PATH") or self._auto_discover_model()
        self._model = None
        self._backend_type: Optional[str] = None  # "litert_lm" or "mediapipe"
        self._is_ready = False
        self.last_error: Optional[str] = None

        if self.model_path and os.path.exists(self.model_path):
            self._initialize_model()
        elif self.model_path:
            self.last_error = f"Model file not found: {self.model_path}"
        else:
            self.last_error = "No local Gemma model file found in models/."

    @staticmethod
    def _auto_discover_model() -> Optional[str]:
        """Auto-discover a local Gemma model file inside the models/ directory."""
        models_dir = os.path.join(os.getcwd(), "models")
        if not os.path.isdir(models_dir):
            return None
        files = sorted(os.listdir(models_dir))
        # Prioritize .litertlm (native LiteRT-LM format) before legacy .bin/.task
        for ext in (".litertlm", ".litert", ".task", ".bin"):
            for fname in files:
                if fname.endswith(ext):
                    return os.path.join(models_dir, fname)
        return None

    def _initialize_model(self) -> None:
        """Attempt to load LiteRT-LM or MediaPipe GenAI LLM inference engine."""
        # 1. Try LiteRT-LM (litert-lm-api)
        try:
            import litert_lm

            fname_lower = os.path.basename(self.model_path).lower()
            if "_intel" in fname_lower or "_npu" in fname_lower:
                backend_factories = [litert_lm.Backend.NPU, litert_lm.Backend.CPU, litert_lm.Backend.GPU]
            else:
                backend_factories = [litert_lm.Backend.CPU, litert_lm.Backend.GPU, litert_lm.Backend.NPU]

            last_litert_err = None
            for factory in backend_factories:
                try:
                    backend = factory()
                    self._model = litert_lm.Engine(self.model_path, backend=backend)
                    self._backend_type = "litert_lm"
                    self._is_ready = True
                    self.last_error = None
                    logger.info(f"LiteRT-LM Gemma model loaded from {self.model_path} using {backend}.")
                    return
                except Exception as be_err:
                    last_litert_err = be_err

            if last_litert_err is not None:
                raise last_litert_err
        except ImportError:
            pass
        except Exception as e:
            self.last_error = f"LiteRT-LM init error: {e}"
            logger.warning(f"LiteRT-LM init failed ({e}).")

        # 2. Try MediaPipe GenAI Tasks LLM Inference
        try:
            from mediapipe.tasks.python.genai import llm_inference

            options = llm_inference.LlmInferenceOptions(
                model_path=self.model_path,
                max_tokens=256,
                temperature=0.2,
            )
            self._model = llm_inference.LlmInference.create_from_options(options)
            self._backend_type = "mediapipe"
            self._is_ready = True
            self.last_error = None
            logger.info(f"MediaPipe Gemma model loaded successfully from {self.model_path}.")
            return
        except ImportError:
            if not self.last_error:
                self.last_error = (
                    "Neither 'litert-lm-api' nor 'mediapipe.tasks.python.genai' is installed. "
                    "Install with: pip install litert-lm-api"
                )
        except Exception as e:
            self.last_error = f"MediaPipe init error: {e}"
            logger.warning(f"Could not initialize Gemma model ({e}).")

        self._model = None
        self._is_ready = False

    @property
    def is_available(self) -> bool:
        return self._is_ready and self._model is not None

    def generate_text(self, prompt: str) -> Optional[str]:
        """Run general text generation on the local Gemma model."""
        if not self.is_available:
            return None
        try:
            if self._backend_type == "litert_lm":
                if hasattr(self._model, "create_conversation"):
                    with self._model.create_conversation() as conv:
                        resp = conv.send_message(prompt)
                        if isinstance(resp, dict):
                            content = resp.get("content", [])
                            if content and isinstance(content, list):
                                return content[0].get("text", str(resp))
                        return str(resp)
                return self._model.generate(prompt)
            return self._model.generate_response(prompt)
        except Exception as e:
            logger.warning(f"Local Gemma inference failed: {e}")
            return None

    def generate_surrogates(
        self,
        entities: List[Dict[str, str]],
        text_context: str = "",
    ) -> Optional[Dict[str, str]]:
        """Query on-device Gemma to generate JSON replacements."""
        if not self.is_available:
            return None

        prompt = (
            "You are an on-device data anonymizer. Given these sensitive entities and their context, "
            "generate realistic synthetic fake replacements of the exact same type and format.\n"
            "Return ONLY a valid JSON object mapping each original text to its synthetic replacement.\n\n"
            f"Context: \"{text_context[:500]}\"\n"
            f"Entities: {json.dumps(entities)}\n\n"
            "JSON Output:"
        )

        raw_output = self.generate_text(prompt)
        if raw_output:
            try:
                json_match = re.search(r"\{.*?\}", raw_output, re.DOTALL)
                if json_match:
                    return json.loads(json_match.group(0))
            except Exception as e:
                logger.warning(f"LiteRT Gemma JSON parse failed: {e}")

        return None


class LocalDummyGenerator:
    """Unified Local Dummy Generator with LiteRT Gemma and Faker fallback."""

    def __init__(self, litert_model_path: Optional[str] = None):
        self.litert_engine = LiteRTGemmaGenerator(litert_model_path)
        self.faker_engine = FakerDummyGenerator()

    @property
    def is_using_litert(self) -> bool:
        """True if on-device LiteRT Gemma is currently active."""
        return self.litert_engine.is_available

    @property
    def active_backend_name(self) -> str:
        """Human-readable name of active generator backend."""
        if self.is_using_litert:
            return "LiteRT-LM (Gemma 2B On-Device)"
        return "Faker Resilient Engine (Local)"

    def generate_surrogates(
        self,
        entities: list,
        text_context: str = "",
    ) -> Dict[str, str]:
        """Generate surrogate dummy replacements for detected entities.

        Args:
            entities: List of DetectedEntity objects or entity dicts.
            text_context: Surrounding document context.

        Returns:
            Dictionary mapping {original_value: dummy_value}.
        """
        if not entities:
            return {}

        results: Dict[str, str] = {}

        # Format entities for potential LiteRT prompt
        entities_payload = []
        for ent in entities:
            text = ent.text if hasattr(ent, "text") else ent.get("text", "")
            etype = ent.entity_type if hasattr(ent, "entity_type") else ent.get("entity_type", "UNKNOWN")
            entities_payload.append({"text": text, "type": etype})

        # 1. Try LiteRT Gemma if available
        if self.litert_engine.is_available:
            gemma_results = self.litert_engine.generate_surrogates(entities_payload, text_context)
            if gemma_results:
                results.update(gemma_results)

        # 2. For any entity not resolved by LiteRT (or if LiteRT is inactive), use Faker
        for ent in entities:
            text = ent.text if hasattr(ent, "text") else ent.get("text", "")
            etype = ent.entity_type if hasattr(ent, "entity_type") else ent.get("entity_type", "UNKNOWN")

            if text not in results:
                results[text] = self.faker_engine.generate(etype, text)

        return results
