"""Google Gemini Cloud Client Proxy.

Wraps the official google-genai SDK to securely transmit sanitized prompts
containing dummy surrogates and receive model responses.
"""

import logging
import os
from typing import Optional

logger = logging.getLogger(__name__)

# Try importing the official google-genai SDK
try:
    from google import genai
    from google.genai import types
    from google.genai.errors import APIError
    GENAI_AVAILABLE = True
except ImportError:
    genai = None
    types = None
    APIError = Exception
    GENAI_AVAILABLE = False


class GeminiProxyClient:
    """Secure client proxy for Google Gemini API."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_id: str = "gemini-2.5-flash",
        mock_mode: bool = False,
        local_gemma: Optional[object] = None,
    ):
        """Initialize the Gemini client proxy.

        Args:
            api_key: Gemini API key (defaults to GEMINI_API_KEY env var).
            model_id: Target Gemini model identifier (default: gemini-2.5-flash).
            mock_mode: If True, operates in offline simulation mode for testing.
            local_gemma: Optional LiteRTGemmaGenerator for on-device fallback when Gemini fails or is unavailable.
        """
        self.model_id = model_id
        self.api_key = api_key if api_key is not None else os.getenv("GEMINI_API_KEY")
        self.local_gemma = local_gemma
        self.last_provider_used: str = "Unknown"
        self.mock_mode = (
            mock_mode
            or (self.api_key in ("mock", "test", "dummy"))
            or not GENAI_AVAILABLE
        )

        self._client = None
        if not self.mock_mode and self.api_key:
            try:
                # Use v1beta so system instructions and all model features are enabled
                self._client = genai.Client(
                    api_key=self.api_key,
                    http_options={"api_version": "v1beta"},
                )
            except Exception as e:
                logger.warning(f"Failed to initialize Gemini Client with v1beta: {e}. Trying default.")
                try:
                    self._client = genai.Client(api_key=self.api_key)
                except Exception as inner_e:
                    logger.warning(f"Failed to initialize Gemini Client: {inner_e}. Switching to mock mode.")
                    self.mock_mode = True


    @property
    def is_mock(self) -> bool:
        """True if running in mock/offline mode."""
        return self.mock_mode

    def send_sanitized_prompt(
        self,
        sanitized_prompt: str,
        system_instruction: Optional[str] = None,
        temperature: float = 0.2,
    ) -> str:
        """Send a sanitized prompt (dummy data only) to Google Gemini.

        Args:
            sanitized_prompt: The prompt text stripped of all real sensitive PII.
            system_instruction: Optional system instruction for Gemini.
            temperature: Sampling temperature (0.0 to 1.0).

        Returns:
            Generated response string from Gemini (containing dummy data).

        Raises:
            ValueError: If prompt is empty or API key is missing in non-mock mode.
            RuntimeError: If API execution encounters an error.
        """
        if not sanitized_prompt or not sanitized_prompt.strip():
            return ""

        # Offline / Mock Execution
        if self.mock_mode:
            self.last_provider_used = "Offline Mock"
            return self._generate_mock_response(sanitized_prompt)

        gemini_error: Optional[Exception] = None

        # 1. Primary: Google Gemini API Execution
        if self._client:
            try:
                config = None
                prompt_content = sanitized_prompt

                if system_instruction:
                    try:
                        config = types.GenerateContentConfig(
                            system_instruction=system_instruction,
                            temperature=temperature,
                        )
                    except Exception:
                        config = types.GenerateContentConfig(temperature=temperature)
                        prompt_content = f"[Instruction: {system_instruction}]\n\n{sanitized_prompt}"
                else:
                    config = types.GenerateContentConfig(temperature=temperature)

                try:
                    response = self._client.models.generate_content(
                        model=self.model_id,
                        contents=prompt_content,
                        config=config,
                    )
                except Exception as api_err:
                    err_str = str(api_err)
                    if "Developer instruction" in err_str or "v1beta" in err_str:
                        logger.info("Retrying without config system_instruction by inlining into prompt...")
                        fallback_prompt = (
                            f"[Instruction: {system_instruction}]\n\n{sanitized_prompt}"
                            if system_instruction else sanitized_prompt
                        )
                        fallback_config = types.GenerateContentConfig(temperature=temperature)
                        response = self._client.models.generate_content(
                            model=self.model_id,
                            contents=fallback_prompt,
                            config=fallback_config,
                        )
                    else:
                        raise api_err

                self.last_provider_used = f"Google Gemini ({self.model_id})"
                if not response or not response.text:
                    return "No response text received from Gemini."

                return response.text

            except Exception as e:
                gemini_error = e
                logger.warning(f"Gemini API failed ({e}). Checking local Gemma fallback...")
        else:
            gemini_error = ValueError(
                "Gemini API key is not configured. Please set GEMINI_API_KEY in .env."
            )

        # 2. Fallback: Local On-Device Gemma Model
        if self.local_gemma is not None and getattr(self.local_gemma, "is_available", False):
            local_prompt = (
                f"{system_instruction}\n\n{sanitized_prompt}"
                if system_instruction else sanitized_prompt
            )
            local_resp = self.local_gemma.generate_text(local_prompt)
            if local_resp:
                self.last_provider_used = "Local Gemma Model (On-Device Fallback)"
                return local_resp

        # 3. Both Gemini and Local Gemma unavailable/failed
        error_msg = str(gemini_error)
        gemma_reason = ""
        if self.local_gemma is not None and getattr(self.local_gemma, "last_error", None):
            gemma_reason = f" | Local Gemma fallback unavailable: {self.local_gemma.last_error}"

        logger.error(f"Gemini API error: {error_msg}{gemma_reason}")
        if "API_KEY_INVALID" in error_msg or "API key not valid" in error_msg:
            raise ValueError(f"Invalid Gemini API Key. Please verify your credentials.{gemma_reason}")
        elif "429" in error_msg or "RESOURCE_EXHAUSTED" in error_msg:
            raise RuntimeError(f"Gemini API rate limit or quota exceeded. Please try again later.{gemma_reason}")
        elif isinstance(gemini_error, ValueError):
            raise ValueError(f"{error_msg}{gemma_reason}")
        raise RuntimeError(f"Gemini API Error: {error_msg}{gemma_reason}")

    def _generate_mock_response(self, sanitized_prompt: str) -> str:
        """Generate a realistic mock response echoing back the dummy context for testing."""
        lines = sanitized_prompt.strip().split("\n")
        first_line = lines[0] if lines else sanitized_prompt

        return (
            f"I have reviewed the information provided regarding: \"{first_line}\". "
            "Based on the analysis, all recorded details have been verified and processed appropriately."
        )
