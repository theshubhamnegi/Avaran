"""Unit tests for Google Gemini Cloud Client Proxy."""

try:
    import pytest
except ImportError:
    pytest = None

from privacy_core.llm.gemini_client import GeminiProxyClient




def test_gemini_client_mock_mode_flag():
    client = GeminiProxyClient(mock_mode=True)
    assert client.is_mock is True
    assert client.model_id == "gemini-2.5-flash"


def test_gemini_client_mock_key():
    client = GeminiProxyClient(api_key="mock")
    assert client.is_mock is True


def test_gemini_client_mock_response():
    client = GeminiProxyClient(mock_mode=True)
    prompt = "Review patient record for David Miller with account 123456."
    response = client.send_sanitized_prompt(prompt)

    assert isinstance(response, str)
    assert len(response) > 0
    assert "David Miller" in response


def test_gemini_client_empty_prompt():
    client = GeminiProxyClient(mock_mode=True)
    assert client.send_sanitized_prompt("") == ""
    assert client.send_sanitized_prompt("   ") == ""


def test_gemini_client_missing_key_in_real_mode():
    # If API key is empty and mock_mode is False, and genai is available:
    client = GeminiProxyClient(api_key="", mock_mode=False)
    if not client.is_mock and pytest is not None:
        with pytest.raises(ValueError):
            client.send_sanitized_prompt("Test prompt")


def test_gemini_client_falls_back_to_local_gemma():
    class FakeLocalGemma:
        is_available = True
        def generate_text(self, prompt: str) -> str:
            return f"LOCAL_GEMMA_REPLY: {prompt}"

    # No Gemini API key -> should automatically use local_gemma fallback
    client = GeminiProxyClient(api_key="", mock_mode=False, local_gemma=FakeLocalGemma())
    if not client.is_mock:
        resp = client.send_sanitized_prompt("Hello sanitized world")
        assert "LOCAL_GEMMA_REPLY" in resp
        assert "Local Gemma" in client.last_provider_used

