"""Text Ingestion and Encoding Normalization Module.

Handles direct string normalization, multi-encoding .txt file decoding,
and SHA-256 document fingerprinting.
"""

import hashlib
import re
from typing import Optional

# Zero-width and non-printing invisible characters to clean
ZERO_WIDTH_CHARS = re.compile(r"[\ufeff\u200b\u200c\u200d\u2060]")


def normalize_text(raw_text: Optional[str]) -> str:
    """Normalize line endings and clean invisible zero-width characters.

    Args:
        raw_text: The input string (e.g. from a user prompt or text area).

    Returns:
        Normalized text with Unix-style line breaks (\\n) and without invisible characters.
    """
    if not raw_text:
        return ""

    # Normalize line breaks: convert CRLF and lone CR to \n
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")

    # Strip zero-width invisible characters and BOM
    text = ZERO_WIDTH_CHARS.sub("", text)

    return text


def read_uploaded_txt(file_bytes: bytes) -> str:
    """Safely decode uploaded .txt file bytes using multi-encoding fallback.

    Attempts decoding sequentially:
    1. UTF-8 (with BOM handling)
    2. UTF-16
    3. Latin-1 (ISO-8859-1)
    4. CP1252 (Windows Western)

    Args:
        file_bytes: Raw bytes from the uploaded file.

    Returns:
        Normalized decoded string.

    Raises:
        ValueError: If file_bytes is empty or cannot be decoded.
    """
    if not file_bytes:
        return ""

    encodings = ["utf-8-sig", "utf-8", "utf-16", "latin-1", "cp1252"]

    for enc in encodings:
        try:
            decoded = file_bytes.decode(enc)
            return normalize_text(decoded)
        except (UnicodeDecodeError, UnicodeError):
            continue

    raise ValueError("Unable to decode uploaded file with supported encodings (UTF-8, UTF-16, Latin-1, CP1252).")


def compute_document_hash(text: str) -> str:
    """Compute deterministic SHA-256 hexadecimal hash for text audit trailing.

    Args:
        text: The text string to hash.

    Returns:
        64-character SHA-256 hexadecimal string.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_context_snippet(text: str, start_char: int, end_char: int, window: int = 40) -> str:
    """Extract a small window of surrounding context for a detected entity.

    Args:
        text: The full source document text.
        start_char: Start character index of the entity.
        end_char: End character index of the entity.
        window: Number of characters before and after to include.

    Returns:
        Surrounding context snippet with ellipses if truncated.
    """
    prefix_start = max(0, start_char - window)
    suffix_end = min(len(text), end_char + window)

    prefix = "..." if prefix_start > 0 else ""
    suffix = "..." if suffix_end < len(text) else ""

    return f"{prefix}{text[prefix_start:suffix_end]}{suffix}"
