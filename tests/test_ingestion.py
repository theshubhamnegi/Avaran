"""Unit tests for Text Ingestion and Encoding Normalizer."""

import hashlib


from privacy_core.ingestion import (
    compute_document_hash,
    extract_context_snippet,
    normalize_text,
    read_uploaded_txt,
)


def test_normalize_text_crlf():
    raw = "Line 1\r\nLine 2\rLine 3\nLine 4"
    normalized = normalize_text(raw)
    assert normalized == "Line 1\nLine 2\nLine 3\nLine 4"


def test_normalize_text_zero_width():
    raw = "Hello\u200bWorld\ufeff!"
    normalized = normalize_text(raw)
    assert normalized == "HelloWorld!"


def test_normalize_text_empty_and_none():
    assert normalize_text("") == ""
    assert normalize_text(None) == ""


def test_read_uploaded_txt_utf8():
    content = "Hello, world! This is UTF-8 text with symbols: © € 🚀"
    file_bytes = content.encode("utf-8")
    result = read_uploaded_txt(file_bytes)
    assert result == content


def test_read_uploaded_txt_utf8_bom():
    content = "BOM prefixed content."
    file_bytes = b"\xef\xbb\xbf" + content.encode("utf-8")
    result = read_uploaded_txt(file_bytes)
    assert result == content


def test_read_uploaded_txt_utf16():
    content = "UTF-16 document with special characters: £ ¥ §"
    file_bytes = content.encode("utf-16")
    result = read_uploaded_txt(file_bytes)
    assert result == content


def test_read_uploaded_txt_latin1():
    # Characters that exist in Latin-1
    content = "Café au lait & résumé"
    file_bytes = content.encode("latin-1")
    result = read_uploaded_txt(file_bytes)
    assert "Café" in result
    assert "résumé" in result


def test_read_uploaded_txt_empty():
    assert read_uploaded_txt(b"") == ""


def test_compute_document_hash():
    text = "Confidential Patient Record"
    expected = hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert compute_document_hash(text) == expected
    assert len(compute_document_hash(text)) == 64


def test_extract_context_snippet():
    text = "The doctor noted that John Doe has shown significant improvement in blood pressure."
    # "John Doe" is at index 22 to 30
    start = text.index("John Doe")
    end = start + len("John Doe")

    snippet = extract_context_snippet(text, start, end, window=10)
    assert "John Doe" in snippet
    assert snippet.startswith("...") or snippet.endswith("...")

    # Edge cases: start of string
    snippet_start = extract_context_snippet(text, 0, 3, window=5)
    assert not snippet_start.startswith("...")
