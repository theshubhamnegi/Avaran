"""Deterministic Pattern Recognizers and Validation Algorithms.

Implements Luhn checksum validation for Credit Cards, Modulo-97 for IBAN,
SSN validation, phone number verification, email regex, and API key detection.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

# Try to import phonenumbers; fallback gracefully if not installed yet
try:
    import phonenumbers
    PHONENUMBERS_AVAILABLE = True
except ImportError:
    phonenumbers = None
    PHONENUMBERS_AVAILABLE = False


# ---------------------------------------------------------
# Deterministic Checksum Validators
# ---------------------------------------------------------

def validate_luhn(card_number_str: str) -> bool:
    """Validate a credit card number using the Luhn checksum algorithm.

    Args:
        card_number_str: Digits, possibly with spaces or hyphens.

    Returns:
        True if valid Luhn checksum and length between 13 and 19 digits.
    """
    digits = re.sub(r"[\s-]", "", card_number_str)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False

    checksum = 0
    reverse_digits = digits[::-1]

    for i, char in enumerate(reverse_digits):
        d = int(char)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d

    return checksum % 10 == 0


def validate_iban(iban_str: str) -> bool:
    """Validate an International Bank Account Number (IBAN) using Modulo 97.

    Args:
        iban_str: Potential IBAN string.

    Returns:
        True if valid length and Modulo 97 remainder is 1.
    """
    clean_iban = re.sub(r"[\s-]", "", iban_str).upper()
    if len(clean_iban) < 14 or len(clean_iban) > 34:
        return False

    if not re.match(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]+$", clean_iban):
        return False

    # Rearrange: move first 4 characters to the end
    rearranged = clean_iban[4:] + clean_iban[:4]

    # Replace each letter with two digits (A=10, B=11, ..., Z=35)
    numeric_str = ""
    for char in rearranged:
        if char.isdigit():
            numeric_str += char
        elif "A" <= char <= "Z":
            numeric_str += str(ord(char) - ord("A") + 10)
        else:
            return False

    # Compute integer modulo 97
    try:
        return int(numeric_str) % 97 == 1
    except ValueError:
        return False


def validate_us_ssn(ssn_str: str) -> bool:
    """Validate US Social Security Number format and prohibited prefixes."""
    clean = re.sub(r"[\s-]", "", ssn_str)
    if len(clean) != 9 or not clean.isdigit():
        return False

    # Area number cannot be 000, 666, or 900-999
    area = int(clean[:3])
    group = int(clean[3:5])
    serial = int(clean[5:])

    if area == 0 or area == 666 or area >= 900:
        return False
    if group == 0:
        return False
    if serial == 0:
        return False

    return True


def validate_phone(phone_str: str, default_region: str = "US") -> bool:
    """Validate phone number using google phonenumbers if available, else regex."""
    if PHONENUMBERS_AVAILABLE:
        try:
            parsed = phonenumbers.parse(phone_str, default_region)
            return phonenumbers.is_valid_number(parsed)
        except Exception:
            return False
    else:
        # Fallback regex for standard international or local phone numbers
        pattern = r"^(\+?[0-9]{1,4}[-.\s]?)?\(?[0-9]{2,4}\)?[-.\s]?[0-9]{3,4}[-.\s]?[0-9]{3,4}$"
        return bool(re.match(pattern, phone_str.strip()))



# ---------------------------------------------------------
# Regex Pattern Definitions
# ---------------------------------------------------------

# Credit Card Candidate Regex: matches groups of digits separated by spaces or hyphens
CREDIT_CARD_CANDIDATE = re.compile(
    r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|(?:[0-9]{4}[ -]?){3,4}[0-9]{1,4})\b"
)

# IBAN Regex
IBAN_PATTERN = re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7,26}\b")

# US SSN Regex
US_SSN_PATTERN = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")

# Strict RFC 5322 compatible email pattern
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,7}\b")

# Phone number candidate pattern
PHONE_CANDIDATE = re.compile(
    r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
)

# API Keys & Secrets Patterns
API_KEYS_PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{82})\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\b")),
    ("GENERIC_API_KEY", re.compile(r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)[\s:=]+['\"]?([A-Za-z0-9-_]{20,})['\"]?\b", re.IGNORECASE)),
]

# Medical & Health indicators
MEDICAL_KEYWORDS = re.compile(
    r"\b(?:diagnos(?:ed|is)|hypertension|diabetes|carcinoma|bipolar|schizophrenia|chemotherapy|prescription|dosage|covid-19|hiv|mri|biopsy)\b",
    re.IGNORECASE,
)
