from __future__ import annotations

import hashlib
import hmac

PAIRING_DOMAIN = "bitshare-pair-v1"
CODE_DIGITS = 6
_HEX_DIGITS = frozenset("0123456789abcdef")


def normalize_fingerprint(fingerprint: str) -> str:
    if not isinstance(fingerprint, str):
        raise TypeError("fingerprint must be a string")
    cleaned = fingerprint.strip().lower()
    if len(cleaned) != 64 or any(char not in _HEX_DIGITS for char in cleaned):
        raise ValueError("fingerprint must be 64 hexadecimal characters")
    return cleaned


def session_code(fingerprint_a: str, fingerprint_b: str) -> str:
    left, right = sorted((normalize_fingerprint(fingerprint_a), normalize_fingerprint(fingerprint_b)))
    material = f"{PAIRING_DOMAIN}:{left}:{right}".encode("ascii")
    digest = hashlib.sha256(material).digest()
    number = int.from_bytes(digest[:8], "big") % (10 ** CODE_DIGITS)
    return f"{number:0{CODE_DIGITS}d}"


def format_code(code: str) -> str:
    digits = code.strip()
    if len(digits) != CODE_DIGITS or not digits.isdigit():
        raise ValueError("verification code must be six digits")
    return f"{digits[:3]} {digits[3:]}"


def codes_match(expected: str, actual: str) -> bool:
    return hmac.compare_digest(expected.strip(), actual.strip())
