from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

_HEX_DIGITS = frozenset("0123456789abcdef")
DIGEST_SIZE = 64


def sha256_bytes(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str, encoding: str = "utf-8") -> str:
    return sha256_bytes(text.encode(encoding))


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    if chunk_size < 1:
        raise ValueError("chunk size must be positive")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_digest(expected_hex: str, actual_hex: str) -> bool:
    if not isinstance(expected_hex, str) or not isinstance(actual_hex, str):
        return False
    expected = expected_hex.strip().lower()
    actual = actual_hex.strip().lower()
    if len(expected) != DIGEST_SIZE or any(char not in _HEX_DIGITS for char in expected):
        return False
    return hmac.compare_digest(expected, actual)


def verify_bytes(expected_hex: str, data: bytes) -> bool:
    return verify_digest(expected_hex, sha256_bytes(data))


def verify_file(expected_hex: str, path: str | Path, chunk_size: int = 1 << 20) -> bool:
    return verify_digest(expected_hex, sha256_file(path, chunk_size=chunk_size))


def file_matches(expected_hex: str, path: str | Path) -> bool:
    return verify_file(expected_hex, path)


def short_digest(digest_hex: str, groups: int = 4, group_size: int = 4) -> str:
    cleaned = digest_hex.strip().lower()
    if len(cleaned) != DIGEST_SIZE or any(char not in _HEX_DIGITS for char in cleaned):
        raise ValueError("invalid SHA-256 digest")
    parts = [cleaned[index : index + group_size] for index in range(0, groups * group_size, group_size)]
    return ":".join(parts)
