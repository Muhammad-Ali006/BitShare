from __future__ import annotations

import base64
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .errors import AuthError

AES_GCM = "aes-256-gcm"
CHACHA20_POLY1305 = "chacha20-poly1305"
SUPPORTED_CIPHERS = (AES_GCM, CHACHA20_POLY1305)

KEY_SIZE = 32
NONCE_SIZE = 12


@dataclass(frozen=True)
class EncryptedData:
    cipher: str
    nonce: bytes
    ciphertext: bytes

    def to_dict(self) -> dict[str, str]:
        return {
            "cipher": self.cipher,
            "nonce": base64.b64encode(self.nonce).decode("ascii"),
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, str]) -> EncryptedData:
        try:
            cipher = payload["cipher"]
            nonce = base64.b64decode(payload["nonce"], validate=True)
            ciphertext = base64.b64decode(payload["ciphertext"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("invalid encrypted data payload") from exc
        if cipher not in SUPPORTED_CIPHERS:
            raise ValueError(f"unsupported cipher: {cipher}")
        if len(nonce) != NONCE_SIZE:
            raise ValueError("invalid nonce size")
        return cls(cipher=cipher, nonce=nonce, ciphertext=ciphertext)


def generate_key() -> bytes:
    return secrets.token_bytes(KEY_SIZE)


def generate_nonce() -> bytes:
    return secrets.token_bytes(NONCE_SIZE)


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes):
        raise TypeError("key must be bytes")
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes")


def _build_cipher(key: bytes, cipher: str) -> AESGCM | ChaCha20Poly1305:
    _validate_key(key)
    if cipher == AES_GCM:
        return AESGCM(key)
    if cipher == CHACHA20_POLY1305:
        return ChaCha20Poly1305(key)
    raise ValueError(f"unsupported cipher: {cipher}")


def encrypt(
    key: bytes,
    plaintext: bytes,
    *,
    cipher: str = AES_GCM,
    associated_data: bytes = b"",
    nonce: bytes | None = None,
) -> EncryptedData:
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    if not isinstance(associated_data, bytes):
        raise TypeError("associated data must be bytes")
    engine = _build_cipher(key, cipher)
    if nonce is None:
        nonce = generate_nonce()
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes")
    ciphertext = engine.encrypt(nonce, plaintext, associated_data)
    return EncryptedData(cipher=cipher, nonce=nonce, ciphertext=ciphertext)


def decrypt(
    key: bytes,
    data: EncryptedData,
    *,
    associated_data: bytes = b"",
) -> bytes:
    if not isinstance(data, EncryptedData):
        raise TypeError("data must be EncryptedData")
    if not isinstance(associated_data, bytes):
        raise TypeError("associated data must be bytes")
    engine = _build_cipher(key, data.cipher)
    if len(data.nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes")
    try:
        return engine.decrypt(data.nonce, data.ciphertext, associated_data)
    except InvalidTag as exc:
        raise AuthError("decryption failed: wrong key, tampered data, or wrong associated data") from exc


def decrypt_bytes(
    key: bytes,
    cipher: str,
    nonce: bytes,
    ciphertext: bytes,
    *,
    associated_data: bytes = b"",
) -> bytes:
    return decrypt(key, EncryptedData(cipher=cipher, nonce=nonce, ciphertext=ciphertext), associated_data=associated_data)
