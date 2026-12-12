from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import CryptoError

CURVE = ec.SECP256R1()
HKDF_INFO = b"bitshare/ecdh/v1"
DERIVED_KEY_SIZE = 32

KEY_SIZE_COMPARISON = (
    {"algorithm": "RSA-2048", "key_bits": 2048, "security_bits": 112, "key_bytes": 256},
    {"algorithm": "RSA-3072", "key_bits": 3072, "security_bits": 128, "key_bytes": 384},
    {"algorithm": "ECC P-256", "key_bits": 256, "security_bits": 128, "key_bytes": 32},
    {"algorithm": "ECC P-384", "key_bits": 384, "security_bits": 192, "key_bytes": 48},
)


def generate_keypair() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def exchange(private_key: ec.EllipticCurvePrivateKey, peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError("private key must be an EC private key")
    if not isinstance(peer_public_key, ec.EllipticCurvePublicKey):
        raise TypeError("peer key must be an EC public key")
    try:
        return private_key.exchange(ec.ECDH(), peer_public_key)
    except ValueError as exc:
        raise CryptoError("ECDH exchange failed: incompatible public key") from exc


def derive_key(
    shared_secret: bytes,
    *,
    salt: bytes | None = None,
    info: bytes = HKDF_INFO,
    length: int = DERIVED_KEY_SIZE,
) -> bytes:
    if not isinstance(shared_secret, bytes) or not shared_secret:
        raise ValueError("shared secret must be non-empty bytes")
    if length < 16:
        raise ValueError("derived key length must be at least 16 bytes")
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(shared_secret)


def export_public_key(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def import_public_key(pem: bytes) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not load EC public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise CryptoError("PEM does not contain an EC public key")
    return key


def export_private_key(private_key: ec.EllipticCurvePrivateKey, password: bytes | None = None) -> bytes:
    encryption = serialization.NoEncryption() if password is None else serialization.BestAvailableEncryption(password)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def import_private_key(pem: bytes, password: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    try:
        key = serialization.load_pem_private_key(pem, password=password)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not load EC private key (wrong password or bad PEM)") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise CryptoError("PEM does not contain an EC private key")
    return key


def save_public_key(public_key: ec.EllipticCurvePublicKey, path: str | Path) -> None:
    Path(path).write_bytes(export_public_key(public_key))


def load_public_key(path: str | Path) -> ec.EllipticCurvePublicKey:
    return import_public_key(Path(path).read_bytes())


def save_private_key(private_key: ec.EllipticCurvePrivateKey, path: str | Path, password: bytes | None = None) -> None:
    Path(path).write_bytes(export_private_key(private_key, password))


def load_private_key(path: str | Path, password: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    return import_private_key(Path(path).read_bytes(), password)


def ecdh_demo() -> dict[str, object]:
    alice = generate_keypair()
    bob = generate_keypair()
    alice_shared = exchange(alice, bob.public_key())
    bob_shared = exchange(bob, alice.public_key())
    alice_key = derive_key(alice_shared)
    bob_key = derive_key(bob_shared)
    return {
        "alice_shared": alice_shared,
        "bob_shared": bob_shared,
        "alice_key": alice_key,
        "bob_key": bob_key,
        "match": alice_shared == bob_shared and alice_key == bob_key,
    }


def comparison_table() -> list[dict[str, int | str]]:
    return [dict(row) for row in KEY_SIZE_COMPARISON]
