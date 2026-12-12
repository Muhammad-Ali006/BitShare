from __future__ import annotations

import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errors import AuthError, CryptoError
from .mathutils import FiniteField, mod_pow, random_safe_prime

RSA_KEY_SIZE = 2048
OAEP_HASH = hashes.SHA256()


def generate_rsa_keypair(key_size: int = RSA_KEY_SIZE) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    if key_size < RSA_KEY_SIZE:
        raise ValueError(f"RSA key size must be at least {RSA_KEY_SIZE} bits")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def export_private_key(private_key: rsa.RSAPrivateKey, password: bytes | None = None) -> bytes:
    encryption = serialization.NoEncryption() if password is None else serialization.BestAvailableEncryption(password)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def import_private_key(pem: bytes, password: bytes | None = None) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(pem, password=password)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not load RSA private key (wrong password or bad PEM)") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CryptoError("PEM does not contain an RSA private key")
    return key


def export_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def import_public_key(pem: bytes) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not load RSA public key") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise CryptoError("PEM does not contain an RSA public key")
    return key


def save_private_key(private_key: rsa.RSAPrivateKey, path: str | Path, password: bytes | None = None) -> None:
    Path(path).write_bytes(export_private_key(private_key, password))


def load_private_key(path: str | Path, password: bytes | None = None) -> rsa.RSAPrivateKey:
    return import_private_key(Path(path).read_bytes(), password)


def save_public_key(public_key: rsa.RSAPublicKey, path: str | Path) -> None:
    Path(path).write_bytes(export_public_key(public_key))


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    return import_public_key(Path(path).read_bytes())


def wrap_key(public_key: rsa.RSAPublicKey, symmetric_key: bytes) -> bytes:
    if not isinstance(symmetric_key, bytes) or not symmetric_key:
        raise ValueError("symmetric key must be non-empty bytes")
    try:
        return public_key.encrypt(
            symmetric_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=OAEP_HASH), algorithm=OAEP_HASH, label=None),
        )
    except ValueError as exc:
        raise CryptoError("RSA-OAEP encryption failed: key material too large") from exc


def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped_key: bytes) -> bytes:
    if not isinstance(wrapped_key, bytes) or not wrapped_key:
        raise ValueError("wrapped key must be non-empty bytes")
    try:
        return private_key.decrypt(
            wrapped_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=OAEP_HASH), algorithm=OAEP_HASH, label=None),
        )
    except ValueError as exc:
        raise AuthError("RSA-OAEP decryption failed: wrong private key or corrupted data") from exc


@dataclass(frozen=True)
class ElGamalPublicKey:
    p: int
    g: int
    y: int


@dataclass(frozen=True)
class ElGamalPrivateKey:
    p: int
    g: int
    x: int


@dataclass(frozen=True)
class ElGamalCiphertext:
    c1: int
    c2: int


def elgamal_keygen(bits: int = 32) -> tuple[ElGamalPrivateKey, ElGamalPublicKey]:
    if bits < 16:
        raise ValueError("ElGamal demo modulus must be at least 16 bits")
    p = random_safe_prime(bits)
    g = FiniteField(p).generator()
    x = secrets.randbelow(p - 3) + 2
    y = mod_pow(g, x, p)
    return ElGamalPrivateKey(p=p, g=g, x=x), ElGamalPublicKey(p=p, g=g, y=y)


def elgamal_encrypt(public_key: ElGamalPublicKey, message: int) -> ElGamalCiphertext:
    if not 0 < message < public_key.p:
        raise ValueError("message must satisfy 0 < message < p")
    k = secrets.randbelow(public_key.p - 3) + 2
    c1 = mod_pow(public_key.g, k, public_key.p)
    shared = mod_pow(public_key.y, k, public_key.p)
    c2 = (message * shared) % public_key.p
    return ElGamalCiphertext(c1=c1, c2=c2)


def elgamal_decrypt(private_key: ElGamalPrivateKey, ciphertext: ElGamalCiphertext) -> int:
    shared = mod_pow(ciphertext.c1, private_key.x, private_key.p)
    return (ciphertext.c2 * pow(shared, -1, private_key.p)) % private_key.p


def elgamal_demo(bits: int = 32) -> dict[str, int | bool]:
    private_key, public_key = elgamal_keygen(bits)
    message = secrets.randbelow(public_key.p - 1) + 1
    ciphertext = elgamal_encrypt(public_key, message)
    recovered = elgamal_decrypt(private_key, ciphertext)
    return {
        "p": public_key.p,
        "g": public_key.g,
        "x": private_key.x,
        "y": public_key.y,
        "message": message,
        "c1": ciphertext.c1,
        "c2": ciphertext.c2,
        "recovered": recovered,
        "ok": recovered == message,
    }


def rsa_oaep_demo(key_size: int = RSA_KEY_SIZE) -> dict[str, object]:
    private_key, public_key = generate_rsa_keypair(key_size)
    session_key = secrets.token_bytes(32)
    wrapped = wrap_key(public_key, session_key)
    unwrapped = unwrap_key(private_key, wrapped)
    return {
        "key_size": key_size,
        "session_key": session_key,
        "wrapped_size": len(wrapped),
        "unwrapped": unwrapped,
        "ok": unwrapped == session_key,
    }
