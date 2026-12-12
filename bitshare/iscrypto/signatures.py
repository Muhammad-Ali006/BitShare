from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256().digest_size)
_HASH = hashes.SHA256()


def sign(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("private key must be an RSA private key")
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return private_key.sign(data, _PSS, _HASH)


def verify(public_key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> bool:
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("public key must be an RSA public key")
    if not isinstance(signature, bytes) or not isinstance(data, bytes):
        raise TypeError("signature and data must be bytes")
    try:
        public_key.verify(signature, data, _PSS, _HASH)
    except InvalidSignature:
        return False
    return True


def sign_file(private_key: rsa.RSAPrivateKey, path: str | Path) -> bytes:
    return sign(private_key, Path(path).read_bytes())


def verify_file(public_key: rsa.RSAPublicKey, signature: bytes, path: str | Path) -> bool:
    return verify(public_key, signature, Path(path).read_bytes())
