from __future__ import annotations

import base64
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from .asymmetric import unwrap_key, wrap_key
from .certificates import (
    certificate_common_name,
    certificate_fingerprint,
    certificate_validity,
    export_certificate,
    import_certificate,
    verify_certificate_or_raise,
)
from .errors import AuthError, ConfigError, IntegrityError
from .hashing import sha256_bytes, verify_digest
from .signatures import SIGNATURE_ALGORITHM, sign, verify
from .symmetric import (
    AES_GCM,
    NONCE_SIZE,
    SUPPORTED_CIPHERS,
    EncryptedData,
    decrypt,
    encrypt,
    generate_key,
)

PACKAGE_FORMAT = "bitshare-package"
PACKAGE_VERSION = 1
MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_FILENAME_LENGTH = 120


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{field} is not valid base64") from exc


def _safe_filename(filename: str) -> str:
    if not isinstance(filename, str):
        raise TypeError("filename must be a string")
    cleaned = filename.strip()
    if not cleaned or cleaned in {".", ".."}:
        raise ValueError("filename must not be empty")
    if "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise ValueError("filename must not contain path separators")
    if len(cleaned) > MAX_FILENAME_LENGTH:
        raise ValueError("filename is too long")
    return cleaned


def _require_keys(mapping: dict, expected: set[str], label: str) -> None:
    if not isinstance(mapping, dict):
        raise ValueError(f"{label} must be an object")
    if set(mapping) != expected:
        raise ValueError(f"{label} has unexpected or missing fields")


def _validate_package(package: dict) -> None:
    _require_keys(package, {"format", "version", "manifest", "payload", "signature"}, "package")
    if package["format"] != PACKAGE_FORMAT:
        raise ValueError("unsupported package format")
    if package["version"] != PACKAGE_VERSION or isinstance(package["version"], bool):
        raise ValueError("unsupported package version")

    manifest = package["manifest"]
    _require_keys(
        manifest,
        {"sender", "recipient_fingerprint", "file", "encryption", "payload_sha256", "created_at"},
        "manifest",
    )
    sender = manifest["sender"]
    _require_keys(sender, {"name", "fingerprint", "certificate"}, "manifest.sender")
    if not isinstance(sender["name"], str) or not sender["name"].strip():
        raise ValueError("sender name is invalid")
    if not _is_hex64(sender["fingerprint"]):
        raise ValueError("sender fingerprint is invalid")
    if not isinstance(sender["certificate"], str) or not sender["certificate"]:
        raise ValueError("sender certificate is missing")
    if not _is_hex64(manifest["recipient_fingerprint"]):
        raise ValueError("recipient fingerprint is invalid")

    file_info = manifest["file"]
    _require_keys(file_info, {"name", "size", "sha256"}, "manifest.file")
    _safe_filename(file_info["name"])
    size = file_info["size"]
    if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_FILE_SIZE:
        raise ValueError("file size is invalid")
    if not _is_hex64(file_info["sha256"]):
        raise ValueError("file hash is invalid")

    encryption = manifest["encryption"]
    _require_keys(encryption, {"cipher", "wrapped_key"}, "manifest.encryption")
    if encryption["cipher"] not in SUPPORTED_CIPHERS:
        raise ValueError("unsupported cipher")
    if not _b64decode(encryption["wrapped_key"], "wrapped key"):
        raise ValueError("wrapped key is empty")
    if not _is_hex64(manifest["payload_sha256"]):
        raise ValueError("payload hash is invalid")
    if not isinstance(manifest["created_at"], str) or not manifest["created_at"]:
        raise ValueError("created_at is invalid")

    payload = package["payload"]
    _require_keys(payload, {"nonce", "ciphertext"}, "payload")
    nonce = _b64decode(payload["nonce"], "nonce")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("payload nonce has an invalid size")
    if not _b64decode(payload["ciphertext"], "ciphertext"):
        raise ValueError("ciphertext is empty")

    signature = package["signature"]
    _require_keys(signature, {"algorithm", "value"}, "signature")
    if not isinstance(signature["algorithm"], str):
        raise ValueError("signature algorithm is invalid")
    if not _b64decode(signature["value"], "signature"):
        raise ValueError("signature is empty")


@dataclass(frozen=True)
class OpenedPackage:
    filename: str
    data: bytes
    sha256: str
    sender_name: str
    sender_fingerprint: str
    cipher: str
    created_at: str

    def save(self, directory: str | Path) -> Path:
        target = Path(directory) / self.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_bytes(self.data)
        os.replace(temporary, target)
        return target


def package_bytes(package: dict, *, indent: int = 2) -> bytes:
    _validate_package(package)
    return json.dumps(package, indent=indent, sort_keys=True).encode("utf-8")


def write_package(package: dict, path: str | Path) -> None:
    data = package_bytes(package)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, target)


def read_package(path: str | Path) -> dict:
    try:
        package = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("could not read package file") from exc
    _validate_package(package)
    return package


def build_package(
    data: bytes,
    *,
    filename: str,
    sender_name: str,
    sender_private_key: rsa.RSAPrivateKey,
    sender_certificate: x509.Certificate,
    recipient_certificate: x509.Certificate,
    cipher: str = AES_GCM,
    created_at: str | None = None,
) -> dict:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("file is too large for a single package")
    if cipher not in SUPPORTED_CIPHERS:
        raise ValueError(f"unsupported cipher: {cipher}")
    if not isinstance(sender_private_key, rsa.RSAPrivateKey):
        raise TypeError("sender private key must be an RSA private key")
    if certificate_common_name(sender_certificate) != sender_name.strip():
        raise ValueError("sender name does not match the certificate identity")
    recipient_public_key = recipient_certificate.public_key()
    if not isinstance(recipient_public_key, rsa.RSAPublicKey):
        raise ValueError("recipient certificate does not contain an RSA key")

    safe_name = _safe_filename(filename)
    session_key = generate_key()
    sealed = encrypt(session_key, data, cipher=cipher)
    payload = {
        "nonce": _b64encode(sealed.nonce),
        "ciphertext": _b64encode(sealed.ciphertext),
    }
    manifest = {
        "sender": {
            "name": sender_name.strip(),
            "fingerprint": certificate_fingerprint(sender_certificate, colon=False),
            "certificate": export_certificate(sender_certificate).decode("ascii"),
        },
        "recipient_fingerprint": certificate_fingerprint(recipient_certificate, colon=False),
        "file": {
            "name": safe_name,
            "size": len(data),
            "sha256": sha256_bytes(data),
        },
        "encryption": {
            "cipher": cipher,
            "wrapped_key": _b64encode(wrap_key(recipient_public_key, session_key)),
        },
        "payload_sha256": sha256_bytes(sealed.nonce + sealed.ciphertext),
        "created_at": created_at or _now(),
    }
    signature = sign(sender_private_key, _canonical(manifest))
    package = {
        "format": PACKAGE_FORMAT,
        "version": PACKAGE_VERSION,
        "manifest": manifest,
        "payload": payload,
        "signature": {"algorithm": SIGNATURE_ALGORITHM, "value": _b64encode(signature)},
    }
    _validate_package(package)
    return package


def open_package(
    package: dict,
    *,
    recipient_private_key: rsa.RSAPrivateKey,
    recipient_certificate: x509.Certificate,
    ca_certificate: x509.Certificate | None = None,
    trusted_sender_fingerprint: str | None = None,
    expected_sender_name: str | None = None,
    at_time: datetime | None = None,
) -> OpenedPackage:
    _validate_package(package)
    manifest = package["manifest"]
    payload = package["payload"]
    signature_block = package["signature"]

    if signature_block["algorithm"] != SIGNATURE_ALGORITHM:
        raise AuthError("unsupported signature algorithm")
    if not isinstance(recipient_private_key, rsa.RSAPrivateKey):
        raise TypeError("recipient private key must be an RSA private key")
    if not isinstance(recipient_certificate, x509.Certificate):
        raise TypeError("recipient certificate must be an X.509 certificate")

    nonce = _b64decode(payload["nonce"], "nonce")
    ciphertext = _b64decode(payload["ciphertext"], "ciphertext")
    if not verify_digest(manifest["payload_sha256"], sha256_bytes(nonce + ciphertext)):
        raise IntegrityError("package payload does not match its recorded hash")

    try:
        sender_certificate = import_certificate(manifest["sender"]["certificate"].encode("ascii"))
    except UnicodeEncodeError as exc:
        raise AuthError("sender certificate could not be decoded") from exc
    if certificate_fingerprint(sender_certificate, colon=False) != manifest["sender"]["fingerprint"]:
        raise IntegrityError("sender certificate fingerprint does not match the manifest")
    if certificate_common_name(sender_certificate) != manifest["sender"]["name"]:
        raise IntegrityError("sender certificate identity does not match the manifest")

    moment = at_time or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    not_before, not_after = certificate_validity(sender_certificate)
    if moment < not_before:
        raise AuthError("sender certificate is not valid yet")
    if moment > not_after:
        raise AuthError("sender certificate has expired")

    if expected_sender_name is not None and manifest["sender"]["name"] != expected_sender_name:
        raise AuthError(f"package was not sent by {expected_sender_name!r}")

    if ca_certificate is not None:
        verify_certificate_or_raise(
            sender_certificate,
            ca_certificate,
            expected_common_name=manifest["sender"]["name"],
            at_time=moment,
        )
    if trusted_sender_fingerprint is not None:
        if not hmac.compare_digest(
            trusted_sender_fingerprint.lower(),
            manifest["sender"]["fingerprint"],
        ):
            raise AuthError("sender certificate fingerprint is not trusted")
    if ca_certificate is None and trusted_sender_fingerprint is None:
        raise ConfigError("no trust anchor: provide a CA certificate or a trusted sender fingerprint")

    if manifest["recipient_fingerprint"] != certificate_fingerprint(recipient_certificate, colon=False):
        raise AuthError("package is addressed to a different recipient")

    sender_public_key = sender_certificate.public_key()
    if not isinstance(sender_public_key, rsa.RSAPublicKey):
        raise AuthError("sender certificate does not contain an RSA key")
    signature = _b64decode(signature_block["value"], "signature")
    if not verify(sender_public_key, signature, _canonical(manifest)):
        raise AuthError("package signature verification failed")

    wrapped_key = _b64decode(manifest["encryption"]["wrapped_key"], "wrapped key")
    session_key = unwrap_key(recipient_private_key, wrapped_key)
    sealed = EncryptedData(
        cipher=manifest["encryption"]["cipher"],
        nonce=nonce,
        ciphertext=ciphertext,
    )
    data = decrypt(session_key, sealed)
    if len(data) != manifest["file"]["size"]:
        raise IntegrityError("decrypted file size does not match the manifest")
    actual_hash = sha256_bytes(data)
    if not verify_digest(manifest["file"]["sha256"], actual_hash):
        raise IntegrityError("decrypted file hash does not match the manifest")

    return OpenedPackage(
        filename=manifest["file"]["name"],
        data=data,
        sha256=actual_hash,
        sender_name=manifest["sender"]["name"],
        sender_fingerprint=manifest["sender"]["fingerprint"],
        cipher=manifest["encryption"]["cipher"],
        created_at=manifest["created_at"],
    )


def seal_file(
    source: str | Path,
    destination: str | Path,
    *,
    sender_name: str,
    sender_private_key: rsa.RSAPrivateKey,
    sender_certificate: x509.Certificate,
    recipient_certificate: x509.Certificate,
    cipher: str = AES_GCM,
) -> dict:
    data = Path(source).read_bytes()
    package = build_package(
        data,
        filename=Path(source).name,
        sender_name=sender_name,
        sender_private_key=sender_private_key,
        sender_certificate=sender_certificate,
        recipient_certificate=recipient_certificate,
        cipher=cipher,
    )
    write_package(package, destination)
    return package


def open_file(
    path: str | Path,
    *,
    recipient_private_key: rsa.RSAPrivateKey,
    recipient_certificate: x509.Certificate,
    ca_certificate: x509.Certificate | None = None,
    trusted_sender_fingerprint: str | None = None,
    expected_sender_name: str | None = None,
    at_time: datetime | None = None,
) -> OpenedPackage:
    return open_package(
        read_package(path),
        recipient_private_key=recipient_private_key,
        recipient_certificate=recipient_certificate,
        ca_certificate=ca_certificate,
        trusted_sender_fingerprint=trusted_sender_fingerprint,
        expected_sender_name=expected_sender_name,
        at_time=at_time,
    )
