from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from .asymmetric import (
    export_private_key,
    export_public_key,
    generate_rsa_keypair,
    import_private_key,
    import_public_key,
)
from .certificates import (
    certificate_common_name,
    certificate_fingerprint,
    create_ca,
    export_certificate,
    import_certificate,
    issue_certificate,
)
from .errors import ConfigError, CryptoError

DEFAULT_KEY_DIR = "data/keys"
MIN_PASSWORD_LENGTH = 8
IDENTITY_FILE = "identity.json"


@dataclass(frozen=True)
class Identity:
    name: str
    private_key: rsa.RSAPrivateKey
    public_key: rsa.RSAPublicKey
    certificate: x509.Certificate
    ca_certificate: x509.Certificate
    fingerprint: str


def _atomic_write(path: Path, data: bytes, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    if private:
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
    os.replace(temporary, path)


def _validate_password(password: bytes) -> bytes:
    if not isinstance(password, bytes):
        raise TypeError("password must be bytes")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} bytes")
    return password


def _validate_name(name: str) -> str:
    if not isinstance(name, str):
        raise TypeError("identity name must be a string")
    cleaned = name.strip()
    if not cleaned:
        raise ValueError("identity name must not be empty")
    if len(cleaned) > 64:
        raise ValueError("identity name must be at most 64 characters")
    if any(ord(char) < 32 for char in cleaned):
        raise ValueError("identity name must not contain control characters")
    return cleaned


class KeyStore:
    def __init__(
        self,
        root: str | Path = DEFAULT_KEY_DIR,
        name: str = "",
        password: bytes = b"",
        *,
        ca_private_key: rsa.RSAPrivateKey | None = None,
        ca_certificate: x509.Certificate | None = None,
    ) -> None:
        self.root = Path(root)
        self.name = _validate_name(name) if name else ""
        self.password = password
        self._ca_private_key = ca_private_key
        self._ca_certificate = ca_certificate

    @property
    def identity_path(self) -> Path:
        return self.root / IDENTITY_FILE

    @property
    def ca_certificate_path(self) -> Path:
        return self.root / "ca_cert.pem"

    @property
    def ca_private_key_path(self) -> Path:
        return self.root / "ca_key.pem"

    @property
    def user_key_path(self) -> Path:
        return self.root / "user_key.pem"

    @property
    def user_certificate_path(self) -> Path:
        return self.root / "user_cert.pem"

    @property
    def user_public_key_path(self) -> Path:
        return self.root / "user_public.pem"

    def exists(self) -> bool:
        return self.identity_path.exists()

    def _require_password(self) -> bytes:
        return _validate_password(self.password)

    def _load_ca(self) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        password = self._require_password()
        if self._ca_private_key is not None and self._ca_certificate is not None:
            return self._ca_private_key, self._ca_certificate
        if self.ca_private_key_path.exists() and self.ca_certificate_path.exists():
            key = import_private_key(self.ca_private_key_path.read_bytes(), password)
            certificate = import_certificate(self.ca_certificate_path.read_bytes())
            return key, certificate
        if (self.ca_private_key_path.exists() or self.ca_certificate_path.exists()) and not (
            self.ca_private_key_path.exists() and self.ca_certificate_path.exists()
        ):
            raise ConfigError("incomplete CA material in key directory")
        key, certificate = create_ca()
        return key, certificate

    def load_ca_private_key(self) -> rsa.RSAPrivateKey:
        password = self._require_password()
        if not self.ca_private_key_path.exists():
            raise ConfigError("CA private key is not stored")
        return import_private_key(self.ca_private_key_path.read_bytes(), password)

    def initialize(self, *, force: bool = False) -> Identity:
        if not self.name:
            raise ConfigError("an identity name is required")
        password = self._require_password()
        if self.exists() and not force:
            raise ConfigError("an identity already exists in this key directory")
        ca_key, ca_certificate = self._load_ca()
        private_key, public_key = generate_rsa_keypair()
        certificate = issue_certificate(ca_key, ca_certificate, self.name, public_key)
        _atomic_write(self.ca_private_key_path, export_private_key(ca_key, password), private=True)
        _atomic_write(self.ca_certificate_path, export_certificate(ca_certificate))
        _atomic_write(self.user_key_path, export_private_key(private_key, password), private=True)
        _atomic_write(self.user_public_key_path, export_public_key(public_key))
        _atomic_write(self.user_certificate_path, export_certificate(certificate))
        metadata = {
            "name": self.name,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "fingerprint": certificate_fingerprint(certificate, colon=False),
            "ca_common_name": certificate_common_name(ca_certificate),
        }
        _atomic_write(self.identity_path, json.dumps(metadata, indent=2).encode("utf-8"))
        return self.load()

    def load(self) -> Identity:
        password = self._require_password()
        if not self.exists():
            raise ConfigError("no identity found in this key directory")
        try:
            metadata = json.loads(self.identity_path.read_text(encoding="utf-8"))
            name = metadata["name"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise CryptoError("identity metadata is corrupted") from exc
        private_key = import_private_key(self.user_key_path.read_bytes(), password)
        public_key = import_public_key(self.user_public_key_path.read_bytes())
        certificate = import_certificate(self.user_certificate_path.read_bytes())
        ca_certificate = import_certificate(self.ca_certificate_path.read_bytes())
        if private_key.public_key().public_numbers() != public_key.public_numbers():
            raise CryptoError("stored key pair does not match")
        if certificate.public_key().public_numbers() != public_key.public_numbers():
            raise CryptoError("certificate does not match the stored public key")
        return Identity(
            name=name,
            private_key=private_key,
            public_key=public_key,
            certificate=certificate,
            ca_certificate=ca_certificate,
            fingerprint=certificate_fingerprint(certificate, colon=False),
        )


def load_identity(root: str | Path = DEFAULT_KEY_DIR, password: bytes = b"") -> Identity:
    store = KeyStore(root, "", password)
    return store.load()
