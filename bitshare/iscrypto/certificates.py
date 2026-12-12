from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from .errors import AuthError, CryptoError

CA_COMMON_NAME = "BitShare Test CA"
DEFAULT_VALIDITY_DAYS = 365
_CLOCK_SKEW = timedelta(minutes=5)


def _name(common_name: str) -> x509.Name:
    if not isinstance(common_name, str) or not common_name.strip():
        raise ValueError("common name must be a non-empty string")
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name.strip())])


def _key_usage(is_ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=not is_ca,
        key_encipherment=not is_ca,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=is_ca,
        crl_sign=is_ca,
        encipher_only=False,
        decipher_only=False,
    )


def _build(
    subject_common_name: str,
    subject_public_key: rsa.RSAPublicKey,
    issuer_name: x509.Name,
    issuer_private_key: rsa.RSAPrivateKey,
    *,
    is_ca: bool,
    validity_days: int,
) -> x509.Certificate:
    if validity_days < 1:
        raise ValueError("validity must be at least 1 day")
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_common_name))
        .issuer_name(issuer_name)
        .public_key(subject_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(_key_usage(is_ca), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_private_key.public_key()), critical=False)
    )
    return builder.sign(issuer_private_key, hashes.SHA256())


def create_ca(
    common_name: str = CA_COMMON_NAME,
    validity_days: int = 3650,
    key_size: int = 2048,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    if key_size < 2048:
        raise ValueError("CA key size must be at least 2048 bits")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = _name(common_name)
    certificate = _build(
        common_name.strip(),
        private_key.public_key(),
        subject,
        private_key,
        is_ca=True,
        validity_days=validity_days,
    )
    return private_key, certificate


def issue_certificate(
    ca_private_key: rsa.RSAPrivateKey,
    ca_certificate: x509.Certificate,
    common_name: str,
    public_key: rsa.RSAPublicKey,
    *,
    validity_days: int = DEFAULT_VALIDITY_DAYS,
) -> x509.Certificate:
    if not isinstance(ca_private_key, rsa.RSAPrivateKey):
        raise TypeError("CA private key must be an RSA private key")
    if not isinstance(ca_certificate, x509.Certificate):
        raise TypeError("CA certificate must be an X.509 certificate")
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise TypeError("subject public key must be an RSA public key")
    return _build(
        common_name,
        public_key,
        ca_certificate.subject,
        ca_private_key,
        is_ca=False,
        validity_days=validity_days,
    )


def certificate_common_name(certificate: x509.Certificate) -> str:
    attributes = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attributes[0].value if attributes else ""


def certificate_fingerprint(certificate: x509.Certificate, *, colon: bool = True) -> str:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(certificate.public_bytes(serialization.Encoding.DER))
    hex_digest = digest.finalize().hex()
    if not colon:
        return hex_digest
    return ":".join(hex_digest[index : index + 2] for index in range(0, len(hex_digest), 2))


def short_fingerprint(certificate: x509.Certificate, groups: int = 4) -> str:
    return ":".join(certificate_fingerprint(certificate, colon=False)[index : index + 4] for index in range(0, groups * 4, 4))


def certificate_validity(certificate: x509.Certificate) -> tuple[datetime, datetime]:
    return certificate.not_valid_before_utc, certificate.not_valid_after_utc


def certificate_status(
    certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    *,
    expected_common_name: str | None = None,
    at_time: datetime | None = None,
) -> tuple[bool, str]:
    if not isinstance(certificate, x509.Certificate) or not isinstance(ca_certificate, x509.Certificate):
        raise TypeError("certificates must be X.509 certificates")
    moment = at_time or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if certificate.issuer != ca_certificate.subject:
        return False, "certificate was not issued by this CA"
    ca_public_key = ca_certificate.public_key()
    if not isinstance(ca_public_key, rsa.RSAPublicKey):
        return False, "unsupported CA key type"
    try:
        ca_public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
    except InvalidSignature:
        return False, "certificate signature is invalid"
    not_before, not_after = certificate_validity(certificate)
    if moment < not_before:
        return False, "certificate is not valid yet"
    if moment > not_after:
        return False, "certificate has expired"
    if expected_common_name is not None and certificate_common_name(certificate) != expected_common_name:
        return False, f"certificate identity does not match {expected_common_name!r}"
    return True, "certificate is valid"


def verify_certificate(
    certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    *,
    expected_common_name: str | None = None,
    at_time: datetime | None = None,
) -> bool:
    valid, _ = certificate_status(
        certificate,
        ca_certificate,
        expected_common_name=expected_common_name,
        at_time=at_time,
    )
    return valid


def verify_certificate_or_raise(
    certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    *,
    expected_common_name: str | None = None,
    at_time: datetime | None = None,
) -> None:
    valid, reason = certificate_status(
        certificate,
        ca_certificate,
        expected_common_name=expected_common_name,
        at_time=at_time,
    )
    if not valid:
        raise AuthError(reason)


def export_certificate(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def import_certificate(pem: bytes) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not load X.509 certificate") from exc


def save_certificate(certificate: x509.Certificate, path: str | Path) -> None:
    Path(path).write_bytes(export_certificate(certificate))


def load_certificate(path: str | Path) -> x509.Certificate:
    return import_certificate(Path(path).read_bytes())
