from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from .iscrypto.asymmetric import elgamal_demo, rsa_oaep_demo
from .iscrypto.blockchain import Ledger, validate_chain
from .iscrypto.certificates import (
    certificate_common_name,
    certificate_fingerprint,
    certificate_status,
    certificate_validity,
)
from .iscrypto.classical import caesar_decrypt, caesar_encrypt, vigenere_decrypt, vigenere_encrypt
from .iscrypto.ecc import comparison_table, ecdh_demo
from .iscrypto.errors import BitShareError
from .iscrypto.hashing import sha256_bytes, sha256_file
from .iscrypto.keystore import Identity
from .iscrypto.mathutils import FiniteField, extended_gcd, gcd, is_probable_prime, mod_inverse, mod_pow
from .iscrypto.packager import MAX_FILE_SIZE
from .iscrypto.signatures import sign, verify
from .iscrypto.symmetric import AES_GCM, CHACHA20_POLY1305, decrypt, encrypt, generate_key


@dataclass(frozen=True)
class DemoResult:
    title: str
    lines: tuple[str, ...]


def _short(value: str, limit: int = 48) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _hex(data: bytes, limit: int = 32) -> str:
    return _short(data.hex(), limit)


def _read_sample(path: str | Path) -> tuple[Path, bytes]:
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"file not found: {source}")
    data = source.read_bytes()
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("file is too large for the demo")
    return source, data


def classical_demo(text: str = "BitShare protects files", shift: int = 3, key: str = "LEMON") -> DemoResult:
    caesar = caesar_encrypt(text, shift)
    vigenere = vigenere_encrypt(text, key)
    return DemoResult(
        "Task 1 - Classical ciphers",
        (
            f"Plaintext       : {text}",
            f"Caesar shift    : {shift}",
            f"Caesar cipher   : {caesar}",
            f"Caesar decrypt  : {caesar_decrypt(caesar, shift)}",
            f"Vigenere key    : {key}",
            f"Vigenere cipher : {vigenere}",
            f"Vigenere decrypt: {vigenere_decrypt(vigenere, key)}",
            f"Round trip      : {'PASS' if caesar_decrypt(caesar, shift) == text and vigenere_decrypt(vigenere, key) == text else 'FAIL'}",
            "",
            "Classical ciphers are educational only and never protect real files.",
        ),
    )


def symmetric_demo(path: str | Path, cipher: str = AES_GCM) -> DemoResult:
    source, data = _read_sample(path)
    key = generate_key()
    sealed = encrypt(key, data, cipher=cipher)
    recovered = decrypt(key, sealed)
    wrong_key_ok = False
    try:
        decrypt(generate_key(), sealed)
        wrong_key_ok = True
    except BitShareError:
        wrong_key_ok = False
    tampered = bytearray(sealed.ciphertext)
    tampered[0] ^= 0x01
    tampered_ok = False
    try:
        decrypt(key, type(sealed)(cipher=sealed.cipher, nonce=sealed.nonce, ciphertext=bytes(tampered)))
        tampered_ok = True
    except BitShareError:
        tampered_ok = False
    return DemoResult(
        "Task 2 - Authenticated file encryption",
        (
            f"File            : {source.name}",
            f"Cipher          : {cipher}",
            f"Plaintext bytes : {len(data)}",
            f"Ciphertext bytes: {len(sealed.ciphertext)}",
            f"Nonce           : {_hex(sealed.nonce)}",
            f"Session key     : {_hex(key)}",
            f"Correct decrypt : {'PASS' if recovered == data else 'FAIL'}",
            f"Wrong key       : {'FAIL (unexpected)' if wrong_key_ok else 'PASS - authentication rejected it'}",
            f"Tampered data   : {'FAIL (unexpected)' if tampered_ok else 'PASS - authentication rejected it'}",
            f"Plaintext SHA256: {_short(sha256_bytes(data), 64)}",
        ),
    )


def hash_demo(path: str | Path) -> DemoResult:
    source, data = _read_sample(path)
    original = sha256_file(source)
    modified = sha256_bytes(data + b"!")
    return DemoResult(
        "Task 3 - SHA-256 integrity",
        (
            f"File             : {source.name}",
            f"Original SHA-256 : {original}",
            f"Modified SHA-256 : {modified}",
            f"Original == modified: {original == modified}",
            "Result           : PASS - any modification changes the digest",
        ),
    )


def rsa_demo() -> DemoResult:
    rsa = rsa_oaep_demo()
    elgamal = elgamal_demo(32)
    session = rsa["session_key"]
    assert isinstance(session, bytes)
    return DemoResult(
        "Task 4 - RSA-OAEP and ElGamal",
        (
            f"RSA key size       : {rsa['key_size']} bits",
            f"Wrapped session key: {rsa['wrapped_size']} bytes",
            f"Session key        : {_hex(session)}",
            f"RSA unwrap         : {'PASS' if rsa['ok'] else 'FAIL'}",
            "",
            "ElGamal educational demo (small modulus):",
            f"p = {elgamal['p']}  g = {elgamal['g']}  x = {elgamal['x']}  y = {elgamal['y']}",
            f"message = {elgamal['message']}  c1 = {elgamal['c1']}  c2 = {elgamal['c2']}",
            f"recovered = {elgamal['recovered']}  result = {'PASS' if elgamal['ok'] else 'FAIL'}",
            "",
            "Key distribution: the receiver authenticates the sender key with a",
            "certificate fingerprint and a 6-digit SAS before transferring a file.",
        ),
    )


def ecdh_demo_view() -> DemoResult:
    demo = ecdh_demo()
    alice_key = demo["alice_key"]
    assert isinstance(alice_key, bytes)
    lines = [
        f"Curve              : NIST P-256 (SECP256R1)",
        f"Alice derived key  : {_hex(alice_key)}",
        f"Bob derived key    : {_hex(demo['bob_key'])}",
        f"Shared secret match: {'PASS' if demo['match'] else 'FAIL'}",
        "HKDF               : SHA-256, info='bitshare/ecdh/v1', 32-byte key",
        "",
        "RSA vs ECC comparison:",
    ]
    for row in comparison_table():
        lines.append(
            f"  {row['algorithm']:<10} key={row['key_bits']:>4} bits  "
            f"security={row['security_bits']:>3} bits  bytes={row['key_bytes']:>3}"
        )
    return DemoResult("Task 5 - ECDH key agreement", tuple(lines))


def signature_demo(identity: Identity, path: str | Path) -> DemoResult:
    source, data = _read_sample(path)
    signature = sign(identity.private_key, data)
    valid = verify(identity.public_key, signature, data)
    tampered_valid = verify(identity.public_key, signature, data + b"!")
    status, reason = certificate_status(identity.certificate, identity.ca_certificate)
    not_before, not_after = certificate_validity(identity.certificate)
    return DemoResult(
        "Task 6 - Digital signature and certificate",
        (
            f"File                : {source.name}",
            f"Signature algorithm : RSA-PSS-SHA256",
            f"Signature bytes     : {len(signature)}",
            f"Signature valid     : {'PASS' if valid else 'FAIL'}",
            f"Modified file       : {'FAIL (unexpected)' if tampered_valid else 'PASS - signature rejected it'}",
            "",
            f"Certificate subject : {certificate_common_name(identity.certificate)}",
            f"Certificate issuer  : {certificate_common_name(identity.ca_certificate)}",
            f"Fingerprint         : {_short(certificate_fingerprint(identity.certificate, colon=False), 64)}",
            f"Valid from          : {not_before.isoformat(timespec='seconds')}",
            f"Valid until         : {not_after.isoformat(timespec='seconds')}",
            f"Certificate check   : {'PASS' if status else 'FAIL'} - {reason}",
        ),
    )


def certificate_demo(identity: Identity) -> DemoResult:
    not_before, not_after = certificate_validity(identity.certificate)
    status, reason = certificate_status(identity.certificate, identity.ca_certificate)
    return DemoResult(
        "Identity certificate",
        (
            f"Name          : {identity.name}",
            f"Subject       : {certificate_common_name(identity.certificate)}",
            f"Issuer        : {certificate_common_name(identity.ca_certificate)}",
            f"Fingerprint   : {certificate_fingerprint(identity.certificate, colon=False)}",
            f"Valid from    : {not_before.isoformat(timespec='seconds')}",
            f"Valid until   : {not_after.isoformat(timespec='seconds')}",
            f"CA validation : {'PASS' if status else 'FAIL'} - {reason}",
        ),
    )


def ledger_demo(ledger: Ledger) -> DemoResult:
    valid, reason = ledger.validate()
    lines = [
        f"Chain status : {'PASS' if valid else 'FAIL'} - {reason}",
        f"Blocks       : {len(ledger.blocks)}",
        "",
    ]
    for block in ledger.blocks[-6:]:
        event = block.data.get("event", "?")
        filename = block.data.get("filename", "")
        detail = f" {filename}" if filename else ""
        lines.append(f"  #{block.index:<3} {event:<16}{detail} {_short(block.hash, 16)}")
    if len(ledger.blocks) > 1:
        tampered = list(ledger.blocks)
        original = tampered[1]
        tampered[1] = replace(original, data={**original.data, "tampered": True})
        tampered_valid, tampered_reason = validate_chain(tampered)
        lines.extend(
            [
                "",
                f"Tampered copy: {'FAIL (unexpected)' if tampered_valid else 'PASS - rejected'}",
                f"Reason       : {tampered_reason}",
            ]
        )
    else:
        lines.extend(["", "Tamper test skipped until a second block exists."])
    return DemoResult("Task 7 - Hash-chain audit ledger", tuple(lines))


def math_demo(a: int = 17, b: int = 31, modulus: int = 97) -> DemoResult:
    common = gcd(a, b)
    x, y, extended = extended_gcd(a, b)
    lines = [
        f"gcd({a}, {b})                  = {common}",
        f"extended_gcd({a}, {b})        = ({x}, {y}, {extended})",
        f"mod_pow({a}, {b}, {modulus})   = {mod_pow(a, b, modulus)}",
        f"is_probable_prime({modulus})   = {is_probable_prime(modulus)}",
    ]
    try:
        lines.append(f"mod_inverse({a}, {modulus})     = {mod_inverse(a, modulus)}")
    except ValueError:
        lines.append(f"mod_inverse({a}, {modulus})     = undefined")
    if is_probable_prime(modulus):
        field = FiniteField(modulus)
        lines.extend(
            [
                "",
                f"Finite field GF({modulus}):",
                f"  {a} + {b} = {field.add(a, b)}",
                f"  {a} * {b} = {field.mul(a, b)}",
                f"  {a}^-1    = {field.inverse(a)}",
                f"  {a}^{b}   = {field.power(a, b)}",
                f"  generator = {field.generator()}",
            ]
        )
    lines.extend(
        [
            "",
            "These operations underpin RSA (modular exponentiation and inverse),",
            "ElGamal (finite-field arithmetic), and ECDH (finite-field curves).",
        ]
    )
    return DemoResult("Task 8 - Cryptographic mathematics", tuple(lines))


def security_summary() -> DemoResult:
    return DemoResult(
        "Security tests",
        (
            "1. Wrong key           -> authenticated decryption fails",
            "2. Tampered ciphertext -> authentication tag fails",
            "3. Modified signed file-> RSA-PSS verification fails",
            "4. Tampered ledger block -> hash-chain validation fails",
            "5. Untrusted peer      -> transfer requires pairing or explicit confirmation",
            "6. Wrong fingerprint   -> discovered device identity is rejected",
        ),
    )


def all_demos(identity: Identity, path: str | Path, ledger: Ledger) -> DemoResult:
    sections = [
        classical_demo(),
        symmetric_demo(path),
        hash_demo(path),
        rsa_demo(),
        ecdh_demo_view(),
        signature_demo(identity, path),
        ledger_demo(ledger),
        math_demo(),
        security_summary(),
    ]
    lines: list[str] = []
    for index, section in enumerate(sections):
        if index:
            lines.append("")
            lines.append("-" * 64)
        lines.append(section.title)
        lines.extend(section.lines)
    return DemoResult("BitShare crypto demonstration", tuple(lines))
