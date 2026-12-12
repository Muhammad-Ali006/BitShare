from __future__ import annotations

import base64
import copy
import json
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bitshare.iscrypto.asymmetric import (
    elgamal_decrypt,
    elgamal_demo,
    elgamal_encrypt,
    elgamal_keygen,
    export_private_key,
    export_public_key,
    generate_rsa_keypair,
    import_private_key,
    import_public_key,
    unwrap_key,
    wrap_key,
)
from bitshare.iscrypto.blockchain import (
    Ledger,
    append_block,
    create_genesis,
    validate_chain,
)
from bitshare.iscrypto.certificates import (
    certificate_common_name,
    certificate_fingerprint,
    certificate_status,
    certificate_validity,
    create_ca,
    export_certificate,
    import_certificate,
    issue_certificate,
    short_fingerprint,
    verify_certificate,
    verify_certificate_or_raise,
)
from bitshare.iscrypto.classical import (
    caesar_bruteforce,
    caesar_decrypt,
    caesar_encrypt,
    vigenere_decrypt,
    vigenere_encrypt,
)
from bitshare.iscrypto.ecc import (
    comparison_table,
    derive_key,
    ecdh_demo,
    exchange,
    export_private_key as ec_export_private_key,
    export_public_key as ec_export_public_key,
    generate_keypair,
    import_private_key as ec_import_private_key,
    import_public_key as ec_import_public_key,
)
from bitshare.iscrypto.errors import AuthError, ConfigError, CryptoError, IntegrityError
from bitshare.iscrypto.hashing import (
    sha256_bytes,
    sha256_file,
    short_digest,
    verify_bytes,
    verify_digest,
    verify_file,
)
from bitshare.iscrypto.keystore import KeyStore, load_identity
from bitshare.iscrypto.mathutils import (
    FiniteField,
    extended_gcd,
    gcd,
    is_probable_prime,
    mod_inverse,
    mod_pow,
    random_prime,
    random_safe_prime,
)
from bitshare.iscrypto.packager import (
    build_package,
    open_file,
    open_package,
    package_bytes,
    read_package,
    seal_file,
    write_package,
)
from bitshare.iscrypto.signatures import SIGNATURE_ALGORITHM, sign, verify
from bitshare.iscrypto.signatures import verify_file as verify_signed_file
from bitshare.iscrypto.symmetric import (
    AES_GCM,
    CHACHA20_POLY1305,
    SUPPORTED_CIPHERS,
    EncryptedData,
    decrypt,
    encrypt,
    generate_key,
    generate_nonce,
)

DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "sample.txt"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


class MathUtilsTests(unittest.TestCase):
    def test_gcd_and_extended_gcd(self):
        self.assertEqual(gcd(48, 18), 6)
        self.assertEqual(gcd(-48, 18), 6)
        self.assertEqual(gcd(0, 9), 9)
        g, x, y = extended_gcd(48, 18)
        self.assertEqual(g, 6)
        self.assertEqual(48 * x + 18 * y, 6)

    def test_mod_inverse(self):
        self.assertEqual(mod_inverse(3, 11), 4)
        self.assertEqual(mod_inverse(17, 3120), 2753)
        self.assertEqual((3 * mod_inverse(3, 11)) % 11, 1)
        with self.assertRaises(ValueError):
            mod_inverse(6, 9)

    def test_mod_pow(self):
        self.assertEqual(mod_pow(2, 10, 1000), 24)
        self.assertEqual(mod_pow(3, -1, 11), 4)
        with self.assertRaises(ValueError):
            mod_pow(2, 5, 1)

    def test_primality(self):
        for prime in (2, 3, 97, 104729):
            self.assertTrue(is_probable_prime(prime))
        for composite in (1, 4, 9, 561, 1105):
            self.assertFalse(is_probable_prime(composite))

    def test_random_primes(self):
        prime = random_prime(24)
        self.assertEqual(prime.bit_length(), 24)
        self.assertTrue(is_probable_prime(prime))
        safe = random_safe_prime(20)
        self.assertTrue(is_probable_prime(safe))
        self.assertTrue(is_probable_prime((safe - 1) // 2))

    def test_finite_field(self):
        field = FiniteField(17)
        self.assertEqual(field.add(15, 5), 3)
        self.assertEqual(field.sub(3, 5), 15)
        self.assertEqual(field.mul(9, 5), 11)
        self.assertEqual(field.inverse(5), 7)
        self.assertEqual(field.div(9, 5), (9 * 7) % 17)
        self.assertEqual(field.power(2, 9), 2)
        generator = field.generator()
        self.assertNotEqual(mod_pow(generator, (17 - 1) // 2, 17), 1)
        with self.assertRaises(ValueError):
            FiniteField(15)


class ClassicalCipherTests(unittest.TestCase):
    def test_caesar_round_trip(self):
        ciphertext = caesar_encrypt("Hello, World!", 3)
        self.assertEqual(ciphertext, "Khoor, Zruog!")
        self.assertEqual(caesar_decrypt(ciphertext, 3), "Hello, World!")
        self.assertEqual(caesar_encrypt("abc", 0), "abc")
        self.assertEqual(caesar_encrypt("abc", -3), caesar_decrypt("abc", 3))

    def test_caesar_bruteforce(self):
        results = caesar_bruteforce("Khoor")
        self.assertEqual(len(results), 26)
        self.assertIn((3, "Hello"), results)

    def test_vigenere_known_vector(self):
        ciphertext = vigenere_encrypt("ATTACKATDAWN", "LEMON")
        self.assertEqual(ciphertext, "LXFOPVEFRNHR")
        self.assertEqual(vigenere_decrypt(ciphertext, "LEMON"), "ATTACKATDAWN")

    def test_vigenere_case_and_punctuation(self):
        self.assertEqual(vigenere_encrypt("Hello, World!", "key"), "Rijvs, Uyvjn!")
        self.assertEqual(vigenere_decrypt("Rijvs, Uyvjn!", "KEY"), "Hello, World!")
        self.assertEqual(vigenere_encrypt("a-b", "bc"), "b-d")

    def test_vigenere_invalid_key(self):
        with self.assertRaises(ValueError):
            vigenere_encrypt("abc", "")
        with self.assertRaises(ValueError):
            vigenere_encrypt("abc", "k3y")


class SymmetricTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.message = b"BitShare secret payload"
        self.aad = b"header:v1"

    def test_round_trip_both_ciphers(self):
        for cipher in SUPPORTED_CIPHERS:
            sealed = encrypt(self.key, self.message, cipher=cipher, associated_data=self.aad)
            self.assertEqual(decrypt(self.key, sealed, associated_data=self.aad), self.message)
            self.assertEqual(len(sealed.nonce), 12)

    def test_wrong_key(self):
        sealed = encrypt(self.key, self.message, associated_data=self.aad)
        with self.assertRaises(AuthError):
            decrypt(generate_key(), sealed, associated_data=self.aad)

    def test_tampered_ciphertext(self):
        sealed = encrypt(self.key, self.message, associated_data=self.aad)
        tampered = EncryptedData(
            cipher=sealed.cipher,
            nonce=sealed.nonce,
            ciphertext=bytes([sealed.ciphertext[0] ^ 1]) + sealed.ciphertext[1:],
        )
        with self.assertRaises(AuthError):
            decrypt(self.key, tampered, associated_data=self.aad)

    def test_associated_data_enforced(self):
        sealed = encrypt(self.key, self.message, associated_data=self.aad)
        with self.assertRaises(AuthError):
            decrypt(self.key, sealed, associated_data=b"other")

    def test_serialization_round_trip(self):
        sealed = encrypt(self.key, self.message, cipher=CHACHA20_POLY1305, associated_data=self.aad)
        restored = EncryptedData.from_dict(sealed.to_dict())
        self.assertEqual(restored, sealed)
        self.assertEqual(decrypt(self.key, restored, associated_data=self.aad), self.message)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            encrypt(b"short", self.message)
        with self.assertRaises(ValueError):
            encrypt(self.key, self.message, cipher="rot13")
        with self.assertRaises(ValueError):
            encrypt(self.key, self.message, nonce=b"short")
        with self.assertRaises(ValueError):
            EncryptedData.from_dict({"cipher": AES_GCM, "nonce": "bad", "ciphertext": "bad"})
        self.assertEqual(len(generate_nonce()), 12)


class HashingTests(unittest.TestCase):
    def test_known_vector(self):
        self.assertEqual(sha256_bytes(b"abc"), ABC_SHA256)

    def test_file_hash_and_verification(self):
        digest = sha256_file(DATA_FILE)
        self.assertTrue(verify_file(digest, DATA_FILE))
        self.assertFalse(verify_file("0" * 64, DATA_FILE))
        self.assertTrue(verify_bytes(digest, DATA_FILE.read_bytes()))
        self.assertTrue(verify_digest(digest.upper(), digest))
        self.assertFalse(verify_digest("not-a-hash", digest))

    def test_short_digest(self):
        self.assertEqual(len(short_digest(sha256_file(DATA_FILE))), 19)
        with self.assertRaises(ValueError):
            short_digest("abc")


class RSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_rsa_keypair()
        cls.other_private_key, cls.other_public_key = generate_rsa_keypair()

    def test_wrap_unwrap(self):
        session_key = b"k" * 32
        wrapped = wrap_key(self.public_key, session_key)
        self.assertEqual(len(wrapped), 256)
        self.assertEqual(unwrap_key(self.private_key, wrapped), session_key)

    def test_wrong_private_key(self):
        wrapped = wrap_key(self.public_key, b"k" * 32)
        with self.assertRaises(AuthError):
            unwrap_key(self.other_private_key, wrapped)

    def test_pem_round_trip(self):
        password = b"password-123"
        private_pem = export_private_key(self.private_key, password)
        public_pem = export_public_key(self.public_key)
        self.assertIn(b"ENCRYPTED", private_pem)
        self.assertEqual(import_private_key(private_pem, password).key_size, 2048)
        self.assertEqual(import_public_key(public_pem).key_size, 2048)
        with self.assertRaises(CryptoError):
            import_private_key(private_pem, b"wrong-password")

    def test_rsa_oaep_demo(self):
        from bitshare.iscrypto.asymmetric import rsa_oaep_demo

        demo = rsa_oaep_demo()
        self.assertTrue(demo["ok"])
        self.assertEqual(demo["unwrapped"], demo["session_key"])

    def test_elgamal_demo(self):
        demo = elgamal_demo(20)
        self.assertTrue(demo["ok"])
        private_key, public_key = elgamal_keygen(20)
        message = 1234 % (public_key.p - 1) + 1
        ciphertext = elgamal_encrypt(public_key, message)
        self.assertEqual(elgamal_decrypt(private_key, ciphertext), message)
        wrong_private, _ = elgamal_keygen(20)
        self.assertNotEqual(elgamal_decrypt(wrong_private, ciphertext), message)


class ECCTests(unittest.TestCase):
    def test_ecdh_agreement(self):
        alice = generate_keypair()
        bob = generate_keypair()
        carol = generate_keypair()
        alice_shared = exchange(alice, bob.public_key())
        self.assertEqual(alice_shared, exchange(bob, alice.public_key()))
        self.assertNotEqual(alice_shared, exchange(alice, carol.public_key()))
        self.assertEqual(derive_key(alice_shared), derive_key(exchange(bob, alice.public_key())))
        self.assertEqual(len(derive_key(alice_shared)), 32)

    def test_ecdh_demo(self):
        demo = ecdh_demo()
        self.assertTrue(demo["match"])
        self.assertEqual(len(demo["alice_key"]), 32)

    def test_pem_round_trip(self):
        password = b"password-123"
        private_key = generate_keypair()
        private_pem = ec_export_private_key(private_key, password)
        public_pem = ec_export_public_key(private_key.public_key())
        self.assertEqual(ec_import_private_key(private_pem, password).curve.name, "secp256r1")
        self.assertEqual(ec_import_public_key(public_pem).curve.name, "secp256r1")
        with self.assertRaises(CryptoError):
            ec_import_private_key(private_pem, b"wrong-password")

    def test_comparison_table(self):
        rows = comparison_table()
        self.assertEqual(len(rows), 4)
        ecc = next(row for row in rows if row["algorithm"] == "ECC P-256")
        rsa = next(row for row in rows if row["algorithm"] == "RSA-2048")
        self.assertLess(ecc["key_bytes"], rsa["key_bytes"])


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_rsa_keypair()
        cls.other_private_key, cls.other_public_key = generate_rsa_keypair()

    def test_sign_and_verify(self):
        data = b"signed manifest"
        signature = sign(self.private_key, data)
        self.assertTrue(verify(self.public_key, signature, data))
        self.assertFalse(verify(self.public_key, signature, data + b"!"))

    def test_wrong_keys_and_signature(self):
        data = b"signed manifest"
        signature = sign(self.private_key, data)
        self.assertFalse(verify(self.other_public_key, signature, data))
        self.assertFalse(verify(self.public_key, signature[:-1], data))

    def test_signature_algorithm_name(self):
        self.assertEqual(SIGNATURE_ALGORITHM, "RSA-PSS-SHA256")

    def test_sign_file(self):
        signature = sign(self.private_key, DATA_FILE.read_bytes())
        self.assertTrue(verify_signed_file(self.public_key, signature, DATA_FILE))


class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.ca_certificate = create_ca()
        cls.user_key, cls.user_public_key = generate_rsa_keypair()
        cls.user_certificate = issue_certificate(
            cls.ca_key,
            cls.ca_certificate,
            "Ali",
            cls.user_public_key,
        )

    def test_valid_certificate(self):
        self.assertEqual(certificate_common_name(self.user_certificate), "Ali")
        self.assertTrue(verify_certificate(self.user_certificate, self.ca_certificate))
        self.assertTrue(
            verify_certificate(self.user_certificate, self.ca_certificate, expected_common_name="Ali")
        )
        verify_certificate_or_raise(self.user_certificate, self.ca_certificate)

    def test_wrong_identity(self):
        self.assertFalse(
            verify_certificate(self.user_certificate, self.ca_certificate, expected_common_name="Raffay")
        )

    def test_wrong_ca(self):
        _, rogue_ca = create_ca(common_name="Rogue CA")
        self.assertFalse(verify_certificate(self.user_certificate, rogue_ca))
        with self.assertRaises(AuthError):
            verify_certificate_or_raise(self.user_certificate, rogue_ca)

    def test_expiry(self):
        not_before, not_after = certificate_validity(self.user_certificate)
        self.assertLess(not_before, not_after)
        future = datetime.now(timezone.utc) + timedelta(days=400)
        valid, reason = certificate_status(self.user_certificate, self.ca_certificate, at_time=future)
        self.assertFalse(valid)
        self.assertIn("expired", reason)
        early = datetime.now(timezone.utc) - timedelta(days=1)
        valid, reason = certificate_status(self.user_certificate, self.ca_certificate, at_time=early)
        self.assertFalse(valid)
        self.assertIn("not valid yet", reason)

    def test_fingerprint_and_pem(self):
        fingerprint = certificate_fingerprint(self.user_certificate)
        self.assertEqual(len(fingerprint), 95)
        self.assertEqual(fingerprint.count(":"), 31)
        self.assertEqual(len(short_fingerprint(self.user_certificate)), 19)
        pem = export_certificate(self.user_certificate)
        self.assertIn(b"BEGIN CERTIFICATE", pem)
        self.assertEqual(certificate_common_name(import_certificate(pem)), "Ali")


class BlockchainTests(unittest.TestCase):
    def test_chain_validation(self):
        chain = [create_genesis()]
        chain.append(append_block(chain, {"event": "share", "file": "a.txt"}))
        chain.append(append_block(chain, {"event": "share", "file": "b.txt"}))
        self.assertTrue(validate_chain(chain)[0])

    def test_tampered_data(self):
        chain = [create_genesis()]
        chain.append(append_block(chain, {"event": "share", "file": "a.txt"}))
        tampered = list(chain)
        tampered[1] = replace(tampered[1], data={"event": "share", "file": "evil.txt"})
        self.assertFalse(validate_chain(tampered)[0])

    def test_broken_link(self):
        chain = [create_genesis()]
        chain.append(append_block(chain, {"event": "share", "file": "a.txt"}))
        chain.append(append_block(chain, {"event": "share", "file": "b.txt"}))
        tampered = list(chain)
        tampered[2] = replace(tampered[2], prev_hash="f" * 64)
        self.assertFalse(validate_chain(tampered)[0])

    def test_ledger_persistence_and_tamper(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger.json"
            ledger = Ledger(path)
            ledger.append({"event": "share", "file": "note.txt"})
            self.assertTrue(ledger.validate()[0])
            self.assertTrue(Ledger(path).validate()[0])
            raw = json.loads(path.read_text(encoding="utf-8"))
            raw["blocks"][1]["data"]["file"] = "tampered.txt"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                Ledger(path)

    def test_invalid_ledger_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger.json"
            path.write_text(json.dumps({"version": 99, "blocks": []}), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                Ledger(path)


class KeyStoreTests(unittest.TestCase):
    def test_identity_lifecycle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = KeyStore(root, "Ali", b"password-123")
            identity = store.initialize()
            self.assertEqual(identity.name, "Ali")
            self.assertEqual(len(identity.fingerprint), 64)
            for path in (
                store.identity_path,
                store.user_key_path,
                store.user_certificate_path,
                store.user_public_key_path,
                store.ca_certificate_path,
                store.ca_private_key_path,
            ):
                self.assertTrue(path.exists(), path)
            self.assertEqual(load_identity(root, b"password-123").fingerprint, identity.fingerprint)
            with self.assertRaises(CryptoError):
                load_identity(root, b"wrong-password")
            with self.assertRaises(ConfigError):
                KeyStore(root, "Ali", b"password-123").initialize()

    def test_same_ca_can_issue_second_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            first = KeyStore(base / "one", "Ali", b"password-123").initialize()
            ca_key = KeyStore(base / "one", "Ali", b"password-123").load_ca_private_key()
            second_store = KeyStore(base / "two", "Sara", b"password-123", ca_private_key=ca_key, ca_certificate=first.ca_certificate)
            second = second_store.initialize()
            self.assertEqual(certificate_common_name(second.certificate), "Sara")
            self.assertTrue(verify_certificate(second.certificate, first.ca_certificate))


class PackagerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.alice_store = KeyStore(cls.root / "alice", "Alice", b"password-123")
        cls.alice = cls.alice_store.initialize()
        cls.ca_key = cls.alice_store.load_ca_private_key()
        cls.ca_certificate = cls.alice.ca_certificate
        cls.bob_key, bob_public = generate_rsa_keypair()
        cls.bob_certificate = issue_certificate(cls.ca_key, cls.ca_certificate, "Bob", bob_public)
        cls.carol_key, carol_public = generate_rsa_keypair()
        cls.carol_certificate = issue_certificate(cls.ca_key, cls.ca_certificate, "Carol", carol_public)
        cls.data = b"Hello Bob, this is a secure BitShare package.\n"
        cls.package = build_package(
            cls.data,
            filename="note.txt",
            sender_name="Alice",
            sender_private_key=cls.alice.private_key,
            sender_certificate=cls.alice.certificate,
            recipient_certificate=cls.bob_certificate,
        )

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def open(self, package, **overrides):
        options = {
            "recipient_private_key": self.bob_key,
            "recipient_certificate": self.bob_certificate,
            "ca_certificate": self.ca_certificate,
        }
        options.update(overrides)
        return open_package(package, **options)

    def test_full_open(self):
        opened = self.open(self.package, expected_sender_name="Alice")
        self.assertEqual(opened.data, self.data)
        self.assertEqual(opened.filename, "note.txt")
        self.assertEqual(opened.sha256, self.package["manifest"]["file"]["sha256"])
        self.assertEqual(opened.cipher, AES_GCM)
        self.assertEqual(opened.sender_fingerprint, self.alice.fingerprint)

    def test_pinned_fingerprint_trust(self):
        opened = self.open(self.package, ca_certificate=None, trusted_sender_fingerprint=self.alice.fingerprint)
        self.assertEqual(opened.data, self.data)

    def test_missing_trust_anchor(self):
        with self.assertRaises(ConfigError):
            self.open(self.package, ca_certificate=None)

    def test_rogue_ca(self):
        _, rogue_ca = create_ca(common_name="Rogue CA")
        with self.assertRaises(AuthError):
            self.open(self.package, ca_certificate=rogue_ca)

    def test_wrong_recipient(self):
        with self.assertRaises(AuthError):
            self.open(self.package, recipient_private_key=self.carol_key, recipient_certificate=self.carol_certificate)

    def test_tampered_payload(self):
        tampered = copy.deepcopy(self.package)
        raw = bytearray(base64.b64decode(tampered["payload"]["ciphertext"]))
        raw[0] ^= 1
        tampered["payload"]["ciphertext"] = base64.b64encode(raw).decode("ascii")
        with self.assertRaises(IntegrityError):
            self.open(tampered)

    def test_tampered_manifest(self):
        tampered = copy.deepcopy(self.package)
        tampered["manifest"]["file"]["sha256"] = "0" * 64
        with self.assertRaises(AuthError):
            self.open(tampered)

    def test_swapped_sender_certificate(self):
        tampered = copy.deepcopy(self.package)
        tampered["manifest"]["sender"]["certificate"] = export_certificate(self.bob_certificate).decode("ascii")
        with self.assertRaises(IntegrityError):
            self.open(tampered)

    def test_expired_sender_certificate(self):
        future = datetime.now(timezone.utc) + timedelta(days=400)
        with self.assertRaises(AuthError):
            self.open(self.package, at_time=future)

    def test_chacha20_package(self):
        package = build_package(
            self.data,
            filename="note.txt",
            sender_name="Alice",
            sender_private_key=self.alice.private_key,
            sender_certificate=self.alice.certificate,
            recipient_certificate=self.bob_certificate,
            cipher=CHACHA20_POLY1305,
        )
        opened = self.open(package)
        self.assertEqual(opened.data, self.data)
        self.assertEqual(opened.cipher, CHACHA20_POLY1305)

    def test_file_round_trip(self):
        package_path = self.root / "note.pkg"
        write_package(self.package, package_path)
        self.assertEqual(read_package(package_path)["manifest"]["file"]["name"], "note.txt")
        opened = open_file(
            package_path,
            recipient_private_key=self.bob_key,
            recipient_certificate=self.bob_certificate,
            ca_certificate=self.ca_certificate,
        )
        inbox = self.root / "inbox"
        saved = opened.save(inbox)
        self.assertEqual(saved.read_bytes(), self.data)

    def test_seal_file(self):
        source = self.root / "source.txt"
        source.write_bytes(self.data)
        destination = self.root / "sealed.pkg"
        package = seal_file(
            source,
            destination,
            sender_name="Alice",
            sender_private_key=self.alice.private_key,
            sender_certificate=self.alice.certificate,
            recipient_certificate=self.bob_certificate,
        )
        self.assertEqual(package["format"], "bitshare-package")
        self.assertTrue(destination.exists())

    def test_path_traversal_filename_rejected(self):
        with self.assertRaises(ValueError):
            build_package(
                self.data,
                filename="../evil.txt",
                sender_name="Alice",
                sender_private_key=self.alice.private_key,
                sender_certificate=self.alice.certificate,
                recipient_certificate=self.bob_certificate,
            )

    def test_unknown_fields_rejected(self):
        tampered = copy.deepcopy(self.package)
        tampered["extra"] = "field"
        with self.assertRaises(ValueError):
            package_bytes(tampered)


if __name__ == "__main__":
    unittest.main()
