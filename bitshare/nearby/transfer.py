from __future__ import annotations

import hmac
import json
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from ..iscrypto.certificates import (
    certificate_common_name,
    certificate_fingerprint,
    certificate_validity,
    export_certificate,
    import_certificate,
)
from ..iscrypto.errors import AuthError, BitShareError, ConfigError, IntegrityError, PeerError, ProtocolError
from ..iscrypto.hashing import sha256_bytes, verify_digest
from ..iscrypto.keystore import Identity
from ..iscrypto.packager import MAX_FILE_SIZE, OpenedPackage, build_package, open_package
from .pairing import format_code, normalize_fingerprint, session_code
from .protocol import MAX_CHUNK_SIZE, recv_chunk, recv_frame, send_chunk, send_frame
from .trust import TrustStore

TRANSFER_PROTOCOL = "bitshare-transfer"
TRANSFER_VERSION = 1
DEFAULT_TCP_PORT = 37021
DEFAULT_TIMEOUT = 30.0
MAX_PACKAGE_SIZE = 96 * 1024 * 1024
MAX_FILENAME_LENGTH = 120

OfferCallback = Callable[["TransferPeer", str, int, bool], bool]
VerifyCallback = Callable[["TransferPeer"], bool]
ProgressCallback = Callable[[int, int], None]


@dataclass(frozen=True)
class TransferPeer:
    name: str
    fingerprint: str
    certificate: x509.Certificate
    code: str

    @property
    def display_code(self) -> str:
        return format_code(self.code)


@dataclass(frozen=True)
class TransferResult:
    direction: str
    filename: str
    size: int
    sha256: str
    peer_name: str
    peer_fingerprint: str
    package_sha256: str


@dataclass(frozen=True)
class ReceivedFile:
    package: OpenedPackage
    result: TransferResult


def _safe_filename(filename: object) -> str:
    if not isinstance(filename, str):
        raise ValueError("filename must be a string")
    cleaned = filename.strip()
    if not cleaned or cleaned in {".", ".."}:
        raise ValueError("filename must not be empty")
    if "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise ValueError("filename must not contain path separators")
    if len(cleaned) > MAX_FILENAME_LENGTH:
        raise ValueError("filename is too long")
    if any(ord(char) < 32 for char in cleaned):
        raise ValueError("filename must not contain control characters")
    return cleaned


def _safe_name(name: object) -> str:
    if not isinstance(name, str):
        raise ValueError("peer name must be a string")
    cleaned = name.strip()
    if not cleaned or len(cleaned) > 64:
        raise ValueError("peer name must be between 1 and 64 characters")
    if any(ord(char) < 32 for char in cleaned):
        raise ValueError("peer name must not contain control characters")
    return cleaned


def _valid_size(value: object, maximum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
        raise ValueError("size is invalid")
    return value


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value.lower())
    )


def _validate_identity(identity: Identity) -> None:
    if not isinstance(identity, Identity):
        raise TypeError("identity must be a KeyStore identity")
    if not hmac.compare_digest(
        certificate_fingerprint(identity.certificate, colon=False),
        normalize_fingerprint(identity.fingerprint),
    ):
        raise ConfigError("identity fingerprint does not match its certificate")
    if certificate_common_name(identity.certificate) != _safe_name(identity.name):
        raise ConfigError("identity name does not match its certificate")


def _require_type(message: dict, expected: str) -> None:
    if message.get("type") != expected:
        raise ProtocolError(f"expected a {expected} frame")


def _peer_from_identity(
    message: dict,
    own_fingerprint: str,
    *,
    expected_fingerprint: str | None = None,
    expected_name: str | None = None,
) -> TransferPeer:
    try:
        name = _safe_name(message.get("name"))
        fingerprint = normalize_fingerprint(message.get("fingerprint"))
    except (TypeError, ValueError) as exc:
        raise ProtocolError("peer identity is invalid") from exc
    certificate_pem = message.get("certificate")
    if not isinstance(certificate_pem, str) or not certificate_pem:
        raise ProtocolError("peer certificate is missing")
    if len(certificate_pem) > 16_384:
        raise ProtocolError("peer certificate is too large")
    try:
        certificate = import_certificate(certificate_pem.encode("ascii"))
    except (UnicodeEncodeError, BitShareError) as exc:
        raise ProtocolError("peer certificate is not valid") from exc
    actual_fingerprint = certificate_fingerprint(certificate, colon=False)
    if not hmac.compare_digest(actual_fingerprint, fingerprint):
        raise AuthError("peer certificate fingerprint does not match the announced identity")
    if certificate_common_name(certificate) != name:
        raise AuthError("peer certificate identity does not match the announced name")
    not_before, not_after = certificate_validity(certificate)
    moment = datetime.now(timezone.utc)
    if moment < not_before or moment > not_after:
        raise AuthError("peer certificate is not currently valid")
    if expected_fingerprint is not None:
        if not hmac.compare_digest(normalize_fingerprint(expected_fingerprint), fingerprint):
            raise AuthError("peer certificate fingerprint does not match the discovered device")
    if expected_name is not None and expected_name != name:
        raise AuthError("peer certificate identity does not match the discovered device")
    return TransferPeer(
        name=name,
        fingerprint=fingerprint,
        certificate=certificate,
        code=session_code(own_fingerprint, fingerprint),
    )


def _identity_payload(kind: str, identity: Identity) -> dict:
    return {
        "type": kind,
        "name": identity.name,
        "fingerprint": identity.fingerprint,
        "certificate": export_certificate(identity.certificate).decode("ascii"),
    }


def _send_error(sock: socket.socket, reason: str) -> None:
    try:
        send_frame(sock, {"type": "error", "reason": reason[:200]})
    except BitShareError:
        pass


def _reason(message: dict) -> str:
    reason = message.get("reason")
    return reason[:200] if isinstance(reason, str) and reason else "transfer failed"


def _report(progress: ProgressCallback | None, done: int, total: int) -> None:
    if progress is not None:
        progress(min(done, total), total)


def _connect(host: str, port: int, timeout: float) -> socket.socket:
    if not isinstance(host, str) or not host:
        raise ValueError("host must be a non-empty string")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    try:
        return socket.create_connection((host, port), timeout=max(float(timeout), 1.0))
    except OSError as exc:
        raise PeerError(f"could not connect to {host}:{port}") from exc


def send_file(
    source: str | Path,
    host: str,
    port: int,
    *,
    identity: Identity,
    trust_store: TrustStore,
    expected_fingerprint: str | None = None,
    expected_name: str | None = None,
    allow_unpaired: bool = False,
    on_verify: VerifyCallback | None = None,
    on_progress: ProgressCallback | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> TransferResult:
    _validate_identity(identity)
    path = Path(source)
    if not path.is_file():
        raise FileNotFoundError(f"file not found: {path}")
    data = path.read_bytes()
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("file is too large for a single transfer")
    filename = _safe_filename(path.name)

    sock = _connect(host, port, timeout)
    try:
        sock.settimeout(max(float(timeout), 1.0))
        hello = _identity_payload("hello", identity)
        hello["protocol"] = TRANSFER_PROTOCOL
        hello["version"] = TRANSFER_VERSION
        send_frame(sock, hello)
        send_frame(sock, {"type": "offer", "filename": filename, "size": len(data)})

        decision = recv_frame(sock)
        if decision.get("type") == "decline":
            raise PeerError(_reason(decision))
        if decision.get("type") == "error":
            raise PeerError(_reason(decision))
        _require_type(decision, "accept")
        peer = _peer_from_identity(
            decision,
            identity.fingerprint,
            expected_fingerprint=expected_fingerprint,
            expected_name=expected_name,
        )

        trusted = trust_store.is_trusted(peer.fingerprint)
        if not trusted:
            if not allow_unpaired:
                _send_error(sock, "peer is not paired")
                raise AuthError("recipient is not a paired device")
            if on_verify is None or not on_verify(peer):
                _send_error(sock, "sender declined the transfer")
                raise PeerError("sender declined to trust the recipient")

        package = build_package(
            data,
            filename=filename,
            sender_name=identity.name,
            sender_private_key=identity.private_key,
            sender_certificate=identity.certificate,
            recipient_certificate=peer.certificate,
        )
        package_data = json.dumps(package, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(package_data) > MAX_PACKAGE_SIZE:
            _send_error(sock, "package is too large")
            raise ValueError("package is too large for the transfer protocol")
        package_sha256 = sha256_bytes(package_data)
        send_frame(sock, {"type": "payload", "size": len(package_data), "sha256": package_sha256})
        _report(on_progress, 0, len(package_data))
        for offset in range(0, len(package_data), MAX_CHUNK_SIZE):
            chunk = package_data[offset : offset + MAX_CHUNK_SIZE]
            send_chunk(sock, chunk)
            _report(on_progress, offset + len(chunk), len(package_data))
        send_frame(sock, {"type": "done", "sha256": package_sha256})

        complete = recv_frame(sock)
        if complete.get("type") == "error":
            raise PeerError(_reason(complete))
        _require_type(complete, "complete")
        if complete.get("filename") != filename:
            raise IntegrityError("recipient confirmed a different file name")
        if not verify_digest(package_sha256, str(complete.get("sha256", ""))):
            raise IntegrityError("recipient confirmed a different package hash")

        if not trusted:
            trust_store.pin(peer.name, peer.fingerprint)
        return TransferResult(
            direction="send",
            filename=filename,
            size=len(data),
            sha256=sha256_bytes(data),
            peer_name=peer.name,
            peer_fingerprint=peer.fingerprint,
            package_sha256=package_sha256,
        )
    finally:
        try:
            sock.close()
        except OSError:
            pass


class TransferServer:
    def __init__(
        self,
        identity: Identity,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_TCP_PORT,
        trust_store: TrustStore | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        auto_pin: bool = True,
    ) -> None:
        _validate_identity(identity)
        self.identity = identity
        self.host = host
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        self._port = port
        self.trust_store = trust_store if trust_store is not None else TrustStore()
        self.timeout = max(float(timeout), 1.0)
        self.auto_pin = bool(auto_pin)
        self._sock: socket.socket | None = None

    @property
    def port(self) -> int:
        if self._sock is not None:
            return self._sock.getsockname()[1]
        return self._port

    def start(self) -> TransferServer:
        if self._sock is not None:
            return self
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((self.host, self._port))
        sock.listen(1)
        sock.settimeout(0.5)
        self._port = sock.getsockname()[1]
        self._sock = sock
        return self

    def accept_one(
        self,
        *,
        on_offer: OfferCallback | None = None,
        on_progress: ProgressCallback | None = None,
        timeout: float | None = None,
    ) -> ReceivedFile | None:
        if self._sock is None:
            self.start()
        assert self._sock is not None
        deadline = None if timeout is None else time.monotonic() + max(float(timeout), 0.1)
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                return None
            try:
                connection, address = self._sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._sock is None:
                    return None
                raise PeerError("could not accept a connection") from exc
            if deadline is not None and time.monotonic() >= deadline:
                connection.close()
                return None
            connection.settimeout(self.timeout)
            with connection:
                try:
                    return self._session(connection, on_offer, on_progress)
                except BitShareError as exc:
                    _send_error(connection, str(exc))
                    raise

    def _session(
        self,
        connection: socket.socket,
        on_offer: OfferCallback | None,
        on_progress: ProgressCallback | None,
    ) -> ReceivedFile | None:
        hello = recv_frame(connection)
        _require_type(hello, "hello")
        if hello.get("protocol") != TRANSFER_PROTOCOL or hello.get("version") != TRANSFER_VERSION:
            raise ProtocolError("peer speaks an incompatible transfer protocol")
        sender = _peer_from_identity(hello, self.identity.fingerprint)

        offer = recv_frame(connection)
        _require_type(offer, "offer")
        try:
            filename = _safe_filename(offer.get("filename"))
            size = _valid_size(offer.get("size"), MAX_FILE_SIZE)
        except ValueError as exc:
            raise ProtocolError(str(exc)) from exc

        trusted = self.trust_store.is_trusted(sender.fingerprint)
        accepted = on_offer(sender, filename, size, trusted) if on_offer is not None else trusted
        if not accepted:
            send_frame(connection, {"type": "decline", "reason": "recipient declined the transfer"})
            return None

        send_frame(connection, _identity_payload("accept", self.identity))

        header = recv_frame(connection)
        if header.get("type") == "error":
            raise PeerError(_reason(header))
        _require_type(header, "payload")
        try:
            total = _valid_size(header.get("size"), MAX_PACKAGE_SIZE)
        except ValueError as exc:
            raise ProtocolError(str(exc)) from exc
        if total == 0:
            raise ProtocolError("package must not be empty")
        declared_sha256 = header.get("sha256")
        if not _is_digest(declared_sha256):
            raise ProtocolError("package hash is invalid")
        declared_sha256 = str(declared_sha256)

        received = bytearray()
        _report(on_progress, 0, total)
        while len(received) < total:
            remaining = total - len(received)
            chunk = recv_chunk(connection, max_size=min(remaining, MAX_CHUNK_SIZE))
            received.extend(chunk)
            _report(on_progress, len(received), total)
        package_sha256 = sha256_bytes(bytes(received))
        if not verify_digest(declared_sha256, package_sha256):
            raise IntegrityError("received package does not match its hash")

        done = recv_frame(connection)
        if done.get("type") == "error":
            raise PeerError(_reason(done))
        _require_type(done, "done")
        done_sha256 = done.get("sha256")
        if not _is_digest(done_sha256) or not verify_digest(str(done_sha256), package_sha256):
            raise IntegrityError("sender finished with a different package hash")

        try:
            package = json.loads(received.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProtocolError("received package is not valid JSON") from exc
        if not isinstance(package, dict):
            raise ProtocolError("received package is not an object")

        try:
            opened = open_package(
                package,
                recipient_private_key=self.identity.private_key,
                recipient_certificate=self.identity.certificate,
                trusted_sender_fingerprint=sender.fingerprint,
                expected_sender_name=sender.name,
            )
        except (BitShareError, ValueError) as exc:
            raise AuthError(f"package verification failed: {exc}") from exc
        if opened.filename != filename:
            raise IntegrityError("package file name does not match the offer")
        if len(opened.data) != size:
            raise IntegrityError("package file size does not match the offer")

        send_frame(
            connection,
            {"type": "complete", "filename": opened.filename, "sha256": package_sha256},
        )

        if not trusted and self.auto_pin:
            self.trust_store.pin(sender.name, sender.fingerprint)
        result = TransferResult(
            direction="receive",
            filename=opened.filename,
            size=len(opened.data),
            sha256=opened.sha256,
            peer_name=sender.name,
            peer_fingerprint=sender.fingerprint,
            package_sha256=package_sha256,
        )
        return ReceivedFile(package=opened, result=result)

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()

    def __enter__(self) -> TransferServer:
        return self.start()

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.close()
        return False
