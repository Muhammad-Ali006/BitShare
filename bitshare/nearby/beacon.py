from __future__ import annotations

import json
import os
import socket
import threading
import time
from dataclasses import dataclass

BEACON_APP = "bitshare"
BEACON_VERSION = 1
DEFAULT_BEACON_PORT = 37020
DEFAULT_TCP_PORT = 37021
BEACON_INTERVAL = 2.0
PEER_TIMEOUT = 10.0
MAX_DATAGRAM = 1024
BROADCAST_ADDRESS = "255.255.255.255"

_HEX_DIGITS = frozenset("0123456789abcdef")


def _validate_name(name: str) -> str:
    if not isinstance(name, str):
        raise TypeError("peer name must be a string")
    cleaned = name.strip()
    if not cleaned or len(cleaned) > 64:
        raise ValueError("peer name must be between 1 and 64 characters")
    if any(ord(char) < 32 for char in cleaned):
        raise ValueError("peer name must not contain control characters")
    return cleaned


def _validate_fingerprint(fingerprint: str) -> str:
    if not isinstance(fingerprint, str):
        raise TypeError("fingerprint must be a string")
    cleaned = fingerprint.strip().lower()
    if len(cleaned) != 64 or any(char not in _HEX_DIGITS for char in cleaned):
        raise ValueError("fingerprint must be 64 hexadecimal characters")
    return cleaned


def _validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    return port


@dataclass(frozen=True)
class Peer:
    name: str
    host: str
    port: int
    fingerprint: str
    last_seen: float

    def age(self, now: float | None = None) -> float:
        return max((now if now is not None else time.monotonic()) - self.last_seen, 0.0)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "fingerprint": self.fingerprint,
        }


def announcement_bytes(name: str, tcp_port: int, fingerprint: str) -> bytes:
    payload = {
        "app": BEACON_APP,
        "kind": "announce",
        "version": BEACON_VERSION,
        "name": _validate_name(name),
        "port": _validate_port(tcp_port),
        "fingerprint": _validate_fingerprint(fingerprint),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def query_bytes() -> bytes:
    payload = {"app": BEACON_APP, "kind": "query", "version": BEACON_VERSION}
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def parse_datagram(data: bytes, host: str, *, last_seen: float | None = None) -> Peer | None:
    if not isinstance(data, bytes) or len(data) > MAX_DATAGRAM:
        return None
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("app") != BEACON_APP or payload.get("version") != BEACON_VERSION:
        return None
    if set(payload) != {"app", "kind", "version", "name", "port", "fingerprint"}:
        return None
    if not isinstance(host, str) or not host:
        return None
    try:
        return Peer(
            name=_validate_name(payload["name"]),
            host=host,
            port=_validate_port(payload["port"]),
            fingerprint=_validate_fingerprint(payload["fingerprint"]),
            last_seen=last_seen if last_seen is not None else time.monotonic(),
        )
    except (TypeError, ValueError):
        return None


def is_query(data: bytes) -> bool:
    if not isinstance(data, bytes) or len(data) > MAX_DATAGRAM:
        return False
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    return (
        isinstance(payload, dict)
        and set(payload) == {"app", "kind", "version"}
        and payload.get("app") == BEACON_APP
        and payload.get("kind") == "query"
        and payload.get("version") == BEACON_VERSION
    )


class BeaconBroadcaster:
    def __init__(
        self,
        name: str,
        tcp_port: int,
        fingerprint: str,
        *,
        beacon_port: int = DEFAULT_BEACON_PORT,
        targets: list[str] | None = None,
        interval: float = BEACON_INTERVAL,
    ) -> None:
        self.payload = announcement_bytes(name, tcp_port, fingerprint)
        self.beacon_port = _validate_port(beacon_port)
        self.targets = list(targets) if targets else [BROADCAST_ADDRESS]
        if not self.targets or any(not isinstance(target, str) or not target for target in self.targets):
            raise ValueError("targets must be a non-empty list of host names")
        self.interval = max(float(interval), 0.2)
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _ensure_socket(self) -> socket.socket:
        if self._sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self._sock = sock
        return self._sock

    def send_once(self) -> None:
        sock = self._ensure_socket()
        for target in self.targets:
            try:
                sock.sendto(self.payload, (target, self.beacon_port))
            except OSError:
                continue

    def _run(self) -> None:
        while not self._stop.is_set():
            self.send_once()
            self._stop.wait(self.interval)

    def start(self) -> BeaconBroadcaster:
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="bitshare-beacon-send", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self) -> BeaconBroadcaster:
        return self.start()

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.stop()
        return False


class PeerListener:
    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = DEFAULT_BEACON_PORT,
        name: str = "",
        tcp_port: int = DEFAULT_TCP_PORT,
        fingerprint: str = "",
        peer_timeout: float = PEER_TIMEOUT,
    ) -> None:
        self.host = host
        self._port = _validate_port(port) if port else 0
        self.peer_timeout = max(float(peer_timeout), 1.0)
        self._name = _validate_name(name) if name else ""
        self._tcp_port = _validate_port(tcp_port)
        self._fingerprint = _validate_fingerprint(fingerprint) if fingerprint else ""
        if bool(self._name) != bool(self._fingerprint):
            raise ValueError("name and fingerprint must be provided together")
        self._payload = (
            announcement_bytes(self._name, self._tcp_port, self._fingerprint) if self._name else b""
        )
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._peers: dict[str, Peer] = {}
        self._lock = threading.Lock()
        self.last_error: str | None = None

    @property
    def port(self) -> int:
        if self._sock is not None:
            try:
                return self._sock.getsockname()[1]
            except OSError:
                pass
        return self._port

    @property
    def fingerprint(self) -> str:
        return self._fingerprint

    def start(self) -> PeerListener:
        if self._sock is not None:
            return self
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        sock.bind((self.host, self._port))
        self._port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="bitshare-beacon-recv", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, address = self._sock.recvfrom(MAX_DATAGRAM + 1)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._stop.is_set():
                    self.last_error = str(exc)
                return
            if len(data) > MAX_DATAGRAM:
                continue
            if is_query(data):
                if self._payload:
                    try:
                        self._sock.sendto(self._payload, address)
                    except OSError:
                        continue
                continue
            peer = parse_datagram(data, address[0])
            if peer is None or peer.fingerprint == self._fingerprint:
                continue
            with self._lock:
                self._peers[peer.fingerprint] = peer

    def peers(self, *, now: float | None = None) -> list[Peer]:
        moment = now if now is not None else time.monotonic()
        with self._lock:
            stale = [
                fingerprint
                for fingerprint, peer in self._peers.items()
                if moment - peer.last_seen > self.peer_timeout
            ]
            for fingerprint in stale:
                del self._peers[fingerprint]
            active = list(self._peers.values())
        return sorted(active, key=lambda peer: (peer.name.lower(), peer.fingerprint))

    def get(self, fingerprint: str) -> Peer | None:
        cleaned = _validate_fingerprint(fingerprint)
        with self._lock:
            return self._peers.get(cleaned)

    def clear(self) -> None:
        with self._lock:
            self._peers.clear()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self) -> PeerListener:
        return self.start()

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.stop()
        return False


def probe_peer(host: str, *, port: int = DEFAULT_BEACON_PORT, timeout: float = 1.0) -> Peer | None:
    if not isinstance(host, str) or not host:
        raise ValueError("host must be a non-empty string")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(max(float(timeout), 0.1))
    try:
        sock.sendto(query_bytes(), (host, _validate_port(port)))
        data, address = sock.recvfrom(MAX_DATAGRAM + 1)
    except OSError:
        return None
    finally:
        sock.close()
    return parse_datagram(data, address[0])
