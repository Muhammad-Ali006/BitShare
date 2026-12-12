from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ..iscrypto.errors import CryptoError

DEFAULT_TRUST_PATH = "data/trusted_peers.json"
TRUST_FORMAT_VERSION = 1
_HEX_DIGITS = frozenset("0123456789abcdef")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _validate_fingerprint(fingerprint: str) -> str:
    if not isinstance(fingerprint, str):
        raise TypeError("fingerprint must be a string")
    cleaned = fingerprint.strip().lower()
    if len(cleaned) != 64 or any(char not in _HEX_DIGITS for char in cleaned):
        raise ValueError("fingerprint must be 64 hexadecimal characters")
    return cleaned


def _validate_name(name: str) -> str:
    if not isinstance(name, str):
        raise TypeError("peer name must be a string")
    cleaned = name.strip()
    if not cleaned:
        raise ValueError("peer name must not be empty")
    if len(cleaned) > 64:
        raise ValueError("peer name must be at most 64 characters")
    if any(ord(char) < 32 for char in cleaned):
        raise ValueError("peer name must not contain control characters")
    return cleaned


@dataclass(frozen=True)
class TrustedPeer:
    name: str
    fingerprint: str
    pinned_at: str

    def to_dict(self) -> dict:
        return {"name": self.name, "fingerprint": self.fingerprint, "pinned_at": self.pinned_at}

    @classmethod
    def from_dict(cls, entry: dict) -> TrustedPeer:
        if not isinstance(entry, dict) or set(entry) != {"name", "fingerprint", "pinned_at"}:
            raise ValueError("trusted peer entry has unexpected or missing fields")
        if not isinstance(entry["pinned_at"], str) or not entry["pinned_at"]:
            raise ValueError("pinned_at is invalid")
        return cls(
            name=_validate_name(entry["name"]),
            fingerprint=_validate_fingerprint(entry["fingerprint"]),
            pinned_at=entry["pinned_at"],
        )


class TrustStore:
    def __init__(self, path: str | Path = DEFAULT_TRUST_PATH) -> None:
        self.path = Path(path)
        self._peers: dict[str, TrustedPeer] | None = None

    def load(self) -> list[TrustedPeer]:
        if not self.path.exists():
            self._peers = {}
            return []
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CryptoError("trust store is corrupted") from exc
        if not isinstance(document, dict) or set(document) != {"version", "peers"}:
            raise CryptoError("trust store has unexpected or missing fields")
        if document["version"] != TRUST_FORMAT_VERSION or isinstance(document["version"], bool):
            raise CryptoError("unsupported trust store version")
        entries = document["peers"]
        if not isinstance(entries, list):
            raise CryptoError("trust store peers must be a list")
        peers: dict[str, TrustedPeer] = {}
        try:
            for entry in entries:
                peer = TrustedPeer.from_dict(entry)
                peers[peer.fingerprint] = peer
        except (TypeError, ValueError) as exc:
            raise CryptoError("trust store contains an invalid peer") from exc
        self._peers = peers
        return self.entries()

    def _all(self) -> dict[str, TrustedPeer]:
        if self._peers is None:
            self.load()
        assert self._peers is not None
        return self._peers

    def save(self) -> None:
        peers = self._all()
        document = {
            "version": TRUST_FORMAT_VERSION,
            "peers": [peer.to_dict() for peer in sorted(peers.values(), key=lambda item: (item.name, item.fingerprint))],
        }
        payload = json.dumps(document, indent=2, sort_keys=True).encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_bytes(payload)
        os.replace(temporary, self.path)

    def pin(self, name: str, fingerprint: str, *, pinned_at: str | None = None) -> TrustedPeer:
        peer = TrustedPeer(
            name=_validate_name(name),
            fingerprint=_validate_fingerprint(fingerprint),
            pinned_at=pinned_at or _now(),
        )
        self._all()[peer.fingerprint] = peer
        self.save()
        return peer

    def remove(self, fingerprint: str) -> bool:
        cleaned = _validate_fingerprint(fingerprint)
        peers = self._all()
        if cleaned not in peers:
            return False
        del peers[cleaned]
        self.save()
        return True

    def get(self, fingerprint: str) -> TrustedPeer | None:
        return self._all().get(_validate_fingerprint(fingerprint))

    def is_trusted(self, fingerprint: str) -> bool:
        return _validate_fingerprint(fingerprint) in self._all()

    def entries(self) -> list[TrustedPeer]:
        return sorted(self._all().values(), key=lambda item: (item.name, item.fingerprint))

    def __len__(self) -> int:
        return len(self._all())

    def __contains__(self, fingerprint: object) -> bool:
        if not isinstance(fingerprint, str):
            return False
        try:
            return self.is_trusted(fingerprint)
        except ValueError:
            return False
