from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .errors import IntegrityError
from .hashing import sha256_bytes

GENESIS_PREV_HASH = "0" * 64
CHAIN_VERSION = 1
DEFAULT_GENESIS_DATA = {"event": "genesis", "app": "BitShare"}


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _is_hex64(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def compute_block_hash(index: int, timestamp: str, data: dict, prev_hash: str) -> str:
    if not isinstance(data, dict):
        raise TypeError("block data must be a dictionary")
    body = {"index": index, "timestamp": timestamp, "data": data, "prev_hash": prev_hash}
    return sha256_bytes(_canonical(body))


@dataclass(frozen=True)
class Block:
    index: int
    timestamp: str
    data: dict
    prev_hash: str
    hash: str

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }

    @classmethod
    def from_dict(cls, payload: dict) -> Block:
        try:
            index = payload["index"]
            timestamp = payload["timestamp"]
            data = payload["data"]
            prev_hash = payload["prev_hash"]
            block_hash = payload["hash"]
        except (KeyError, TypeError) as exc:
            raise ValueError("invalid block record") from exc
        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            raise ValueError("block index must be a non-negative integer")
        if not isinstance(timestamp, str) or not timestamp:
            raise ValueError("block timestamp must be a string")
        if not isinstance(data, dict):
            raise ValueError("block data must be a dictionary")
        if not isinstance(prev_hash, str) or not isinstance(block_hash, str):
            raise ValueError("block hashes must be strings")
        return cls(index=index, timestamp=timestamp, data=data, prev_hash=prev_hash, hash=block_hash)


def create_genesis(data: dict | None = None) -> Block:
    genesis_data = dict(DEFAULT_GENESIS_DATA if data is None else data)
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    block_hash = compute_block_hash(0, timestamp, genesis_data, GENESIS_PREV_HASH)
    return Block(index=0, timestamp=timestamp, data=genesis_data, prev_hash=GENESIS_PREV_HASH, hash=block_hash)


def append_block(chain: list[Block], data: dict) -> Block:
    if not chain:
        raise ValueError("chain must contain a genesis block")
    if not isinstance(data, dict):
        raise TypeError("block data must be a dictionary")
    previous = chain[-1]
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    index = previous.index + 1
    block_hash = compute_block_hash(index, timestamp, data, previous.hash)
    return Block(index=index, timestamp=timestamp, data=dict(data), prev_hash=previous.hash, hash=block_hash)


def validate_chain(chain: list[Block]) -> tuple[bool, str]:
    if not chain:
        return False, "chain is empty"
    genesis = chain[0]
    if genesis.index != 0:
        return False, "genesis block must have index 0"
    if genesis.prev_hash != GENESIS_PREV_HASH:
        return False, "genesis block has an invalid previous hash"
    if not _is_hex64(genesis.hash):
        return False, "genesis block hash is malformed"
    if genesis.hash != compute_block_hash(genesis.index, genesis.timestamp, genesis.data, genesis.prev_hash):
        return False, "genesis block hash does not match its contents"
    for position in range(1, len(chain)):
        block = chain[position]
        previous = chain[position - 1]
        if block.index != previous.index + 1:
            return False, f"block {block.index} has an unexpected index"
        if block.prev_hash != previous.hash:
            return False, f"block {block.index} is not linked to the previous block"
        if not _is_hex64(block.hash):
            return False, f"block {block.index} hash is malformed"
        if block.hash != compute_block_hash(block.index, block.timestamp, block.data, block.prev_hash):
            return False, f"block {block.index} hash does not match its contents"
    return True, "chain is valid"


class Ledger:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.blocks = self._load()

    def _load(self) -> list[Block]:
        if not self.path.exists():
            chain = [create_genesis()]
            self._save(chain)
            return chain
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise IntegrityError("could not read audit ledger") from exc
        if not isinstance(payload, dict) or payload.get("version") != CHAIN_VERSION:
            raise IntegrityError("unsupported audit ledger format")
        records = payload.get("blocks")
        if not isinstance(records, list):
            raise IntegrityError("audit ledger is missing blocks")
        try:
            chain = [Block.from_dict(record) for record in records]
        except ValueError as exc:
            raise IntegrityError("audit ledger contains an invalid block") from exc
        valid, reason = validate_chain(chain)
        if not valid:
            raise IntegrityError(f"audit ledger is corrupted: {reason}")
        return chain

    def _save(self, chain: list[Block] | None = None) -> None:
        blocks = self.blocks if chain is None else chain
        payload = {"version": CHAIN_VERSION, "blocks": [block.to_dict() for block in blocks]}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)

    def append(self, data: dict) -> Block:
        block = append_block(self.blocks, data)
        self.blocks.append(block)
        valid, reason = validate_chain(self.blocks)
        if not valid:
            self.blocks.pop()
            raise IntegrityError(f"refusing to append invalid block: {reason}")
        self._save()
        return block

    def validate(self) -> tuple[bool, str]:
        return validate_chain(self.blocks)

    def entries(self) -> list[dict]:
        return [block.to_dict() for block in self.blocks]

    @property
    def last_hash(self) -> str:
        return self.blocks[-1].hash if self.blocks else GENESIS_PREV_HASH
