from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SAMPLE = (
    "BitShare secure file sharing sample.\n"
    "This file is used by the cryptography demonstrations and transfer workflow.\n"
)


@dataclass(frozen=True)
class AppPaths:
    root: Path

    @classmethod
    def discover(cls, data_dir: str | Path | None = None) -> AppPaths:
        if data_dir is not None:
            root = Path(data_dir).expanduser()
        elif os.environ.get("BITSHARE_DATA"):
            root = Path(os.environ["BITSHARE_DATA"]).expanduser()
        else:
            root = Path.cwd() / "data"
        return cls(root=root.resolve())

    @property
    def keys(self) -> Path:
        return self.root / "keys"

    @property
    def inbox(self) -> Path:
        return self.root / "inbox"

    @property
    def outbox(self) -> Path:
        return self.root / "outbox"

    @property
    def evidence(self) -> Path:
        return self.root / "evidence"

    @property
    def ledger(self) -> Path:
        return self.root / "ledger.json"

    @property
    def trust(self) -> Path:
        return self.root / "trusted_peers.json"

    @property
    def sample(self) -> Path:
        return self.root / "sample.txt"

    def ensure(self) -> AppPaths:
        for directory in (self.keys, self.inbox, self.outbox, self.evidence):
            directory.mkdir(parents=True, exist_ok=True)
        if not self.sample.exists():
            self.sample.write_text(DEFAULT_SAMPLE, encoding="utf-8")
        return self
