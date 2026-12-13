from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from .iscrypto.blockchain import Ledger
from .iscrypto.keystore import KeyStore
from .lab import all_demos


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the BitShare cryptographic demonstrations.")
    parser.add_argument("--file", default="data/sample.txt", help="sample file used by file demos")
    parser.add_argument("--output", help="write the demonstration transcript to this file")
    args = parser.parse_args(argv)

    source = Path(args.file)
    if not source.is_file():
        parser.error(f"sample file not found: {source}")

    with tempfile.TemporaryDirectory(prefix="bitshare-demo-") as temporary:
        root = Path(temporary)
        store = KeyStore(root / "keys", "Demo User", b"demo-password")
        identity = store.initialize()
        ledger = Ledger(root / "ledger.json")
        ledger.append({"event": "demo", "filename": source.name, "sha256": "0" * 64})
        result = all_demos(identity, source, ledger)
        text = result.title + "\n" + "\n".join(result.lines) + "\n"
        if args.output:
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
