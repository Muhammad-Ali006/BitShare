from __future__ import annotations

import sys

from . import __app_name__, __version__


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in {"-v", "--version"}:
        print(f"{__app_name__} {__version__}")
        return 0
    print(f"{__app_name__} {__version__} - scaffold ready")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
