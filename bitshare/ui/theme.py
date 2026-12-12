from __future__ import annotations

import os
import sys

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
FG_BLACK = "\x1b[30m"
FG_RED = "\x1b[31m"
FG_GREEN = "\x1b[32m"
FG_YELLOW = "\x1b[33m"
FG_BLUE = "\x1b[34m"
FG_MAGENTA = "\x1b[35m"
FG_CYAN = "\x1b[36m"
FG_WHITE = "\x1b[97m"
FG_GRAY = "\x1b[90m"
BG_BLUE = "\x1b[44m"
BG_GREEN = "\x1b[42m"
BG_RED = "\x1b[41m"

BOX_UNICODE = {
    "tl": "\u256d",
    "tr": "\u256e",
    "bl": "\u2570",
    "br": "\u256f",
    "h": "\u2500",
    "v": "\u2502",
    "tee_l": "\u251c",
    "tee_r": "\u2524",
    "tee_t": "\u252c",
    "tee_b": "\u2534",
    "cross": "\u253c",
}

BOX_ASCII = {
    "tl": "+",
    "tr": "+",
    "bl": "+",
    "br": "+",
    "h": "-",
    "v": "|",
    "tee_l": "+",
    "tee_r": "+",
    "tee_t": "+",
    "tee_b": "+",
    "cross": "+",
}


def _stdout_supports_unicode() -> bool:
    encoding = getattr(sys.stdout, "encoding", "") or ""
    if "utf" not in encoding.lower():
        return False
    try:
        "\u256d\u2500\u2502\u2588".encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


class Theme:
    __slots__ = ("color", "unicode")

    def __init__(self, color: bool, unicode: bool) -> None:
        self.color = color
        self.unicode = unicode

    def style(self, *codes: str) -> str:
        if not self.color:
            return ""
        return "".join(codes)

    def paint(self, text: str, *codes: str) -> str:
        if not self.color or not codes:
            return text
        return "".join(codes) + text + RESET

    @property
    def box(self) -> dict[str, str]:
        return BOX_UNICODE if self.unicode else BOX_ASCII

    @property
    def arrow(self) -> str:
        return "\u25b6" if self.unicode else ">"

    @property
    def bullet(self) -> str:
        return "\u2022" if self.unicode else "*"

    @property
    def block(self) -> str:
        return "\u2588" if self.unicode else "#"

    @property
    def shade(self) -> str:
        return "\u2591" if self.unicode else "-"


def detect_theme(
    *,
    color: bool | None = None,
    unicode: bool | None = None,
) -> Theme:
    if color is None:
        is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
        color = is_tty and os.environ.get("TERM", "") != "dumb" and "NO_COLOR" not in os.environ
    if unicode is None:
        unicode = _stdout_supports_unicode()
    return Theme(color=color, unicode=unicode)
