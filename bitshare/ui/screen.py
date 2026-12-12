from __future__ import annotations

import ctypes
import os
import shutil
import sys

from .theme import Theme, detect_theme

ALT_SCREEN_ON = "\x1b[?1049h"
ALT_SCREEN_OFF = "\x1b[?1049l"
HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"
CLEAR = "\x1b[2J"
HOME = "\x1b[H"
CLEAR_TO_END = "\x1b[J"
MIN_COLUMNS = 64
MIN_ROWS = 20
FALLBACK_SIZE = (80, 24)


def enable_ansi() -> bool:
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        return True
    except (AttributeError, OSError):
        return False


class Screen:
    def __init__(self, theme: Theme | None = None) -> None:
        self.theme = theme or detect_theme()
        self._entered = False

    def __enter__(self) -> Screen:
        enable_ansi()
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stdin.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
        self.write(ALT_SCREEN_ON + HIDE_CURSOR + CLEAR + HOME)
        self._entered = True
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.write(HOME + CLEAR_TO_END + SHOW_CURSOR + ALT_SCREEN_OFF)
        self._entered = False
        return False

    def size(self) -> tuple[int, int]:
        columns, rows = shutil.get_terminal_size(FALLBACK_SIZE)
        return max(columns, 1), max(rows, 1)

    @property
    def width(self) -> int:
        return self.size()[0]

    @property
    def height(self) -> int:
        return self.size()[1]

    @property
    def too_small(self) -> bool:
        columns, rows = self.size()
        return columns < MIN_COLUMNS or rows < MIN_ROWS

    def clear(self) -> None:
        self.write(CLEAR + HOME)

    def write(self, text: str) -> None:
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:
            encoding = sys.stdout.encoding or "ascii"
            sys.stdout.write(text.encode(encoding, "replace").decode(encoding))
        sys.stdout.flush()

    def render(self, lines: list[str]) -> None:
        body = HOME + "\n".join(lines) + "\n" + CLEAR_TO_END
        self.write(body)

    def message(self, text: str) -> None:
        self.render([text])


def ensure_terminal_size(screen: Screen) -> bool:
    if not screen.too_small:
        return True
    columns, rows = screen.size()
    screen.render(
        [
            "",
            f"Terminal is too small: {columns}x{rows}.",
            f"Please resize to at least {MIN_COLUMNS}x{MIN_ROWS}.",
            "",
            "Press Ctrl+C to exit.",
        ]
    )
    return False
