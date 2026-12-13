from __future__ import annotations

import os
import select
import sys
from dataclasses import dataclass

from .screen import Screen
from .theme import BOLD
from . import widgets

_WIN_SPECIAL = {
    "H": "up",
    "P": "down",
    "K": "left",
    "M": "right",
    "G": "home",
    "O": "end",
    "I": "pageup",
    "Q": "pagedown",
    "S": "delete",
}

_WIN_BASIC = {
    "\r": "enter",
    "\n": "enter",
    "\x1b": "escape",
    "\x08": "backspace",
    "\x7f": "backspace",
    "\t": "tab",
    "\x03": "interrupt",
}

_POSIX_SEQUENCES = {
    b"\x1b[A": "up",
    b"\x1b[B": "down",
    b"\x1b[C": "right",
    b"\x1b[D": "left",
    b"\x1b[H": "home",
    b"\x1b[F": "end",
    b"\x1b[1~": "home",
    b"\x1b[4~": "end",
    b"\x1b[5~": "pageup",
    b"\x1b[6~": "pagedown",
    b"\x1b[3~": "delete",
}


def map_windows_key(first: str, second: str | None = None) -> str:
    if first in ("\x00", "\xe0"):
        return _WIN_SPECIAL.get(second or "", "unknown")
    return _WIN_BASIC.get(first, first)


def decode_posix(data: bytes) -> str:
    if data in _POSIX_SEQUENCES:
        return _POSIX_SEQUENCES[data]
    if data == b"\x1b":
        return "escape"
    if data in (b"\r", b"\n"):
        return "enter"
    if data in (b"\x08", b"\x7f"):
        return "backspace"
    if data == b"\t":
        return "tab"
    if data == b"\x03":
        return "interrupt"
    try:
        return data.decode("utf-8", "ignore") or "unknown"
    except UnicodeDecodeError:
        return "unknown"


class KeyReader:
    def __init__(self) -> None:
        self._fd: int | None = None
        self._original = None
        self._raw = False

    def __enter__(self) -> KeyReader:
        if os.name != "nt" and sys.stdin.isatty():
            import termios
            import tty

            self._fd = sys.stdin.fileno()
            self._original = termios.tcgetattr(self._fd)
            tty.setraw(self._fd)
            self._raw = True
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.restore()
        return False

    def restore(self) -> None:
        if self._raw and self._fd is not None and self._original is not None:
            import termios

            termios.tcsetattr(self._fd, termios.TCSADRAIN, self._original)
        self._raw = False

    def read(self) -> str:
        if os.name == "nt":
            return self._read_windows()
        if self._raw:
            return self._read_posix()
        return self._read_line()

    def _read_windows(self) -> str:
        import msvcrt

        first = msvcrt.getwch()
        if first in ("\x00", "\xe0"):
            return map_windows_key(first, msvcrt.getwch())
        return map_windows_key(first)

    def _read_posix(self) -> str:
        assert self._fd is not None
        data = os.read(self._fd, 1)
        if data == b"\x1b":
            ready, _, _ = select.select([self._fd], [], [], 0.02)
            if ready:
                data += os.read(self._fd, 2)
        return decode_posix(data)

    def _read_line(self) -> str:
        line = sys.stdin.readline()
        if not line:
            return "interrupt"
        text = line.strip()
        mapping = {"": "enter", "w": "up", "s": "down", "a": "left", "d": "right"}
        return mapping.get(text.lower(), text)


@dataclass(frozen=True)
class MenuItem:
    key: str
    label: str
    enabled: bool = True
    action: str | None = None


def _first_enabled(items: list[MenuItem], start: int, reverse: bool = False) -> int:
    if not items:
        return 0
    count = len(items)
    index = start % count
    for _ in range(count):
        if items[index].enabled:
            return index
        index = (index - 1) % count if reverse else (index + 1) % count
    return start % count


def _step(items: list[MenuItem], index: int, direction: int) -> int:
    count = len(items)
    candidate = index
    for _ in range(count):
        candidate = (candidate + direction) % count
        if items[candidate].enabled:
            return candidate
    return index


def menu_frame(
    screen: Screen,
    items: list[MenuItem],
    selected: int,
    *,
    title: str = "BitShare",
    subtitle: str = "secure nearby file sharing",
    footer: str = "\u2191\u2193 move \u00b7 Enter select \u00b7 Q quit",
) -> list[str]:
    theme = screen.theme
    width = screen.width
    lines: list[str] = []
    if width >= 62 and theme.unicode:
        lines.extend(widgets.logo(theme))
    else:
        lines.append(theme.paint(title, BOLD))
    if subtitle:
        lines.append(widgets.fit(subtitle, width, "center"))
    lines.append("")
    body = widgets.menu_items(
        [(item.key, item.label, item.enabled) for item in items],
        selected,
        max(width - 4, 10),
        theme,
    )
    lines.extend(widgets.panel(title, body, width, theme))
    lines.append("")
    lines.append(widgets.status_bar("BitShare 1.0", footer, width, theme))
    return [widgets.fit(line, width) for line in lines]


def run_menu(
    screen: Screen,
    items: list[MenuItem],
    *,
    title: str = "BitShare",
    subtitle: str = "secure nearby file sharing",
    footer: str = "\u2191\u2193 move \u00b7 Enter select \u00b7 Q quit",
    start: int = 0,
) -> str | None:
    if not items:
        return None
    selected = _first_enabled(items, start)
    with KeyReader() as reader:
        while True:
            screen.render(menu_frame(screen, items, selected, title=title, subtitle=subtitle, footer=footer))
            key = reader.read()
            if key in ("up", "k"):
                selected = _step(items, selected, -1)
            elif key in ("down", "j"):
                selected = _step(items, selected, 1)
            elif key == "home":
                selected = _first_enabled(items, 0)
            elif key == "end":
                selected = _first_enabled(items, len(items) - 1, reverse=True)
            elif key == "enter":
                if items[selected].enabled:
                    return items[selected].action or items[selected].key
            elif key in ("q", "Q", "escape", "interrupt"):
                return None
            else:
                for item in items:
                    if item.enabled and item.key.lower() == key.lower():
                        return item.action or item.key
