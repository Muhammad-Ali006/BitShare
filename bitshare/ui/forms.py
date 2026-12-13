from __future__ import annotations

import queue
import threading

from . import widgets
from .nav import KeyReader, MenuItem, menu_frame
from .screen import Screen
from .theme import BOLD, FG_CYAN, FG_GREEN, FG_RED, FG_YELLOW


class InputPump:
    def __init__(self) -> None:
        self._reader = KeyReader()
        self._queue: queue.Queue[str | BaseException] = queue.Queue()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False

    def start(self) -> InputPump:
        if self._started:
            return self
        self._reader.__enter__()
        self._started = True
        self._thread = threading.Thread(target=self._run, name="bitshare-input", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                key = self._reader.read()
            except BaseException as exc:
                self._queue.put(exc)
                return
            self._queue.put(key)

    def get(self, timeout: float = 0.1) -> str | None:
        try:
            item = self._queue.get(timeout=timeout)
        except queue.Empty:
            return None
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        self._stop.set()
        self._reader.restore()
        if self._thread is not None:
            self._thread.join(timeout=0.2)
            self._thread = None
        self._started = False


def page_frame(
    screen: Screen,
    title: str,
    body: list[str],
    footer: str = "Enter/Esc close",
) -> list[str]:
    width = screen.width
    lines = widgets.panel(title, body, width, screen.theme)
    lines.append("")
    lines.append(widgets.status_bar("BitShare", footer, width, screen.theme))
    return [widgets.fit(line, width) for line in lines]


def message(screen: Screen, pump: InputPump, title: str, body: list[str], footer: str = "Enter/Esc close") -> None:
    while True:
        screen.render(page_frame(screen, title, body, footer))
        key = pump.get(0.2)
        if key in ("enter", "escape", "q", "Q", "interrupt"):
            return


def scroll(
    screen: Screen,
    pump: InputPump,
    title: str,
    body: list[str],
    footer: str = "Up/Down scroll · PgUp/PgDn · Enter/Esc close",
) -> None:
    lines = body or ["(no output)"]
    offset = 0
    visible = max(screen.height - 6, 3)
    while True:
        chunk = lines[offset : offset + visible]
        position = f"{offset + 1}-{min(offset + visible, len(lines))} of {len(lines)}"
        screen.render(page_frame(screen, title, chunk, f"{footer} · {position}"))
        key = pump.get(0.2)
        if key in ("enter", "escape", "q", "Q", "interrupt"):
            return
        if key in ("down", "j"):
            offset = min(offset + 1, max(len(lines) - visible, 0))
        elif key in ("up", "k"):
            offset = max(offset - 1, 0)
        elif key == "pagedown":
            offset = min(offset + visible, max(len(lines) - visible, 0))
        elif key == "pageup":
            offset = max(offset - visible, 0)
        elif key == "home":
            offset = 0
        elif key == "end":
            offset = max(len(lines) - visible, 0)


def prompt_text(
    screen: Screen,
    pump: InputPump,
    title: str,
    label: str,
    *,
    initial: str = "",
    password: bool = False,
    allow_empty: bool = False,
    max_length: int = 240,
) -> str | None:
    value = initial
    while True:
        shown = "*" * len(value) if password else value
        body = [label, "", f"> {shown}_"]
        if password:
            body.append("")
            body.append("Password is hidden while typing.")
        screen.render(page_frame(screen, title, body, "Enter accept · Esc cancel · Backspace erase"))
        key = pump.get(0.2)
        if key is None:
            continue
        if key in ("escape", "interrupt"):
            return None
        if key == "enter":
            if allow_empty or value.strip():
                return value
            continue
        if key == "backspace":
            value = value[:-1]
            continue
        if len(key) == 1 and key.isprintable() and len(value) < max_length:
            value += key


def prompt_int(
    screen: Screen,
    pump: InputPump,
    title: str,
    label: str,
    *,
    initial: int,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    while True:
        text = prompt_text(screen, pump, title, label, initial=str(initial))
        if text is None:
            return None
        try:
            value = int(text.strip())
        except ValueError:
            message(screen, pump, "Invalid number", [f"{text!r} is not an integer."])
            continue
        if minimum is not None and value < minimum:
            message(screen, pump, "Invalid number", [f"Value must be at least {minimum}."])
            continue
        if maximum is not None and value > maximum:
            message(screen, pump, "Invalid number", [f"Value must be at most {maximum}."])
            continue
        return value


def confirm(
    screen: Screen,
    pump: InputPump,
    title: str,
    lines: list[str],
    *,
    default: bool = False,
    yes_label: str = "Yes",
    no_label: str = "No",
) -> bool:
    hint = "Enter selects the default"
    while True:
        body = list(lines)
        body.extend(["", f"Y  {yes_label}", f"N  {no_label}", "", hint])
        screen.render(page_frame(screen, title, body, "Y/N choose · Esc cancel"))
        key = pump.get(0.2)
        if key in ("y", "Y"):
            return True
        if key in ("n", "N", "escape", "interrupt"):
            return False
        if key == "enter":
            return default


def menu(
    screen: Screen,
    pump: InputPump,
    items: list[MenuItem],
    *,
    title: str = "BitShare",
    subtitle: str = "secure nearby file sharing",
    footer: str = "Up/Down move · Enter select · Q back",
    start: int = 0,
) -> str | None:
    if not items:
        return None
    selected = start
    while not items[selected].enabled:
        selected = (selected + 1) % len(items)
    while True:
        screen.render(menu_frame(screen, items, selected, title=title, subtitle=subtitle, footer=footer))
        key = pump.get(0.2)
        if key is None:
            continue
        if key in ("up", "k"):
            for _ in range(len(items)):
                selected = (selected - 1) % len(items)
                if items[selected].enabled:
                    break
        elif key in ("down", "j"):
            for _ in range(len(items)):
                selected = (selected + 1) % len(items)
                if items[selected].enabled:
                    break
        elif key == "home":
            selected = 0
            while not items[selected].enabled:
                selected = (selected + 1) % len(items)
        elif key == "end":
            selected = len(items) - 1
            while not items[selected].enabled:
                selected = (selected - 1) % len(items)
        elif key == "enter":
            if items[selected].enabled:
                return items[selected].action or items[selected].key
        elif key in ("q", "Q", "escape", "interrupt"):
            return None
        elif len(key) == 1:
            for item in items:
                if item.enabled and item.key.lower() == key.lower():
                    return item.action or item.key


def section(title: str, value: str, width: int, screen: Screen) -> str:
    return widgets.fit(screen.theme.paint(title, BOLD, FG_CYAN) + " " + value, width)


def result_badge(ok: bool, screen: Screen) -> str:
    label = "PASS" if ok else "FAIL"
    return screen.theme.paint(label, BOLD, FG_GREEN if ok else FG_RED)


def warning(text: str, screen: Screen) -> str:
    return screen.theme.paint(text, FG_YELLOW)
