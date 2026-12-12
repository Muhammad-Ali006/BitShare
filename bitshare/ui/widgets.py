from __future__ import annotations

import re
import unicodedata

from .theme import (
    BG_BLUE,
    BG_GREEN,
    BG_RED,
    BOLD,
    DIM,
    FG_BLACK,
    FG_CYAN,
    FG_GRAY,
    FG_WHITE,
    RESET,
    Theme,
)

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

LOGO = [
    r"  ____  _ _    ____  _",
    r" | __ )(_) |_ / ___|| |__   __ _ _ __ ___  ___",
    r" |  _ \| | __\___ \| '_ \ / _` | '__/ _ \/ __|",
    r" | |_) | | |_ ___) | | | | (_| | | |  __/\__ \ ",
    r" |____/|_|\__|____/|_| |_|\__,_|_|  \___||___/",
]


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def char_width(char: str) -> int:
    if unicodedata.combining(char):
        return 0
    if unicodedata.east_asian_width(char) in ("W", "F"):
        return 2
    if ord(char) < 32:
        return 0
    return 1


def display_width(text: str) -> int:
    return sum(char_width(char) for char in strip_ansi(text))


def truncate(text: str, width: int) -> str:
    if width <= 0:
        return ""
    out: list[str] = []
    used = 0
    index = 0
    cut = False
    while index < len(text):
        match = ANSI_RE.match(text, index)
        if match:
            out.append(match.group(0))
            index = match.end()
            continue
        char = text[index]
        size = char_width(char)
        if used + size > width:
            cut = True
            break
        out.append(char)
        used += size
        index += 1
    result = "".join(out)
    if cut and "\x1b[" in text:
        result += RESET
    return result


def fit(text: str, width: int, align: str = "left", fill: str = " ") -> str:
    if width <= 0:
        return ""
    text = truncate(text, width)
    padding = max(width - display_width(text), 0)
    if align == "center":
        left = padding // 2
        return fill * left + text + fill * (padding - left)
    if align == "right":
        return fill * padding + text
    return text + fill * padding


def logo(theme: Theme) -> list[str]:
    return list(LOGO)


def panel(title: str, body: list[str], width: int, theme: Theme, *, padding: int = 1) -> list[str]:
    width = max(width, 10)
    box = theme.box
    inner = width - 2
    lines: list[str] = []
    if title:
        label = f" {truncate(title, max(inner - 4, 1))} "
        used = display_width(label)
        fill = max(inner - 2 - used, 0)
        lines.append(fit(box["tl"] + box["h"] * 2 + label + box["h"] * fill + box["tr"], width))
    else:
        lines.append(fit(box["tl"] + box["h"] * inner + box["tr"], width))
    content_width = max(inner - 2 * padding, 1)
    for line in body or [""]:
        lines.append(
            box["v"]
            + " " * padding
            + fit(line, content_width)
            + " " * padding
            + box["v"]
        )
    lines.append(fit(box["bl"] + box["h"] * inner + box["br"], width))
    return lines


def menu_items(
    items: list[tuple[str, str, bool]],
    selected: int,
    width: int,
    theme: Theme,
) -> list[str]:
    lines: list[str] = []
    for index, (key, label, enabled) in enumerate(items):
        active = index == selected
        marker = theme.arrow if active else " "
        line = fit(f" {marker} {str(key):>2}  {label}", width)
        if active and enabled:
            line = theme.paint(line, BG_BLUE, FG_WHITE, BOLD)
        elif not enabled:
            line = theme.paint(line, FG_GRAY, DIM)
        lines.append(line)
    return lines


def status_bar(left: str, right: str, width: int, theme: Theme) -> str:
    if width <= 0:
        return ""
    left = truncate(left, width)
    right = truncate(right, width)
    if display_width(left) + display_width(right) + 1 > width:
        right = truncate(right, max(width - display_width(left) - 1, 0))
    room = width - display_width(left) - display_width(right)
    if room < 1:
        return truncate(left, width)
    return left + " " * room + right


def progress_bar(fraction: float, width: int, theme: Theme, label: str = "") -> str:
    fraction = max(0.0, min(float(fraction), 1.0))
    prefix = f"{label} " if label else ""
    bar_width = max(width - display_width(prefix) - 7, 5)
    filled = int(round(fraction * bar_width))
    bar = "[" + theme.block * filled + theme.shade * (bar_width - filled) + "]"
    percent = f"{int(round(fraction * 100)):3d}%"
    return fit(prefix + bar + " " + percent, width)


def spinner(index: int, theme: Theme) -> str:
    frames = "\u280b\u2819\u2839\u2838\u283c\u2834\u2826\u2827\u2807\u280f" if theme.unicode else "|/-\\"
    return frames[index % len(frames)]


def divider(width: int, theme: Theme) -> str:
    return theme.box["h"] * max(width, 0)


def field(label: str, value: str, width: int, theme: Theme) -> str:
    prefix = theme.paint(f"{label:<12}", FG_CYAN)
    return fit(prefix + value, width)


def badge(text: str, ok: bool, theme: Theme) -> str:
    background = BG_GREEN if ok else BG_RED
    return theme.paint(f" {text} ", FG_BLACK, background, BOLD)


def table(headers: list[str], rows: list[list[str]], widths: list[int], theme: Theme) -> list[str]:
    box = theme.box

    def separator(left: str, middle: str, right: str) -> str:
        return left + middle.join(box["h"] * (width + 2) for width in widths) + right

    def row(cells: list[str]) -> str:
        parts = [
            " " + fit(cell, width) + " "
            for cell, width in zip(cells, widths)
        ]
        return box["v"] + box["v"].join(parts) + box["v"]

    lines = [separator(box["tl"], box["tee_t"], box["tr"]), row(headers)]
    lines.append(separator(box["tee_l"], box["cross"], box["tee_r"]))
    for entry in rows:
        lines.append(row(entry))
    lines.append(separator(box["bl"], box["tee_b"], box["br"]))
    return lines
