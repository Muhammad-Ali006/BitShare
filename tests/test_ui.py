from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bitshare.ui import widgets
from bitshare.ui.nav import MenuItem, decode_posix, map_windows_key, menu_frame
from bitshare.ui.screen import Screen
from bitshare.ui.theme import BOLD, RESET, Theme


class ThemeTests(unittest.TestCase):
    def test_color_toggle(self):
        colored = Theme(color=True, unicode=True)
        plain = Theme(color=False, unicode=True)
        self.assertEqual(plain.paint("x", BOLD), "x")
        painted = colored.paint("x", BOLD)
        self.assertTrue(painted.startswith(BOLD))
        self.assertTrue(painted.endswith(RESET))

    def test_box_styles(self):
        self.assertEqual(Theme(True, True).box["h"], "\u2500")
        self.assertEqual(Theme(True, False).box["h"], "-")
        self.assertEqual(Theme(True, True).arrow, "\u25b6")
        self.assertEqual(Theme(True, False).arrow, ">")


class WidthTests(unittest.TestCase):
    def test_ansi_helpers(self):
        self.assertEqual(widgets.strip_ansi("\x1b[31mred\x1b[0m"), "red")
        self.assertEqual(widgets.display_width("\x1b[31mred\x1b[0m"), 3)
        self.assertEqual(widgets.display_width("\u2500\u2502"), 2)

    def test_truncate_and_fit(self):
        self.assertEqual(widgets.truncate("abcdef", 3), "abc")
        self.assertEqual(widgets.truncate("abc", 0), "")
        self.assertEqual(widgets.fit("abc", 6), "abc   ")
        self.assertEqual(widgets.fit("abc", 6, "right"), "   abc")
        self.assertEqual(widgets.fit("abc", 6, "center"), " abc  ")
        self.assertEqual(widgets.display_width(widgets.truncate("\x1b[31mabcdef\x1b[0m", 3)), 3)

    def test_logo_width(self):
        for unicode in (True, False):
            theme = Theme(False, unicode)
            self.assertLessEqual(max(widgets.display_width(line) for line in widgets.logo(theme)), 62)


class WidgetTests(unittest.TestCase):
    def test_panel_widths(self):
        for unicode in (True, False):
            theme = Theme(False, unicode)
            for width in (40, 64, 80, 100):
                lines = widgets.panel("Title", ["one", "x" * 300, ""], width, theme)
                for line in lines:
                    self.assertEqual(widgets.display_width(line), width)

    def test_menu_items(self):
        theme = Theme(False, True)
        items = [
            ("1", "Scan", True),
            ("2", "Pair", True),
            ("3", "Quit", False),
        ]
        lines = widgets.menu_items(items, 1, 40, theme)
        self.assertEqual(len(lines), 3)
        self.assertIn(widgets.strip_ansi(lines[1]).strip().split()[0], {"\u25b6", ">"})
        for line in lines:
            self.assertEqual(widgets.display_width(line), 40)

    def test_status_bar(self):
        theme = Theme(False, True)
        for width in (20, 40, 80):
            bar = widgets.status_bar("BitShare 1.0", "ledger: OK", width, theme)
            self.assertEqual(widgets.display_width(bar), width)
            self.assertTrue(bar.startswith("BitShare"))

    def test_progress_bar(self):
        theme = Theme(False, True)
        for width in (20, 40, 80):
            for fraction in (0.0, 0.5, 1.0):
                line = widgets.progress_bar(fraction, width, theme, label="Sending")
                self.assertEqual(widgets.display_width(line), width)
        self.assertIn("100%", widgets.progress_bar(1.0, 40, Theme(False, True)))

    def test_table(self):
        theme = Theme(False, True)
        lines = widgets.table(
            ["Peer", "Address"],
            [["Ali", "192.168.1.5"], ["Sara", "192.168.1.9"]],
            [16, 18],
            theme,
        )
        self.assertEqual(len(lines), 6)
        self.assertEqual(widgets.display_width(lines[1]), 41)

    def test_spinner(self):
        theme = Theme(False, True)
        frames = {widgets.spinner(index, theme) for index in range(10)}
        self.assertGreater(len(frames), 1)
        ascii_frames = {widgets.spinner(index, Theme(False, False)) for index in range(4)}
        self.assertEqual(ascii_frames, set("|/-\\"))

    def test_field_and_badge(self):
        theme = Theme(False, True)
        self.assertEqual(widgets.display_width(widgets.field("Identity", "Ali", 30, theme)), 30)
        self.assertIn("OK", widgets.badge("OK", True, theme))


class NavigationTests(unittest.TestCase):
    def test_windows_keys(self):
        self.assertEqual(map_windows_key("\xe0", "H"), "up")
        self.assertEqual(map_windows_key("\xe0", "P"), "down")
        self.assertEqual(map_windows_key("\xe0", "K"), "left")
        self.assertEqual(map_windows_key("\xe0", "M"), "right")
        self.assertEqual(map_windows_key("\r"), "enter")
        self.assertEqual(map_windows_key("\x1b"), "escape")
        self.assertEqual(map_windows_key("\x03"), "interrupt")
        self.assertEqual(map_windows_key("q"), "q")

    def test_posix_sequences(self):
        self.assertEqual(decode_posix(b"\x1b[A"), "up")
        self.assertEqual(decode_posix(b"\x1b[B"), "down")
        self.assertEqual(decode_posix(b"\x1b[5~"), "pageup")
        self.assertEqual(decode_posix(b"\x1b"), "escape")
        self.assertEqual(decode_posix(b"\r"), "enter")
        self.assertEqual(decode_posix(b"\x03"), "interrupt")
        self.assertEqual(decode_posix(b"q"), "q")

    def test_menu_frame(self):
        screen = Screen(theme=Theme(color=False, unicode=True))
        items = [
            MenuItem("1", "Scan for nearby devices"),
            MenuItem("2", "Pair with a device"),
            MenuItem("9", "Disabled option", enabled=False),
        ]
        lines = menu_frame(screen, items, 1, footer="hint bar")
        for line in lines:
            self.assertEqual(widgets.display_width(line), screen.width)
        joined = "\n".join(lines)
        self.assertIn("BitShare", joined)
        self.assertIn("hint bar", joined)
        self.assertIn("\u25b6", joined)

    def test_screen_size(self):
        screen = Screen(theme=Theme(color=False, unicode=True))
        columns, rows = screen.size()
        self.assertGreaterEqual(columns, 1)
        self.assertGreaterEqual(rows, 1)
        self.assertEqual(screen.width, columns)
        self.assertEqual(screen.height, rows)


if __name__ == "__main__":
    unittest.main()
