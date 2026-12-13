from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bitshare import lab
from bitshare.app import BitShareApp
from bitshare.cli import main as cli_main
from bitshare.config import NetworkConfig
from bitshare.demo import main as demo_main
from bitshare.iscrypto.blockchain import Ledger
from bitshare.iscrypto.keystore import KeyStore
from bitshare.nearby import Peer, TransferResult, TrustStore
from bitshare.paths import AppPaths
from bitshare.storage import unique_path, write_bytes_atomic
from bitshare.ui import forms
from bitshare.ui.nav import MenuItem
from bitshare.ui.theme import Theme


class FakeScreen:
    def __init__(self, width: int = 80, height: int = 24) -> None:
        self.width = width
        self.height = height
        self.theme = Theme(color=False, unicode=True)
        self.rendered: list[str] = []

    def render(self, lines: list[str]) -> None:
        self.rendered = lines


class FakePump:
    def __init__(self, keys: list[str] | None = None) -> None:
        self.keys = list(keys or [])

    def get(self, timeout: float = 0.1) -> str | None:
        return self.keys.pop(0) if self.keys else None


class StorageTests(unittest.TestCase):
    def test_unique_path_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-storage-") as temporary:
            root = Path(temporary)
            first = unique_path(root, "file.txt")
            write_bytes_atomic(first, b"one")
            second = unique_path(root, "file.txt")
            self.assertNotEqual(first, second)
            self.assertEqual(second.name, "file-1.txt")
            self.assertEqual(first.read_bytes(), b"one")

    def test_app_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-paths-") as temporary:
            paths = AppPaths.discover(temporary).ensure()
            self.assertTrue(paths.keys.is_dir())
            self.assertTrue(paths.inbox.is_dir())
            self.assertTrue(paths.outbox.is_dir())
            self.assertTrue(paths.evidence.is_dir())
            self.assertEqual(paths.ledger.name, "ledger.json")
            self.assertEqual(paths.trust.name, "trusted_peers.json")


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="bitshare-lab-")
        root = Path(cls._temporary.name)
        cls.sample = root / "sample.txt"
        cls.sample.write_text("BitShare sample for the cryptography demonstration.\n", encoding="utf-8")
        cls.identity = KeyStore(root / "keys", "Lab User", b"password123").initialize()
        cls.ledger = Ledger(root / "ledger.json")
        cls.ledger.append({"event": "send", "filename": "sample.txt", "sha256": "0" * 64})

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_classical_and_hash(self) -> None:
        classical = lab.classical_demo("Hello", 3, "KEY")
        self.assertIn("Round trip      : PASS", classical.lines)
        hashed = lab.hash_demo(self.sample)
        self.assertIn("Original == modified: False", hashed.lines)

    def test_symmetric_both_ciphers(self) -> None:
        for cipher in ("aes-256-gcm", "chacha20-poly1305"):
            result = lab.symmetric_demo(self.sample, cipher)
            self.assertIn("Correct decrypt : PASS", result.lines)
            self.assertTrue(any("Wrong key" in line and "PASS" in line for line in result.lines))
            self.assertTrue(any("Tampered data" in line and "PASS" in line for line in result.lines))

    def test_signature_certificate_and_ledger(self) -> None:
        signature = lab.signature_demo(self.identity, self.sample)
        self.assertIn("Signature valid     : PASS", signature.lines)
        self.assertTrue(any("Certificate check" in line and "PASS" in line for line in signature.lines))
        ledger = lab.ledger_demo(self.ledger)
        self.assertTrue(any("Chain status : PASS" in line for line in ledger.lines))
        self.assertTrue(any("Tampered copy: PASS" in line for line in ledger.lines))

    def test_math_and_all_demos(self) -> None:
        math = lab.math_demo()
        self.assertTrue(any("gcd(17, 31)" in line for line in math.lines))
        self.assertTrue(any("generator" in line for line in math.lines))
        everything = lab.all_demos(self.identity, self.sample, self.ledger)
        text = "\n".join(everything.lines)
        for task in ("Task 1", "Task 2", "Task 3", "Task 4", "Task 5", "Task 6", "Task 7", "Task 8"):
            self.assertIn(task, text)

    def test_demo_runner_writes_transcript(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-demo-test-") as temporary:
            output = Path(temporary) / "transcript.txt"
            with contextlib.redirect_stdout(io.StringIO()):
                code = demo_main(["--file", str(self.sample), "--output", str(output)])
            self.assertEqual(code, 0)
            text = output.read_text(encoding="utf-8")
            self.assertIn("BitShare crypto demonstration", text)
            self.assertIn("Task 8 - Cryptographic mathematics", text)

    def test_cli_version(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli_main(["--version"]), 0)
        self.assertIn("BitShare", output.getvalue())


class FormTests(unittest.TestCase):
    def test_page_frame_fits_width(self) -> None:
        screen = FakeScreen(width=64)
        lines = forms.page_frame(screen, "Title", ["a" * 200, "short"], "footer")
        self.assertTrue(all(len(line) <= 64 for line in lines))

    def test_menu_selection(self) -> None:
        screen = FakeScreen()
        pump = FakePump(["down", "enter"])
        choice = forms.menu(
            screen,
            pump,
            [MenuItem("A", "First"), MenuItem("B", "Second")],
        )
        self.assertEqual(choice, "B")

    def test_menu_returns_action_for_enter_and_shortcut(self) -> None:
        screen = FakeScreen()
        items = [MenuItem("S", "Scan and send a file", action="scan")]
        self.assertEqual(forms.menu(screen, FakePump(["enter"]), items), "scan")
        self.assertEqual(forms.menu(screen, FakePump(["s"]), items), "scan")

    def test_menu_quit_action(self) -> None:
        screen = FakeScreen()
        items = [MenuItem("Q", "Quit", action="quit")]
        self.assertEqual(forms.menu(screen, FakePump(["enter"]), items), "quit")
        self.assertIsNone(forms.menu(screen, FakePump(["q"]), items))

    def test_text_input_editing(self) -> None:
        screen = FakeScreen()
        pump = FakePump(["a", "b", "backspace", "c", "enter"])
        value = forms.prompt_text(screen, pump, "Input", "Value")
        self.assertEqual(value, "ac")

    def test_integer_input(self) -> None:
        screen = FakeScreen()
        pump = FakePump(["backspace", "4", "enter"])
        value = forms.prompt_int(screen, pump, "Number", "Value", initial=1, minimum=1, maximum=9)
        self.assertEqual(value, 4)


class AppUiSmokeTests(unittest.TestCase):
    def test_main_menu_dispatches_enter_and_shortcut(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-main-menu-") as temporary:
            root = Path(temporary)
            paths = AppPaths.discover(root).ensure()
            identity = KeyStore(paths.keys, "Menu User", b"password123").initialize()
            app = BitShareApp(
                FakeScreen(),
                FakePump(["enter", "s", "q"]),
                paths,
                identity,
                TrustStore(paths.trust),
                Ledger(paths.ledger),
            )
            with mock.patch.object(app, "scan_page") as scan_page:
                app.run()
            self.assertEqual(scan_page.call_count, 2)

    def test_lab_menu_and_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-ui-") as temporary:
            root = Path(temporary)
            sample = root / "sample.txt"
            sample.write_text("UI smoke sample\n", encoding="utf-8")
            paths = AppPaths.discover(root).ensure()
            identity = KeyStore(paths.keys, "UI User", b"password123").initialize()
            ledger = Ledger(paths.ledger)
            app = BitShareApp(
                FakeScreen(),
                FakePump(["l", "1", "enter", "enter", "enter", "enter", "q", "q"]),
                paths,
                identity,
                TrustStore(paths.trust),
                ledger,
            )
            app.run()
            self.assertTrue(app.screen.rendered)


class ScanPageTests(unittest.TestCase):
    def _app(self, root: Path, peers: list[Peer]) -> BitShareApp:
        paths = AppPaths.discover(root).ensure()
        identity = KeyStore(paths.keys, "Scanner", b"password123").initialize()
        app = BitShareApp(
            FakeScreen(),
            FakePump(["escape"]),
            paths,
            identity,
            TrustStore(paths.trust),
            Ledger(paths.ledger),
        )
        listener = mock.MagicMock()
        listener.start.return_value = listener
        listener.peers.return_value = peers
        broadcaster = mock.MagicMock()
        broadcaster.start.return_value = broadcaster
        with (
            mock.patch("bitshare.app.PeerListener", return_value=listener),
            mock.patch("bitshare.app.BeaconBroadcaster", return_value=broadcaster),
        ):
            app.scan_page()
        self.assertTrue(all(isinstance(line, str) for line in app.screen.rendered))
        return app

    def test_scan_page_shows_searching_initially(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-scan-searching-") as temporary:
            with mock.patch("bitshare.app.SCAN_GRACE_SECONDS", 60.0):
                app = self._app(Path(temporary), [])
            self.assertIn("Searching for nearby devices", "\n".join(app.screen.rendered))

    def test_scan_page_with_no_peers_after_grace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-scan-empty-") as temporary:
            with mock.patch("bitshare.app.SCAN_GRACE_SECONDS", 0.0):
                app = self._app(Path(temporary), [])
            self.assertIn("No devices heard yet.", "\n".join(app.screen.rendered))

    def test_scan_page_with_peer(self) -> None:
        peer = Peer(
            name="Receiver",
            host="127.0.0.1",
            port=47021,
            fingerprint="a" * 64,
            last_seen=time.monotonic(),
        )
        with tempfile.TemporaryDirectory(prefix="bitshare-scan-peer-") as temporary:
            app = self._app(Path(temporary), [peer])
            rendered = "\n".join(app.screen.rendered)
            self.assertIn("Device", rendered)
            self.assertIn("Selected:", rendered)


class ReceiverDiscoveryTests(unittest.TestCase):
    def test_receive_page_starts_discovery_and_transfer(self) -> None:
        class FakeListener:
            instance = None

            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.stopped = False
                FakeListener.instance = self

            def start(self):
                return self

            def stop(self):
                self.stopped = True

        class FakeBroadcaster:
            instance = None

            def __init__(self, *args, **kwargs):
                self.args = args
                self.kwargs = kwargs
                self.stopped = False
                FakeBroadcaster.instance = self

            def start(self):
                return self

            def stop(self):
                self.stopped = True

        class FakeServer:
            instance = None

            def __init__(self, *args, **kwargs):
                self.kwargs = kwargs
                self.closed = False
                FakeServer.instance = self

            def start(self):
                return self

            def accept_one(self, **kwargs):
                time.sleep(0.05)
                return None

            def close(self):
                self.closed = True

        class EnterPump:
            def get(self, timeout: float = 0.1):
                time.sleep(0.01)
                return "enter"

        with tempfile.TemporaryDirectory(prefix="bitshare-receive-") as temporary:
            root = Path(temporary)
            paths = AppPaths.discover(root).ensure()
            identity = KeyStore(paths.keys, "Receiver", b"password123").initialize()
            app = BitShareApp(
                FakeScreen(),
                EnterPump(),
                paths,
                identity,
                TrustStore(paths.trust),
                Ledger(paths.ledger),
                network=NetworkConfig(beacon_port=47020, transfer_port=47021),
            )
            with (
                mock.patch("bitshare.app.PeerListener", FakeListener),
                mock.patch("bitshare.app.BeaconBroadcaster", FakeBroadcaster),
                mock.patch("bitshare.app.TransferServer", FakeServer),
            ):
                app.receive_page()
            self.assertEqual(FakeListener.instance.kwargs["port"], 47020)
            self.assertEqual(FakeListener.instance.kwargs["tcp_port"], 47021)
            self.assertEqual(FakeBroadcaster.instance.kwargs["beacon_port"], 47020)
            self.assertEqual(FakeServer.instance.kwargs["port"], 47021)
            self.assertTrue(FakeListener.instance.stopped)
            self.assertTrue(FakeBroadcaster.instance.stopped)
            self.assertTrue(FakeServer.instance.closed)


class PairingAppTests(unittest.TestCase):
    def test_pair_peer_pins_device(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-pairing-") as temporary:
            root = Path(temporary)
            paths = AppPaths.discover(root).ensure()
            identity = KeyStore(paths.keys, "Sender", b"password123").initialize()
            app = BitShareApp(
                FakeScreen(),
                FakePump(["y", "enter"]),
                paths,
                identity,
                TrustStore(paths.trust),
                Ledger(paths.ledger),
            )
            peer = Peer(
                name="Receiver",
                host="127.0.0.1",
                port=47021,
                fingerprint="a" * 64,
                last_seen=time.monotonic(),
            )
            self.assertTrue(app.pair_peer(peer))
            self.assertTrue(app.trust_store.is_trusted(peer.fingerprint))


class AppLedgerTests(unittest.TestCase):
    def test_transfer_and_package_events(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-app-") as temporary:
            root = Path(temporary)
            identity = KeyStore(root / "keys", "Ledger User", b"password123").initialize()
            ledger = Ledger(root / "ledger.json")
            app = BitShareApp(
                FakeScreen(),
                FakePump(),
                AppPaths.discover(root),
                identity,
                TrustStore(root / "trusted.json"),
                ledger,
            )
            result = TransferResult(
                direction="send",
                filename="sample.txt",
                size=10,
                sha256="a" * 64,
                peer_name="Bob",
                peer_fingerprint="b" * 64,
                package_sha256="c" * 64,
            )
            app._record_transfer(result)
            app._record_package("package-sealed", "Bob", "b" * 64, "sample.txt", 10, "a" * 64)
            events = [block.data["event"] for block in ledger.blocks]
            self.assertEqual(events, ["genesis", "file-transfer", "package-sealed"])
            valid, _ = ledger.validate()
            self.assertTrue(valid)


if __name__ == "__main__":
    unittest.main()
