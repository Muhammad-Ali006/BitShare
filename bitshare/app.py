from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, Lock, Thread

from . import lab
from .config import NetworkConfig, parse_manual_target
from .iscrypto.blockchain import Ledger
from .iscrypto.certificates import (
    certificate_common_name,
    certificate_fingerprint,
    import_certificate,
    save_certificate,
)
from .iscrypto.errors import BitShareError
from .iscrypto.hashing import sha256_file
from .iscrypto.keystore import Identity
from .iscrypto.packager import open_file, read_package, seal_file
from .nearby import (
    BeaconBroadcaster,
    Peer,
    PeerListener,
    TransferResult,
    TransferServer,
    TrustStore,
    format_code,
    probe_peer,
    send_file,
    session_code,
)
from .paths import AppPaths
from .storage import unique_path, write_bytes_atomic
from .ui import forms, widgets
from .ui.nav import MenuItem
from .ui.screen import Screen
from .ui.theme import FG_RED, FG_YELLOW

SCAN_GRACE_SECONDS = 3.0


@dataclass
class _TransferState:
    lock: Lock = field(default_factory=Lock)
    done: bool = False
    error: str | None = None
    result: TransferResult | None = None
    done_bytes: int = 0
    total_bytes: int = 0

    def progress(self, done: int, total: int) -> None:
        with self.lock:
            self.done_bytes = done
            self.total_bytes = total

    def snapshot(self) -> tuple[int, int, bool, str | None, TransferResult | None]:
        with self.lock:
            return self.done_bytes, self.total_bytes, self.done, self.error, self.result


@dataclass
class _ReceiveState:
    lock: Lock = field(default_factory=Lock)
    offer: tuple[object, str, int, bool] | None = None
    trusted: bool = False
    decision: bool | None = None
    decision_event: Event = field(default_factory=Event)
    cancel: Event = field(default_factory=Event)
    done: bool = False
    error: str | None = None
    received: object | None = None
    done_bytes: int = 0
    total_bytes: int = 0

    def progress(self, done: int, total: int) -> None:
        with self.lock:
            self.done_bytes = done
            self.total_bytes = total

    def set_offer(self, sender: object, filename: str, size: int, trusted: bool) -> None:
        with self.lock:
            self.offer = (sender, filename, size, trusted)
            self.trusted = trusted
            self.decision = None
        self.decision_event.clear()

    def wait_decision(self) -> bool:
        while not self.cancel.is_set():
            if self.decision_event.wait(0.1):
                break
        with self.lock:
            return bool(self.decision)

    def decide(self, accepted: bool) -> None:
        with self.lock:
            self.decision = accepted
        self.decision_event.set()

    def snapshot(self) -> tuple[object | None, bool, bool, str | None, object | None, int, int]:
        with self.lock:
            return (
                self.offer,
                self.trusted,
                self.done,
                self.error,
                self.received,
                self.done_bytes,
                self.total_bytes,
            )


class BitShareApp:
    def __init__(
        self,
        screen: Screen,
        pump: forms.InputPump,
        paths: AppPaths,
        identity: Identity,
        trust_store: TrustStore,
        ledger: Ledger,
        network: NetworkConfig | None = None,
    ) -> None:
        self.screen = screen
        self.pump = pump
        self.paths = paths
        self.identity = identity
        self.trust_store = trust_store
        self.ledger = ledger
        self.network = network or NetworkConfig()

    def run(self) -> None:
        while True:
            choice = forms.menu(
                self.screen,
                self.pump,
                self._main_items(),
                title="BitShare",
                subtitle=f"{self.identity.name}  ·  {self.identity.fingerprint[:12]}",
                footer="Up/Down move · Enter select · Q quit",
            )
            if choice in (None, "quit"):
                return
            if choice == "scan":
                self.scan_page()
            elif choice == "receive":
                self.receive_page()
            elif choice == "trust":
                self.trust_page()
            elif choice == "lab":
                self.lab_menu()
            elif choice == "ledger":
                self.ledger_page()
            elif choice == "offline":
                self.offline_menu()
            elif choice == "identity":
                self.identity_page()
            elif choice == "help":
                self.help_page()

    def _main_items(self) -> list[MenuItem]:
        return [
            MenuItem("S", "Scan and send a file", action="scan"),
            MenuItem("R", "Receive a file", action="receive"),
            MenuItem("D", "Trusted devices", action="trust"),
            MenuItem("L", "Crypto Lab: demonstrations", action="lab"),
            MenuItem("A", "Audit ledger", action="ledger"),
            MenuItem("O", "Offline packages", action="offline"),
            MenuItem("I", "Identity and certificate", action="identity"),
            MenuItem("H", "Help and task map", action="help"),
            MenuItem("Q", "Quit", action="quit"),
        ]

    def _safe_component(self, value: str) -> str:
        cleaned = "".join(char if char.isalnum() or char in "-_." else "_" for char in value).strip("._")
        return cleaned or "user"

    def _record_transfer(self, result: TransferResult) -> None:
        self.ledger.append(
            {
                "event": "file-transfer",
                "direction": result.direction,
                "peer_name": result.peer_name,
                "peer_fingerprint": result.peer_fingerprint,
                "filename": result.filename,
                "size": result.size,
                "sha256": result.sha256,
                "package_sha256": result.package_sha256,
            }
        )

    def _record_package(self, event: str, name: str, fingerprint: str, filename: str, size: int, sha256: str) -> None:
        self.ledger.append(
            {
                "event": event,
                "peer_name": name,
                "peer_fingerprint": fingerprint,
                "filename": filename,
                "size": size,
                "sha256": sha256,
            }
        )

    def identity_page(self) -> None:
        while True:
            choice = forms.menu(
                self.screen,
                self.pump,
                [
                    MenuItem("V", "View certificate details", action="view"),
                    MenuItem("E", "Export certificate to outbox", action="export"),
                    MenuItem("Q", "Back", action="quit"),
                ],
                title="Identity and certificate",
                subtitle=f"{self.identity.name}  ·  {self.identity.fingerprint[:16]}",
                footer="Up/Down move · Enter select · Q back",
            )
            if choice in (None, "quit"):
                return
            if choice == "view":
                forms.scroll(self.screen, self.pump, "Identity certificate", list(lab.certificate_demo(self.identity).lines))
            elif choice == "export":
                default = self.paths.outbox / f"{self._safe_component(self.identity.name)}-cert.pem"
                target = forms.prompt_text(self.screen, self.pump, "Export certificate", "Output path", initial=str(default))
                if target is None:
                    continue
                try:
                    path = Path(target).expanduser()
                    save_certificate(self.identity.certificate, path)
                    forms.message(self.screen, self.pump, "Certificate exported", [str(path)])
                except (OSError, ValueError, BitShareError) as exc:
                    forms.message(self.screen, self.pump, "Export failed", [str(exc)])

    def lab_menu(self) -> None:
        while True:
            choice = forms.menu(
                self.screen,
                self.pump,
                [
                    MenuItem("1", "Task 1: Caesar and Vigenere"),
                    MenuItem("2", "Task 2: AES-GCM / ChaCha20 file encryption"),
                    MenuItem("3", "Task 3: SHA-256 integrity"),
                    MenuItem("4", "Task 4: RSA-OAEP and ElGamal"),
                    MenuItem("5", "Task 5: ECDH key agreement"),
                    MenuItem("6", "Task 6: RSA-PSS signature and certificate"),
                    MenuItem("7", "Task 7: Hash-chain audit ledger"),
                    MenuItem("8", "Task 8: Cryptographic mathematics"),
                    MenuItem("A", "Run every demonstration", action="all"),
                    MenuItem("S", "Security test summary", action="security"),
                    MenuItem("Q", "Back", action="quit"),
                ],
                title="Crypto Lab",
                subtitle="graded demonstrations for Information Security",
                footer="Up/Down move · Enter select · Q back",
            )
            if choice in (None, "quit"):
                return
            try:
                if choice == "1":
                    text = forms.prompt_text(
                        self.screen,
                        self.pump,
                        "Task 1 - Classical ciphers",
                        "Plaintext",
                        initial="BitShare protects files",
                    )
                    if text is None:
                        continue
                    shift = forms.prompt_int(self.screen, self.pump, "Task 1 - Caesar", "Shift (1-25)", initial=3, minimum=1, maximum=25)
                    if shift is None:
                        continue
                    key = forms.prompt_text(
                        self.screen,
                        self.pump,
                        "Task 1 - Vigenere",
                        "Keyword (letters only)",
                        initial="LEMON",
                    )
                    if key is None:
                        continue
                    result = lab.classical_demo(text, shift, key)
                elif choice == "2":
                    path = forms.prompt_text(
                        self.screen,
                        self.pump,
                        "Task 2 - File encryption",
                        "Sample file",
                        initial=str(self.paths.sample),
                    )
                    if path is None:
                        continue
                    cipher = forms.menu(
                        self.screen,
                        self.pump,
                        [
                            MenuItem("A", "AES-256-GCM", action="aes"),
                            MenuItem("C", "ChaCha20-Poly1305", action="chacha20"),
                            MenuItem("Q", "Cancel", action="quit"),
                        ],
                        title="Task 2 - Choose cipher",
                        subtitle="authenticated encryption only",
                        footer="Up/Down move · Enter select · Q cancel",
                    )
                    if cipher in (None, "quit"):
                        continue
                    result = lab.symmetric_demo(path, "aes-256-gcm" if cipher == "aes" else "chacha20-poly1305")
                elif choice == "3":
                    path = forms.prompt_text(
                        self.screen,
                        self.pump,
                        "Task 3 - SHA-256",
                        "Sample file",
                        initial=str(self.paths.sample),
                    )
                    if path is None:
                        continue
                    result = lab.hash_demo(path)
                elif choice == "4":
                    result = lab.rsa_demo()
                elif choice == "5":
                    result = lab.ecdh_demo_view()
                elif choice == "6":
                    path = forms.prompt_text(
                        self.screen,
                        self.pump,
                        "Task 6 - Signature",
                        "Sample file",
                        initial=str(self.paths.sample),
                    )
                    if path is None:
                        continue
                    result = lab.signature_demo(self.identity, path)
                elif choice == "7":
                    result = lab.ledger_demo(self.ledger)
                elif choice == "8":
                    a = forms.prompt_int(self.screen, self.pump, "Task 8 - Mathematics", "Value a", initial=17, minimum=1)
                    if a is None:
                        continue
                    b = forms.prompt_int(self.screen, self.pump, "Task 8 - Mathematics", "Value b", initial=31, minimum=1)
                    if b is None:
                        continue
                    modulus = forms.prompt_int(
                        self.screen,
                        self.pump,
                        "Task 8 - Mathematics",
                        "Prime modulus",
                        initial=97,
                        minimum=2,
                    )
                    if modulus is None:
                        continue
                    result = lab.math_demo(a, b, modulus)
                elif choice == "all":
                    self.screen.render(forms.page_frame(self.screen, "Crypto Lab", ["Running all demonstrations..."], ""))
                    result = lab.all_demos(self.identity, self.paths.sample, self.ledger)
                elif choice == "security":
                    result = lab.security_summary()
                else:
                    continue
                forms.scroll(self.screen, self.pump, result.title, list(result.lines))
            except (OSError, ValueError, BitShareError) as exc:
                forms.message(self.screen, self.pump, "Demonstration failed", [str(exc)])

    def trust_page(self) -> None:
        selected = 0
        while True:
            try:
                entries = self.trust_store.entries()
            except BitShareError as exc:
                forms.message(self.screen, self.pump, "Trust store error", [str(exc)])
                return
            selected = min(selected, max(len(entries) - 1, 0))
            lines = []
            if not entries:
                lines.append("No devices are paired yet.")
                lines.append("")
                lines.append("Use Scan and send, select a device, then press P to pair it.")
            else:
                lines.append("Paired devices are trusted by certificate fingerprint.")
                lines.append("")
                for index, entry in enumerate(entries):
                    marker = self.screen.theme.arrow if index == selected else " "
                    lines.append(f" {marker} {entry.name:<22} {entry.fingerprint[:20]}...")
                    if index == selected:
                        lines.append(f"     full fingerprint: {entry.fingerprint}")
                        lines.append(f"     pinned at: {entry.pinned_at}")
            self.screen.render(
                forms.page_frame(
                    self.screen,
                    "Trusted devices",
                    lines,
                    "Up/Down select · D remove · Esc back",
                )
            )
            key = self.pump.get(0.2)
            if key is None:
                continue
            if key in ("escape", "q", "Q", "interrupt"):
                return
            if key in ("up", "k") and entries:
                selected = (selected - 1) % len(entries)
            elif key in ("down", "j") and entries:
                selected = (selected + 1) % len(entries)
            elif key in ("d", "D") and entries:
                entry = entries[selected]
                if forms.confirm(
                    self.screen,
                    self.pump,
                    "Remove trusted device",
                    [f"Remove {entry.name}?", entry.fingerprint],
                    default=False,
                    yes_label="Remove",
                    no_label="Keep",
                ):
                    self.trust_store.remove(entry.fingerprint)

    def ledger_page(self) -> None:
        result = lab.ledger_demo(self.ledger)
        forms.scroll(self.screen, self.pump, result.title, list(result.lines))

    def help_page(self) -> None:
        lines = [
            "BitShare is a secure file-sharing prototype for the COMSATS",
            "Information Security & Cryptography semester project.",
            "",
            "Graded task map:",
            "  1  Interface and classical cipher demonstration",
            "  2  AES-GCM and ChaCha20-Poly1305 file encryption",
            "  3  SHA-256 integrity verification",
            "  4  RSA-OAEP key wrapping and ElGamal comparison",
            "  5  ECDH P-256 key agreement with HKDF",
            "  6  RSA-PSS signatures and X.509 test certificates",
            "  7  Hash-chain audit ledger with tamper detection",
            "  8  Cryptographic mathematics and security tests",
            "",
            "Transfer workflow:",
            "  One laptop chooses Receive. The other chooses Scan and send.",
            "  Compare the 6-digit code on both screens, pair once, then send.",
            "  Files are encrypted, signed, verified, saved to inbox, and logged.",
            "",
            "Data directory:",
            f"  {self.paths.root}",
            "  keys/ inbox/ outbox/ ledger.json trusted_peers.json",
            "",
            "Security:",
            "  Real files use authenticated encryption. Classical ciphers and",
            "  ElGamal are educational only. Keys are never hard-coded.",
            "",
            "Keyboard:",
            "  Up/Down move    Enter select    Esc/Q back    Y/N confirm",
        ]
        forms.scroll(self.screen, self.pump, "Help and task map", lines)

    def scan_page(self) -> None:
        listener: PeerListener | None = None
        broadcaster: BeaconBroadcaster | None = None
        error: str | None = None
        try:
            listener = PeerListener(
                name=self.identity.name,
                port=self.network.beacon_port,
                tcp_port=self.network.transfer_port,
                fingerprint=self.identity.fingerprint,
            ).start()
        except OSError as exc:
            error = f"Discovery listener unavailable on UDP {self.network.beacon_port}: {exc}"
        try:
            broadcaster = BeaconBroadcaster(
                self.identity.name,
                self.network.transfer_port,
                self.identity.fingerprint,
                beacon_port=self.network.beacon_port,
            ).start()
        except OSError as exc:
            error = f"Beacon broadcaster unavailable: {exc}"

        peers: dict[str, Peer] = {}
        selected = 0
        scan_started = time.monotonic()
        try:
            while True:
                if listener is not None:
                    for peer in listener.peers():
                        peers[peer.fingerprint] = peer
                items = sorted(peers.values(), key=lambda item: (item.name.lower(), item.fingerprint))
                selected = min(selected, max(len(items) - 1, 0))
                rows = []
                for index, peer in enumerate(items):
                    marker = self.screen.theme.arrow if index == selected else " "
                    trusted = "yes" if peer.fingerprint in self.trust_store else "no"
                    rows.append(
                        [
                            f"{marker} {peer.name}",
                            peer.host,
                            str(peer.port),
                            peer.fingerprint[:10],
                            trusted,
                        ]
                    )
                elapsed = time.monotonic() - scan_started
                if rows:
                    body = widgets.table(
                        ["Device", "Address", "Port", "Fingerprint", "Trusted"],
                        rows,
                        [15, 15, 4, 11, 7],
                        self.screen.theme,
                    )
                elif elapsed < SCAN_GRACE_SECONDS:
                    body = [
                        f"Searching for nearby devices... {widgets.spinner(int(elapsed * 8), self.screen.theme)}",
                        "",
                        "Waiting for UDP discovery beacons.",
                    ]
                else:
                    body = ["No devices heard yet.", "", "Still listening. R refresh · M add device by IP"]
                body.extend(["", f"Discovery UDP {self.network.beacon_port} | Transfer TCP {self.network.transfer_port}"])
                if error:
                    body.extend(["", self.screen.theme.paint(error, FG_YELLOW)])
                if items:
                    peer = items[selected]
                    body.extend(
                        [
                            "",
                            f"Selected: {peer.name}  {peer.host}:{peer.port}",
                            f"Fingerprint: {peer.fingerprint}",
                            f"Pairing code: {format_code(session_code(self.identity.fingerprint, peer.fingerprint))}",
                            "P pair · S send · T trust/untrust",
                        ]
                    )
                self.screen.render(
                    forms.page_frame(
                        self.screen,
                        "Scan for nearby devices",
                        body,
                        "Up/Down select · R refresh · M manual IP · P pair · S send · Esc back",
                    )
                )
                key = self.pump.get(0.2)
                if key is None:
                    continue
                if key in ("escape", "q", "Q", "interrupt"):
                    return
                if key in ("up", "k") and items:
                    selected = (selected - 1) % len(items)
                elif key in ("down", "j") and items:
                    selected = (selected + 1) % len(items)
                elif key in ("r", "R"):
                    if listener is not None:
                        listener.clear()
                    peers.clear()
                    selected = 0
                    scan_started = time.monotonic()
                elif key in ("m", "M"):
                    target = forms.prompt_text(
                        self.screen,
                        self.pump,
                        "Add device by IP",
                        "IPv4 address or hostname[:port]",
                    )
                    if target is None:
                        continue
                    try:
                        host, port = parse_manual_target(target, self.network.beacon_port)
                    except (TypeError, ValueError) as exc:
                        forms.message(self.screen, self.pump, "Invalid address", [str(exc)])
                        continue
                    found = probe_peer(host, port=port)
                    if found is None:
                        forms.message(
                            self.screen,
                            self.pump,
                            "Device not found",
                            [f"No BitShare beacon answered from {host} on UDP {port}."],
                        )
                    elif found.fingerprint == self.identity.fingerprint:
                        forms.message(self.screen, self.pump, "Device not added", ["That is this device."])
                    else:
                        peers[found.fingerprint] = found
                        selected = 0
                elif key in ("p", "P") and items:
                    self.pair_peer(items[selected])
                elif key in ("s", "S") and items:
                    peer = items[selected]
                    if peer.fingerprint not in self.trust_store:
                        if not forms.confirm(
                            self.screen,
                            self.pump,
                            "Pair required",
                            [
                                f"{peer.name} is not paired.",
                                "Pair it now with the 6-digit code?",
                            ],
                            default=True,
                        ):
                            continue
                        if not self.pair_peer(peer):
                            continue
                    self.send_flow(peer)
                elif key in ("t", "T") and items:
                    peer = items[selected]
                    if peer.fingerprint in self.trust_store:
                        if forms.confirm(
                            self.screen,
                            self.pump,
                            "Remove trust",
                            [f"Remove {peer.name} from trusted devices?"],
                            yes_label="Remove",
                            no_label="Keep",
                        ):
                            self.trust_store.remove(peer.fingerprint)
                    else:
                        self.pair_peer(peer)
        finally:
            if broadcaster is not None:
                broadcaster.stop()
            if listener is not None:
                listener.stop()

    def pair_peer(self, peer: Peer) -> bool:
        code = format_code(session_code(self.identity.fingerprint, peer.fingerprint))
        if not forms.confirm(
            self.screen,
            self.pump,
            "Pair device",
            [
                f"Device: {peer.name}",
                f"Address: {peer.host}:{peer.port}",
                f"Fingerprint: {peer.fingerprint}",
                "",
                f"Verification code: {code}",
                "",
                "Both laptops must show the same code.",
            ],
            default=False,
            yes_label="Codes match, pair",
            no_label="Cancel",
        ):
            return False
        try:
            self.trust_store.pin(peer.name, peer.fingerprint)
        except (OSError, ValueError, BitShareError) as exc:
            forms.message(self.screen, self.pump, "Pairing failed", [str(exc)])
            return False
        forms.message(self.screen, self.pump, "Device paired", [f"{peer.name} is now trusted."])
        return True

    def send_flow(self, peer: Peer) -> None:
        source_text = forms.prompt_text(
            self.screen,
            self.pump,
            "Send a file",
            "File path",
            initial=str(self.paths.sample),
        )
        if source_text is None:
            return
        source = Path(source_text).expanduser()
        if not source.is_file():
            forms.message(self.screen, self.pump, "File not found", [str(source)])
            return
        try:
            digest = sha256_file(source)
            size = source.stat().st_size
        except OSError as exc:
            forms.message(self.screen, self.pump, "Could not read file", [str(exc)])
            return
        if not forms.confirm(
            self.screen,
            self.pump,
            "Confirm send",
            [
                f"To: {peer.name} ({peer.host}:{peer.port})",
                f"File: {source.name}",
                f"Size: {size} bytes",
                f"SHA-256: {digest}",
            ],
            default=True,
            yes_label="Send",
            no_label="Cancel",
        ):
            return

        state = _TransferState()

        def worker() -> None:
            try:
                result = send_file(
                    source,
                    peer.host,
                    peer.port,
                    identity=self.identity,
                    trust_store=self.trust_store,
                    expected_fingerprint=peer.fingerprint,
                    expected_name=peer.name,
                    on_progress=state.progress,
                )
                with state.lock:
                    state.result = result
            except BaseException as exc:
                with state.lock:
                    state.error = str(exc)
            finally:
                with state.lock:
                    state.done = True

        Thread(target=worker, name="bitshare-send", daemon=True).start()
        while True:
            done_bytes, total_bytes, done, error, result = state.snapshot()
            fraction = done_bytes / total_bytes if total_bytes else 0.0
            body = [
                f"Sending {source.name} to {peer.name}",
                f"{peer.host}:{peer.port}",
                "",
                widgets.progress_bar(fraction, max(self.screen.width - 8, 20), self.screen.theme, "transfer"),
                "",
                f"{done_bytes} / {total_bytes} bytes",
            ]
            self.screen.render(
                forms.page_frame(
                    self.screen,
                    "Secure transfer",
                    body,
                    "Please wait · Esc closes this screen after completion",
                )
            )
            if done:
                break
            self.pump.get(0.1)
        if error is not None:
            forms.message(self.screen, self.pump, "Send failed", [error])
            return
        if result is not None:
            try:
                self._record_transfer(result)
            except BitShareError as exc:
                forms.message(self.screen, self.pump, "Ledger warning", [f"File sent, but ledger append failed: {exc}"])
                return
            forms.message(
                self.screen,
                self.pump,
                "File sent",
                [
                    f"File: {result.filename}",
                    f"To: {result.peer_name}",
                    f"SHA-256: {result.sha256}",
                    f"Package SHA-256: {result.package_sha256}",
                ],
            )

    def receive_page(self) -> None:
        listener: PeerListener | None = None
        broadcaster: BeaconBroadcaster | None = None
        server: TransferServer | None = None
        try:
            listener = PeerListener(
                name=self.identity.name,
                port=self.network.beacon_port,
                tcp_port=self.network.transfer_port,
                fingerprint=self.identity.fingerprint,
            ).start()
            server = TransferServer(
                self.identity,
                port=self.network.transfer_port,
                trust_store=self.trust_store,
                auto_pin=False,
            ).start()
            broadcaster = BeaconBroadcaster(
                self.identity.name,
                self.network.transfer_port,
                self.identity.fingerprint,
                beacon_port=self.network.beacon_port,
            ).start()
        except OSError as exc:
            if server is not None:
                server.close()
            if broadcaster is not None:
                broadcaster.stop()
            if listener is not None:
                listener.stop()
            forms.message(
                self.screen,
                self.pump,
                "Receive unavailable",
                [
                    f"Discovery UDP {self.network.beacon_port}; transfer TCP {self.network.transfer_port}.",
                    str(exc),
                    "Close the other instance or free the ports.",
                ],
            )
            return
        assert server is not None
        state = _ReceiveState()

        def on_offer(sender: object, filename: str, size: int, trusted: bool) -> bool:
            state.set_offer(sender, filename, size, trusted)
            return state.wait_decision()

        def worker() -> None:
            try:
                received = server.accept_one(on_offer=on_offer, on_progress=state.progress)
                with state.lock:
                    state.received = received
            except BaseException as exc:
                with state.lock:
                    state.error = str(exc)
            finally:
                with state.lock:
                    state.done = True
                server.close()

        Thread(target=worker, name="bitshare-receive", daemon=True).start()
        handled_offer = False
        try:
            while True:
                offer, trusted, done, error, received, done_bytes, total_bytes = state.snapshot()
                if offer is not None and not handled_offer:
                    sender, filename, size, _ = offer
                    name = getattr(sender, "name", "unknown")
                    code = getattr(sender, "display_code", "")
                    body = [
                        f"Incoming file from {name}",
                        f"File: {filename}",
                        f"Size: {size} bytes",
                        f"Trusted device: {'yes' if trusted else 'no'}",
                        f"Verification code: {code}",
                        "",
                        "Accept only if the sender shows the same code.",
                    ]
                    self.screen.render(
                        forms.page_frame(self.screen, "Incoming transfer", body, "Y accept · N decline · Esc cancel")
                    )
                    key = self.pump.get(0.2)
                    if key is None:
                        continue
                    if key in ("y", "Y", "enter"):
                        state.decide(True)
                        handled_offer = True
                    elif key in ("n", "N", "escape", "q", "Q", "interrupt"):
                        state.decide(False)
                        handled_offer = True
                    continue
                if done:
                    break
                fraction = done_bytes / total_bytes if total_bytes else 0.0
                body = [
                    f"Listening on TCP {self.network.transfer_port}; announcing on UDP {self.network.beacon_port}.",
                    f"Your fingerprint: {self.identity.fingerprint[:24]}...",
                    "",
                    widgets.spinner(int(time.monotonic() * 8), self.screen.theme)
                    + " waiting for a sender",
                    "",
                    widgets.progress_bar(fraction, max(self.screen.width - 8, 20), self.screen.theme, "receive"),
                ]
                if error:
                    body.append(self.screen.theme.paint(error, FG_RED))
                self.screen.render(
                    forms.page_frame(
                        self.screen,
                        "Receive a file",
                        body,
                        "Esc stop listening · files are saved to data/inbox",
                    )
                )
                key = self.pump.get(0.2)
                if key in ("escape", "q", "Q", "interrupt"):
                    state.cancel.set()
                    if offer is not None:
                        state.decide(False)
                    server.close()
                    break
        finally:
            state.cancel.set()
            if server is not None:
                server.close()
            if broadcaster is not None:
                broadcaster.stop()
            if listener is not None:
                listener.stop()

        offer, trusted, done, error, received, _, _ = state.snapshot()
        if error is not None and not state.cancel.is_set():
            forms.message(self.screen, self.pump, "Receive failed", [error])
            return
        if received is None:
            if state.cancel.is_set():
                return
            forms.message(self.screen, self.pump, "Transfer declined", ["No file was saved."])
            return
        package = getattr(received, "package", None)
        result = getattr(received, "result", None)
        if package is None or result is None:
            forms.message(self.screen, self.pump, "Receive failed", ["The transfer did not return a package."])
            return
        try:
            target = unique_path(self.paths.inbox, package.filename)
            write_bytes_atomic(target, package.data)
        except OSError as exc:
            forms.message(self.screen, self.pump, "Could not save file", [str(exc)])
            return
        trust_error: str | None = None
        if not trusted:
            if forms.confirm(
                self.screen,
                self.pump,
                "Trust this device?",
                [
                    f"Sender: {result.peer_name}",
                    f"Fingerprint: {result.peer_fingerprint}",
                    "",
                    "Pin this device for future transfers?",
                ],
                default=True,
                yes_label="Trust",
                no_label="Do not trust",
            ):
                try:
                    self.trust_store.pin(result.peer_name, result.peer_fingerprint)
                except (OSError, ValueError, BitShareError) as exc:
                    trust_error = str(exc)
        try:
            self._record_transfer(result)
        except BitShareError as exc:
            forms.message(
                self.screen,
                self.pump,
                "File received",
                [f"Saved to {target}", f"Ledger warning: {exc}"],
            )
            return
        lines = [
            f"File: {result.filename}",
            f"Saved to: {target}",
            f"From: {result.peer_name}",
            f"SHA-256: {result.sha256}",
        ]
        if trust_error is not None:
            lines.append(f"Trust warning: {trust_error}")
        forms.message(self.screen, self.pump, "File received", lines)

    def offline_menu(self) -> None:
        while True:
            choice = forms.menu(
                self.screen,
                self.pump,
                [
                    MenuItem("E", "Export my public certificate", action="export"),
                    MenuItem("C", "Create an offline package", action="create"),
                    MenuItem("O", "Open an offline package", action="open"),
                    MenuItem("Q", "Back", action="quit"),
                ],
                title="Offline packages",
                subtitle="share encrypted files without a live connection",
                footer="Up/Down move · Enter select · Q back",
            )
            if choice in (None, "quit"):
                return
            if choice == "export":
                self.identity_page()
            elif choice == "create":
                self.seal_flow()
            elif choice == "open":
                self.open_flow()

    def seal_flow(self) -> None:
        cert_text = forms.prompt_text(
            self.screen,
            self.pump,
            "Create offline package",
            "Recipient certificate (.pem)",
        )
        if cert_text is None:
            return
        try:
            certificate = import_certificate(Path(cert_text).expanduser().read_bytes())
            name = certificate_common_name(certificate)
            fingerprint = certificate_fingerprint(certificate, colon=False)
        except (OSError, ValueError, BitShareError) as exc:
            forms.message(self.screen, self.pump, "Certificate error", [str(exc)])
            return
        if not forms.confirm(
            self.screen,
            self.pump,
            "Recipient certificate",
            [f"Name: {name}", f"Fingerprint: {fingerprint}", "", "Use this recipient?"],
            default=True,
        ):
            return
        source_text = forms.prompt_text(
            self.screen,
            self.pump,
            "Create offline package",
            "File to seal",
            initial=str(self.paths.sample),
        )
        if source_text is None:
            return
        source = Path(source_text).expanduser()
        default = self.paths.outbox / f"{self._safe_component(source.stem)}-for-{self._safe_component(name)}.pkg"
        target_text = forms.prompt_text(
            self.screen,
            self.pump,
            "Create offline package",
            "Output package path",
            initial=str(default),
        )
        if target_text is None:
            return
        try:
            result = seal_file(
                source,
                Path(target_text).expanduser(),
                sender_name=self.identity.name,
                sender_private_key=self.identity.private_key,
                sender_certificate=self.identity.certificate,
                recipient_certificate=certificate,
            )
            manifest = result["manifest"]
            self._record_package(
                "package-sealed",
                name,
                fingerprint,
                manifest["file"]["name"],
                manifest["file"]["size"],
                manifest["file"]["sha256"],
            )
            forms.message(
                self.screen,
                self.pump,
                "Package created",
                [f"File: {manifest['file']['name']}", f"Output: {target_text}", f"For: {name}"],
            )
        except (OSError, ValueError, BitShareError) as exc:
            forms.message(self.screen, self.pump, "Package failed", [str(exc)])

    def open_flow(self) -> None:
        path_text = forms.prompt_text(
            self.screen,
            self.pump,
            "Open offline package",
            "Package path",
        )
        if path_text is None:
            return
        path = Path(path_text).expanduser()
        try:
            package = read_package(path)
            manifest = package["manifest"]
            sender_name = manifest["sender"]["name"]
            sender_fingerprint = manifest["sender"]["fingerprint"]
        except (OSError, ValueError, BitShareError) as exc:
            forms.message(self.screen, self.pump, "Package error", [str(exc)])
            return
        trusted = sender_fingerprint in self.trust_store
        if not trusted:
            if not forms.confirm(
                self.screen,
                self.pump,
                "Unknown sender",
                [
                    f"Sender: {sender_name}",
                    f"Fingerprint: {sender_fingerprint}",
                    "",
                    "Open and trust this fingerprint?",
                ],
                default=False,
                yes_label="Open",
                no_label="Cancel",
            ):
                return
        try:
            opened = open_file(
                path,
                recipient_private_key=self.identity.private_key,
                recipient_certificate=self.identity.certificate,
                trusted_sender_fingerprint=sender_fingerprint,
                expected_sender_name=sender_name,
            )
            target = unique_path(self.paths.inbox, opened.filename)
            write_bytes_atomic(target, opened.data)
            if not trusted:
                self.trust_store.pin(opened.sender_name, opened.sender_fingerprint)
            self._record_package(
                "package-opened",
                opened.sender_name,
                opened.sender_fingerprint,
                opened.filename,
                len(opened.data),
                opened.sha256,
            )
            forms.message(
                self.screen,
                self.pump,
                "Package opened",
                [f"File: {opened.filename}", f"Saved to: {target}", f"From: {opened.sender_name}", f"SHA-256: {opened.sha256}"],
            )
        except (OSError, ValueError, BitShareError) as exc:
            forms.message(self.screen, self.pump, "Open failed", [str(exc)])
