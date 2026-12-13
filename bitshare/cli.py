from __future__ import annotations

import argparse

from . import __app_name__, __version__
from .app import BitShareApp
from .config import NetworkConfig
from .iscrypto.blockchain import Ledger
from .iscrypto.errors import BitShareError
from .iscrypto.keystore import KeyStore, MIN_PASSWORD_LENGTH
from .nearby.trust import TrustStore
from .paths import AppPaths
from .ui import forms
from .ui.screen import Screen, ensure_terminal_size
from .ui.theme import detect_theme


def _load_identity(screen: Screen, pump: forms.InputPump, paths: AppPaths):
    store = KeyStore(paths.keys)
    if store.exists():
        while True:
            password = forms.prompt_text(
                screen,
                pump,
                "Unlock BitShare",
                "Password",
                password=True,
            )
            if password is None:
                return None
            try:
                return KeyStore(paths.keys, "", password.encode("utf-8")).load()
            except (OSError, ValueError, TypeError, BitShareError) as exc:
                if not forms.confirm(
                    screen,
                    pump,
                    "Unlock failed",
                    [str(exc), "", "Try the password again?"],
                    default=True,
                ):
                    return None
        return None
    name = forms.prompt_text(screen, pump, "Welcome to BitShare", "Your display name")
    if name is None:
        return None
    name = name.strip()
    if not name:
        forms.message(screen, pump, "Name required", ["A display name is required."])
        return None
    while True:
        password = forms.prompt_text(screen, pump, "Create identity", "Password (8+ characters)", password=True)
        if password is None:
            return None
        if len(password.encode("utf-8")) < MIN_PASSWORD_LENGTH:
            forms.message(
                screen,
                pump,
                "Password too short",
                [f"Use at least {MIN_PASSWORD_LENGTH} characters."],
            )
            continue
        confirmation = forms.prompt_text(screen, pump, "Create identity", "Confirm password", password=True)
        if confirmation is None:
            return None
        if password != confirmation:
            forms.message(screen, pump, "Passwords differ", ["Enter the same password twice."])
            continue
        screen.render(
            forms.page_frame(
                screen,
                "Creating identity",
                ["Generating an RSA key pair and X.509 test certificate...", "", "This can take a moment."],
                "",
            )
        )
        try:
            return KeyStore(paths.keys, name, password.encode("utf-8")).initialize()
        except (OSError, ValueError, TypeError, BitShareError) as exc:
            forms.message(screen, pump, "Identity creation failed", [str(exc)])
            return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bitshare", description="Secure nearby file sharing.")
    parser.add_argument("-v", "--version", action="store_true", help="show the version and exit")
    parser.add_argument("--data-dir", help="directory for keys, ledger, inbox, and outbox")
    parser.add_argument("--beacon-port", type=int, default=NetworkConfig.beacon_port, help="UDP discovery port")
    parser.add_argument("--transfer-port", type=int, default=NetworkConfig.transfer_port, help="TCP transfer port")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--demo", action="store_true", help="run the non-interactive crypto demonstrations")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{__app_name__} {__version__}")
        return 0
    if args.demo:
        from .demo import main as run_demo

        return run_demo([])

    try:
        network = NetworkConfig(args.beacon_port, args.transfer_port)
    except ValueError as exc:
        parser.error(str(exc))
    paths = AppPaths.discover(args.data_dir).ensure()
    theme = detect_theme(color=False if args.no_color else None)
    pump: forms.InputPump | None = None
    try:
        with Screen(theme) as screen:
            pump = forms.InputPump().start()
            if not ensure_terminal_size(screen):
                forms.message(screen, pump, "Terminal too small", ["Resize the window and restart BitShare."])
                return 1
            identity = _load_identity(screen, pump, paths)
            if identity is None:
                return 0
            try:
                ledger = Ledger(paths.ledger)
            except BitShareError as exc:
                forms.message(screen, pump, "Audit ledger error", [str(exc), "", f"File: {paths.ledger}"])
                return 1
            try:
                trust_store = TrustStore(paths.trust)
                trust_store.load()
            except BitShareError as exc:
                forms.message(screen, pump, "Trust store error", [str(exc), "", f"File: {paths.trust}"])
                return 1
            app = BitShareApp(screen, pump, paths, identity, trust_store, ledger, network=network)
            app.run()
            return 0
    except KeyboardInterrupt:
        return 130
    finally:
        if pump is not None:
            pump.close()


if __name__ == "__main__":
    raise SystemExit(main())
