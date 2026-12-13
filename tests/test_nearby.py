from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bitshare.iscrypto.errors import AuthError, BitShareError, PeerError
from bitshare.iscrypto.keystore import KeyStore
from bitshare.nearby import (
    BeaconBroadcaster,
    PeerListener,
    TransferServer,
    TrustStore,
    codes_match,
    format_code,
    probe_peer,
    send_file,
    session_code,
)
from bitshare.nearby.beacon import announcement_bytes, is_query, parse_datagram, query_bytes
from bitshare.nearby.protocol import MAX_CHUNK_SIZE, MAX_FRAME_SIZE, recv_chunk, recv_frame, send_chunk, send_frame


class NearbyIdentityBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="bitshare-nearby-")
        root = Path(cls._temporary.name)
        cls.alice = KeyStore(root / "alice", "Alice", b"password123").initialize()
        cls.bob = KeyStore(root / "bob", "Bob", b"password123").initialize()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()


class PairingTests(NearbyIdentityBase):
    def test_codes_are_symmetric_and_formatted(self) -> None:
        first = session_code(self.alice.fingerprint, self.bob.fingerprint)
        second = session_code(self.bob.fingerprint, self.alice.fingerprint)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 6)
        self.assertTrue(first.isdigit())
        self.assertEqual(format_code("123456"), "123 456")
        self.assertTrue(codes_match(first, second))

    def test_fingerprint_validation(self) -> None:
        with self.assertRaises(ValueError):
            session_code("bad", self.bob.fingerprint)
        with self.assertRaises(ValueError):
            format_code("12345")


class TrustStoreTests(unittest.TestCase):
    def test_pin_reload_remove(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-trust-") as temporary:
            path = Path(temporary) / "trusted.json"
            store = TrustStore(path)
            self.assertEqual(store.entries(), [])
            store.pin("Alice", "a" * 64)
            self.assertTrue(store.is_trusted("a" * 64))
            reloaded = TrustStore(path)
            reloaded.load()
            self.assertEqual(len(reloaded), 1)
            self.assertTrue(reloaded.remove("a" * 64))
            self.assertFalse(reloaded.remove("a" * 64))
            self.assertEqual(reloaded.entries(), [])

    def test_corrupt_store_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bitshare-trust-") as temporary:
            path = Path(temporary) / "trusted.json"
            path.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(BitShareError):
                TrustStore(path).load()


class BeaconTests(NearbyIdentityBase):
    def test_announcement_round_trip(self) -> None:
        payload = announcement_bytes(self.alice.name, 37021, self.alice.fingerprint)
        peer = parse_datagram(payload, "192.168.1.5")
        self.assertIsNotNone(peer)
        assert peer is not None
        self.assertEqual(peer.name, "Alice")
        self.assertEqual(peer.host, "192.168.1.5")
        self.assertEqual(peer.port, 37021)
        self.assertEqual(peer.fingerprint, self.alice.fingerprint)

    def test_query_is_recognised(self) -> None:
        self.assertTrue(is_query(query_bytes()))
        self.assertFalse(is_query(announcement_bytes(self.alice.name, 37021, self.alice.fingerprint)))
        self.assertFalse(is_query(b"not json"))

    def test_malformed_datagrams_are_ignored(self) -> None:
        self.assertIsNone(parse_datagram(b"", "127.0.0.1"))
        self.assertIsNone(parse_datagram(b"{}", "127.0.0.1"))
        self.assertIsNone(parse_datagram(b"x" * 2048, "127.0.0.1"))
        self.assertIsNone(parse_datagram(announcement_bytes(self.alice.name, 37021, self.alice.fingerprint), ""))

    def test_listener_and_broadcaster(self) -> None:
        listener = PeerListener(
            host="127.0.0.1",
            port=0,
            name=self.bob.name,
            tcp_port=37021,
            fingerprint=self.bob.fingerprint,
        ).start()
        broadcaster = BeaconBroadcaster(
            self.alice.name,
            37021,
            self.alice.fingerprint,
            beacon_port=listener.port,
            targets=["127.0.0.1"],
            interval=0.2,
        ).start()
        try:
            deadline = time.monotonic() + 5
            peers = []
            while time.monotonic() < deadline:
                peers = listener.peers()
                if peers:
                    break
                time.sleep(0.05)
            self.assertEqual(len(peers), 1)
            self.assertEqual(peers[0].name, self.alice.name)
            self.assertEqual(peers[0].fingerprint, self.alice.fingerprint)
        finally:
            broadcaster.stop()
            listener.stop()

    def test_probe_peer(self) -> None:
        listener = PeerListener(
            host="127.0.0.1",
            port=0,
            name=self.bob.name,
            tcp_port=37022,
            fingerprint=self.bob.fingerprint,
        ).start()
        try:
            peer = probe_peer("127.0.0.1", port=listener.port, timeout=2.0)
            self.assertIsNotNone(peer)
            assert peer is not None
            self.assertEqual(peer.name, self.bob.name)
            self.assertEqual(peer.port, 37022)
        finally:
            listener.stop()


class ProtocolTests(unittest.TestCase):
    def _socket_pair(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=2)
        server, _ = listener.accept()
        listener.close()
        client.settimeout(2)
        server.settimeout(2)
        return client, server

    def test_frames_and_chunks(self) -> None:
        client, server = self._socket_pair()
        try:
            send_frame(client, {"type": "hello", "value": 1})
            self.assertEqual(recv_frame(server), {"type": "hello", "value": 1})
            data = b"x" * 1000
            send_chunk(client, data)
            self.assertEqual(recv_chunk(server), data)
        finally:
            client.close()
            server.close()

    def test_frame_size_limits(self) -> None:
        client, server = self._socket_pair()
        try:
            with self.assertRaises(ValueError):
                send_frame(client, {"payload": "x" * (MAX_FRAME_SIZE + 1)})
            with self.assertRaises(ValueError):
                send_chunk(client, b"x" * (MAX_CHUNK_SIZE + 1))
            self.assertEqual(MAX_FRAME_SIZE, 1_048_576)
        finally:
            client.close()
            server.close()


class TransferTests(NearbyIdentityBase):
    def _transfer(self, *, trusted: bool = True, decline: bool = False, allow_unpaired: bool = False, expected: str | None = None, auto_pin: bool = False):
        temporary = tempfile.TemporaryDirectory(prefix="bitshare-transfer-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        source = root / "message.txt"
        source.write_bytes(b"secure nearby transfer\n" * 32)
        sender_trust = TrustStore(root / "sender-trust.json")
        receiver_trust = TrustStore(root / "receiver-trust.json")
        if trusted:
            sender_trust.pin(self.bob.name, self.bob.fingerprint)
        server = TransferServer(
            self.bob,
            host="127.0.0.1",
            port=0,
            trust_store=receiver_trust,
            auto_pin=auto_pin,
            timeout=10,
        ).start()
        client_state: dict[str, object] = {}
        progress: list[tuple[int, int]] = []

        def client() -> None:
            try:
                client_state["result"] = send_file(
                    source,
                    "127.0.0.1",
                    server.port,
                    identity=self.alice,
                    trust_store=sender_trust,
                    expected_fingerprint=expected if expected is not None else self.bob.fingerprint,
                    expected_name=self.bob.name,
                    allow_unpaired=allow_unpaired,
                    on_verify=lambda peer: True,
                    on_progress=lambda done, total: progress.append((done, total)),
                    timeout=10,
                )
            except BaseException as exc:
                client_state["error"] = exc

        thread = threading.Thread(target=client, daemon=True)
        thread.start()
        received = None
        server_error: BaseException | None = None
        try:
            received = server.accept_one(
                on_offer=lambda sender, filename, size, is_trusted: not decline,
                timeout=10,
            )
        except BaseException as exc:
            server_error = exc
        finally:
            thread.join(10)
            server.close()
        return received, client_state, progress, sender_trust, receiver_trust, server_error

    def test_successful_transfer(self) -> None:
        received, client_state, progress, _, _, server_error = self._transfer()
        self.assertIsNone(server_error)
        self.assertNotIn("error", client_state)
        self.assertIsNotNone(received)
        assert received is not None
        self.assertEqual(received.package.data, b"secure nearby transfer\n" * 32)
        self.assertEqual(client_state["result"].direction, "send")
        self.assertTrue(progress)
        self.assertEqual(progress[-1][0], progress[-1][1])

    def test_decline(self) -> None:
        received, client_state, _, _, _, server_error = self._transfer(decline=True)
        self.assertIsNone(server_error)
        self.assertIsNone(received)
        self.assertIsInstance(client_state.get("error"), PeerError)

    def test_untrusted_recipient_requires_opt_in(self) -> None:
        received, client_state, _, sender_trust, _, _ = self._transfer(trusted=False)
        self.assertIsNone(received)
        self.assertIsInstance(client_state.get("error"), AuthError)
        self.assertEqual(len(sender_trust), 0)

    def test_allow_unpaired_and_pin(self) -> None:
        received, client_state, _, sender_trust, _, server_error = self._transfer(
            trusted=False,
            allow_unpaired=True,
        )
        self.assertIsNone(server_error)
        self.assertNotIn("error", client_state)
        self.assertIsNotNone(received)
        self.assertTrue(sender_trust.is_trusted(self.bob.fingerprint))

    def test_wrong_expected_fingerprint(self) -> None:
        received, client_state, _, _, _, _ = self._transfer(expected="0" * 64)
        self.assertIsNone(received)
        self.assertIsInstance(client_state.get("error"), AuthError)

    def test_receiver_auto_pins_sender(self) -> None:
        received, client_state, _, _, receiver_trust, server_error = self._transfer(
            trusted=True,
            allow_unpaired=False,
            auto_pin=True,
        )
        self.assertIsNone(server_error)
        self.assertNotIn("error", client_state)
        self.assertIsNotNone(received)
        self.assertTrue(receiver_trust.is_trusted(self.alice.fingerprint))

    def test_receiver_can_accept_untrusted_sender(self) -> None:
        received, client_state, _, _, receiver_trust, server_error = self._transfer(
            trusted=True,
            allow_unpaired=True,
        )
        self.assertIsNone(server_error)
        self.assertNotIn("error", client_state)
        self.assertIsNotNone(received)
        self.assertFalse(receiver_trust.is_trusted(self.alice.fingerprint))


if __name__ == "__main__":
    unittest.main()
