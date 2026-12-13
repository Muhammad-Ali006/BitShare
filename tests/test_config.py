from __future__ import annotations

import unittest

from bitshare.config import NetworkConfig, parse_manual_target
from bitshare.nearby import DEFAULT_BEACON_PORT, DEFAULT_TCP_PORT


class NetworkConfigTests(unittest.TestCase):
    def test_defaults(self) -> None:
        config = NetworkConfig()
        self.assertEqual(config.beacon_port, DEFAULT_BEACON_PORT)
        self.assertEqual(config.transfer_port, DEFAULT_TCP_PORT)

    def test_valid_custom_ports(self) -> None:
        config = NetworkConfig(beacon_port=47020, transfer_port=47021)
        self.assertEqual(config.beacon_port, 47020)
        self.assertEqual(config.transfer_port, 47021)

    def test_invalid_ports(self) -> None:
        for value in (0, 65536, True, "37020", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    NetworkConfig(beacon_port=value)
                with self.assertRaises(ValueError):
                    NetworkConfig(transfer_port=value)


class ManualTargetTests(unittest.TestCase):
    def test_hostname_uses_default_port(self) -> None:
        self.assertEqual(parse_manual_target("127.0.0.1", 47020), ("127.0.0.1", 47020))
        self.assertEqual(parse_manual_target("  laptop.local  ", 37020), ("laptop.local", 37020))

    def test_explicit_port(self) -> None:
        self.assertEqual(parse_manual_target("127.0.0.1:47020", 37020), ("127.0.0.1", 47020))

    def test_rejects_invalid_targets(self) -> None:
        for value in ("", "   ", ":47020", "host:", "host:abc", "host:0", "host:70000", "host name", "2001:db8::1"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    parse_manual_target(value, 37020)


if __name__ == "__main__":
    unittest.main()
