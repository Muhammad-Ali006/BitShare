from __future__ import annotations

from dataclasses import dataclass

from .nearby import DEFAULT_BEACON_PORT, DEFAULT_TCP_PORT


def _validate_port(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ValueError(f"{name} must be an integer between 1 and 65535")
    return value


@dataclass(frozen=True)
class NetworkConfig:
    beacon_port: int = DEFAULT_BEACON_PORT
    transfer_port: int = DEFAULT_TCP_PORT

    def __post_init__(self) -> None:
        _validate_port(self.beacon_port, "beacon_port")
        _validate_port(self.transfer_port, "transfer_port")


def parse_manual_target(value: str, default_port: int) -> tuple[str, int]:
    if not isinstance(value, str):
        raise TypeError("target must be a string")
    text = value.strip()
    if not text:
        raise ValueError("target must not be empty")
    if text.count(":") > 1:
        raise ValueError("IPv6 addresses are not supported")
    if ":" in text:
        host, port_text = text.split(":", 1)
        if not port_text:
            raise ValueError("target port is missing")
        if not port_text.isdigit():
            raise ValueError("target port must be a number")
        port = _validate_port(int(port_text), "target port")
    else:
        host = text
        port = _validate_port(default_port, "target port")
    host = host.strip()
    if not host:
        raise ValueError("target host must not be empty")
    if any(char.isspace() for char in host):
        raise ValueError("target host must not contain spaces")
    return host, port
