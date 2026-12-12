from __future__ import annotations

import json
import socket
import struct

from ..iscrypto.errors import ProtocolError

MAX_FRAME_SIZE = 1_048_576
MAX_CHUNK_SIZE = 65_536
HEADER = struct.Struct("!I")


def recv_exact(sock: socket.socket, size: int) -> bytes:
    if size < 0:
        raise ValueError("size must not be negative")
    chunks = bytearray()
    while len(chunks) < size:
        try:
            chunk = sock.recv(size - len(chunks))
        except socket.timeout as exc:
            raise ProtocolError("connection timed out") from exc
        except OSError as exc:
            raise ProtocolError("connection failed") from exc
        if not chunk:
            raise ProtocolError("connection closed before the frame was complete")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, message: dict) -> None:
    if not isinstance(message, dict):
        raise TypeError("message must be a dictionary")
    try:
        payload = json.dumps(message, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("message is not JSON serializable") from exc
    if not payload or len(payload) > MAX_FRAME_SIZE:
        raise ValueError("message is too large")
    try:
        sock.sendall(HEADER.pack(len(payload)) + payload)
    except OSError as exc:
        raise ProtocolError("could not send frame") from exc


def recv_frame(sock: socket.socket, *, max_size: int = MAX_FRAME_SIZE) -> dict:
    (size,) = HEADER.unpack(recv_exact(sock, HEADER.size))
    if size == 0 or size > max_size:
        raise ProtocolError("frame has an invalid size")
    payload = recv_exact(sock, size)
    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("frame is not valid JSON") from exc
    if not isinstance(message, dict):
        raise ProtocolError("frame must contain an object")
    return message


def send_chunk(sock: socket.socket, data: bytes) -> None:
    if not isinstance(data, bytes):
        raise TypeError("chunk must be bytes")
    if not data or len(data) > MAX_CHUNK_SIZE:
        raise ValueError("chunk size is invalid")
    try:
        sock.sendall(HEADER.pack(len(data)) + data)
    except OSError as exc:
        raise ProtocolError("could not send chunk") from exc


def recv_chunk(sock: socket.socket, *, max_size: int = MAX_CHUNK_SIZE) -> bytes:
    if max_size < 1 or max_size > MAX_CHUNK_SIZE:
        raise ValueError("max_size must be between 1 and the chunk limit")
    (size,) = HEADER.unpack(recv_exact(sock, HEADER.size))
    if size == 0 or size > max_size:
        raise ProtocolError("chunk has an invalid size")
    return recv_exact(sock, size)
