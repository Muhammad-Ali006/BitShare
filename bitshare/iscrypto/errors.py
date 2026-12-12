from __future__ import annotations


class BitShareError(Exception):
    pass


class CryptoError(BitShareError):
    pass


class IntegrityError(CryptoError):
    pass


class AuthError(CryptoError):
    pass


class ConfigError(BitShareError):
    pass


class ProtocolError(BitShareError):
    pass


class PeerError(BitShareError):
    pass
