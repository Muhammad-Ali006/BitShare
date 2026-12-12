from __future__ import annotations

_ALPHABET_SIZE = 26
_UPPER_A = ord("A")
_LOWER_A = ord("a")


def _shift_char(char: str, shift: int) -> str:
    if "A" <= char <= "Z":
        return chr((ord(char) - _UPPER_A + shift) % _ALPHABET_SIZE + _UPPER_A)
    if "a" <= char <= "z":
        return chr((ord(char) - _LOWER_A + shift) % _ALPHABET_SIZE + _LOWER_A)
    return char


def caesar_encrypt(text: str, shift: int) -> str:
    return "".join(_shift_char(char, shift) for char in text)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def caesar_bruteforce(ciphertext: str) -> list[tuple[int, str]]:
    return [(shift, caesar_decrypt(ciphertext, shift)) for shift in range(_ALPHABET_SIZE)]


def _validate_key(key: str) -> str:
    cleaned = key.strip()
    if not cleaned:
        raise ValueError("Vigenere key must not be empty")
    if not cleaned.isalpha() or not cleaned.isascii():
        raise ValueError("Vigenere key must contain only A-Z letters")
    return cleaned.upper()


def _vigenere(text: str, key: str, direction: int) -> str:
    validated = _validate_key(key)
    result: list[str] = []
    key_index = 0
    for char in text:
        if char.isalpha() and char.isascii():
            shift = (ord(validated[key_index % len(validated)]) - _UPPER_A) * direction
            result.append(_shift_char(char, shift))
            key_index += 1
        else:
            result.append(char)
    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    return _vigenere(text, key, 1)


def vigenere_decrypt(text: str, key: str) -> str:
    return _vigenere(text, key, -1)
