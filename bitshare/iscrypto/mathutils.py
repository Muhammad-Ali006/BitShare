from __future__ import annotations

import secrets

_SMALL_PRIMES = (
    2,
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
    53,
    59,
    61,
    67,
    71,
    73,
    79,
    83,
    89,
    97,
)

_DETERMINISTIC_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

_DETERMINISTIC_LIMIT = 3_317_044_064_679_887_385_961_981


def gcd(a: int, b: int) -> int:
    a = abs(a)
    b = abs(b)
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(value: int, modulus: int) -> int:
    if modulus < 2:
        raise ValueError("modulus must be at least 2")
    value %= modulus
    if value == 0:
        raise ValueError("zero has no modular inverse")
    g, x, _ = extended_gcd(value, modulus)
    if g != 1:
        raise ValueError(f"{value} is not invertible modulo {modulus}")
    return x % modulus


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    if modulus < 2:
        raise ValueError("modulus must be at least 2")
    if exponent < 0:
        base = mod_inverse(base, modulus)
        exponent = -exponent
    return pow(base, exponent, modulus)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    if n < _DETERMINISTIC_LIMIT:
        bases: tuple[int, ...] = _DETERMINISTIC_BASES
    else:
        if rounds < 1:
            raise ValueError("rounds must be positive")
        bases = tuple(2 + secrets.randbelow(n - 3) for _ in range(rounds))
    for a in bases:
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int) -> int:
    if bits < 8:
        raise ValueError("prime size must be at least 8 bits")
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def random_safe_prime(bits: int) -> int:
    if bits < 16:
        raise ValueError("safe prime size must be at least 16 bits")
    while True:
        q = random_prime(bits - 1)
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            return p


class FiniteField:
    __slots__ = ("modulus",)

    def __init__(self, modulus: int) -> None:
        if modulus < 2:
            raise ValueError("finite field modulus must be at least 2")
        if not is_probable_prime(modulus):
            raise ValueError(f"{modulus} is not prime")
        self.modulus = modulus

    def normalize(self, value: int) -> int:
        return value % self.modulus

    def add(self, a: int, b: int) -> int:
        return (a + b) % self.modulus

    def sub(self, a: int, b: int) -> int:
        return (a - b) % self.modulus

    def mul(self, a: int, b: int) -> int:
        return (a * b) % self.modulus

    def div(self, a: int, b: int) -> int:
        return (a * mod_inverse(b, self.modulus)) % self.modulus

    def inverse(self, a: int) -> int:
        return mod_inverse(a, self.modulus)

    def power(self, a: int, exponent: int) -> int:
        return mod_pow(a, exponent, self.modulus)

    def generator(self) -> int:
        p = self.modulus
        order = p - 1
        factors = _prime_factors(order)
        for candidate in range(2, p):
            if all(mod_pow(candidate, order // factor, p) != 1 for factor in factors):
                return candidate
        raise ValueError("no generator found")

    def __repr__(self) -> str:
        return f"FiniteField({self.modulus})"


def _prime_factors(n: int) -> set[int]:
    factors: set[int] = set()
    d = 2
    while d * d <= n:
        while n % d == 0:
            factors.add(d)
            n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        factors.add(n)
    return factors
