"""Textbook RSA keys for this classroom game only: 512-bit moduli that are weak on purpose.

Do not use this code to make real keys. Real systems use a maintained and reviewed library.
"""

import secrets
from collections import namedtuple
from math import gcd

Key = namedtuple("Key", "N e p q d d_bits")

SMALL_PRIMES = [n for n in range(3, 200, 2) if all(n % f for f in range(3, int(n**0.5) + 1, 2))]


def probable_prime(n, rounds=40):
    """Miller-Rabin with random bases, after a few trial divisions."""
    if n < 2 or n % 2 == 0:
        return n == 2
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, accept):
    while True:
        p = secrets.randbits(bits - 1) | 1 << (bits - 1) | 1
        if accept(p) and probable_prime(p):
            return p


def _primes(bits, accept=lambda p: True):
    """Two different primes of the same length, the larger one first. Their product has `bits` bits."""
    while True:
        p, q = _prime(bits // 2, accept), _prime(bits // 2, accept)
        if p != q and (p * q).bit_length() == bits:
            return max(p, q), min(p, q)


def small_d_key(bits, d_bits):
    """Choose a private exponent d of d_bits bits first, then compute the public exponent e."""
    p, q = _primes(bits)
    phi = (p - 1) * (q - 1)
    while True:
        d = secrets.randbits(d_bits - 1) | 1 << (d_bits - 1) | 1
        if gcd(d, phi) == 1:
            return Key(p * q, pow(d, -1, phi), p, q, d, d_bits)


def cube_key(bits):
    """A key with the public exponent 3."""
    p, q = _primes(bits, lambda p: p % 3 == 2)
    d = pow(3, -1, (p - 1) * (q - 1))
    return Key(p * q, 3, p, q, d, d.bit_length())
