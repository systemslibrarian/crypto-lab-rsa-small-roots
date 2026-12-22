"""The RSA Small Roots games: recover a small RSA secret from public numbers.

small-d: two RSA keys. One private exponent d is too small, the other one is the control. Your
program sees N and e of both keys and returns a d as 64 bytes. It wins when d decrypts a new
random message for one of the two keys.

message-suffix: a known prefix followed by 8 secret bytes, encrypted with textbook RSA and the
public exponent 3. Your program returns the 8 bytes. It wins when the prefix followed by them
encrypts to the ciphertext.

This file is a separate Python version of the games on the page. It uses only the Python
standard library.
"""

import re
import secrets
from collections import namedtuple

from labkit import lattice, rsa

EXERCISES = ("small-d", "message-suffix")
MODULUS_BITS = 512
INFO_LIMIT = 8

SMALL_D_BITS = 120
CONTROL_D_BITS = 160
D_BYTES = 64

PREFIX = b"crypto-lab://known-prefix/"
SUFFIX_BITS = 64
SUFFIX_BYTES = 8
REDUCE_LIMIT = 3
ROOTS_LIMIT = 16
MIN_SIZE = 2
MAX_SIZE = 6
MAX_DIGITS = 300

Result = namedtuple("Result", "won title detail")

D_SHAPE = 'recover(oracle) must return the private exponent d as 64 bytes, most significant byte first, such as d.to_bytes(64, "big")'
SUFFIX_SHAPE = 'recover(oracle) must return the suffix as 8 bytes, most significant byte first, such as x.to_bytes(8, "big")'


def _describe(value):
    if isinstance(value, str):
        return "text"
    if isinstance(value, bool):
        return "True or False"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, (list, tuple)):
        return "a list"
    return "a dictionary"


def read_answer(answer, length, shape):
    """Check the shape of the answer. A wrong shape is an error, never a loss."""
    if answer is None:
        raise TypeError("recover(oracle) finished without returning anything. End it with return and the bytes.")
    if isinstance(answer, bytes):
        if len(answer) != length:
            raise TypeError(f"{shape}, but it returned {len(answer)} {'byte' if len(answer) == 1 else 'bytes'}.")
        return int.from_bytes(answer, "big")
    raise TypeError(f"{shape}, but it returned {_describe(answer)}.")


def _argument(args):
    """What the page receives: one argument as itself, none or several as a list."""
    return args[0] if len(args) == 1 else list(args)


class _Game:
    """What both games share: the free method info() and the count of every call."""

    def __init__(self):
        self._calls = {}

    def _count(self, name, limit):
        self._calls[name] = self._calls.get(name, 0) + 1
        if self._calls[name] > limit:
            raise RuntimeError(f"This game allows at most {limit} calls to oracle.{name}().")

    def info(self, *args):
        """The public values of this game, as a dictionary."""
        self._count("info", INFO_LIMIT)
        argument = _argument(args)
        if not isinstance(argument, (list, tuple)) or len(argument):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return self._info


# ---------- small-d: Wiener's continued-fraction attack ----------

def decrypts(key, d, message):
    """Encrypt the message with the public key, then decrypt it with d."""
    return pow(pow(message, key.e, key.N), d, key.N) == message


def fresh_message(N):
    """A new test message from 2 to N - 2. The messages 0, 1 and N - 1 never change under an odd power."""
    return secrets.randbelow(N - 3) + 2


def explain_exponent(d, works, bits):
    """Say what happened, in the same words as the page."""
    if d == 0:
        return Result(False, "No private exponent returned",
                      "Your program returned 64 zero bytes, which is the number 0. A private exponent is larger than 1.")
    if True not in works:
        return Result(False, "This d does not decrypt",
                      "The game encrypted a new random message for each of the two keys. The d that you returned decrypted neither of them.")
    index = works.index(True)
    place = "above Wiener's guarantee"
    if bits[index] == SMALL_D_BITS:
        place = f"inside Wiener's guarantee. The d of the other key has {CONTROL_D_BITS} bits, which is above it"
    return Result(True, "Private exponent recovered",
                  f"Your d decrypts a new random message for key number {index + 1}. The game made this key with a d of {bits[index]} bits, {place}.")


class SmallDGame(_Game):
    """One fresh game of small-d. Your program receives this object as `oracle`."""

    def __init__(self, keys=None):
        super().__init__()
        if keys is None:
            keys = (rsa.small_d_key(MODULUS_BITS, SMALL_D_BITS), rsa.small_d_key(MODULUS_BITS, CONTROL_D_BITS))
        # The program is not told which key is which, so the order is random.
        keys = list(keys) if secrets.randbelow(2) == 0 else list(reversed(keys))
        self._keys = keys
        self._info = {"keys": [{"N": str(key.N), "e": str(key.e)} for key in keys]}

    def finish(self, answer):
        d = read_answer(answer, D_BYTES, D_SHAPE)
        works = [decrypts(key, d, fresh_message(key.N)) for key in self._keys]
        return explain_exponent(d, works, [key.d_bits for key in self._keys])


# ---------- message-suffix: Coppersmith's method with the lab's LLL ----------

def _read_whole(value, where, method):
    """One whole number, written as text."""
    if not isinstance(value, str) or not re.fullmatch(r"-?[0-9]+", value):
        raise ValueError(f'{where} is not a whole number written as text, such as "-42". Write str(x) for every number.')
    digits = len(value) - value.startswith("-")
    if digits > MAX_DIGITS:
        raise ValueError(f"{where} has {digits} digits. {method} takes at most {MAX_DIGITS} digits for one number.")
    return int(value)


def read_basis(raw):
    """Check a basis for oracle.reduce, in the same order as the page."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError('oracle.reduce takes one list of rows. Each row is a list of whole numbers written as text, such as [["7", "0"], ["3", "1"]].')
    size = len(raw)
    if not MIN_SIZE <= size <= MAX_SIZE:
        raise ValueError(f"oracle.reduce takes from {MIN_SIZE} to {MAX_SIZE} rows, but your basis has {size}.")
    rows = []
    for r, row in enumerate(raw, 1):
        if not isinstance(row, (list, tuple)):
            raise ValueError(f"Row {r} of your basis is not a list.")
        if len(row) != size:
            raise ValueError(f"The basis must be square: {size} rows with {size} numbers each. The length of row {r} is {len(row)}.")
        rows.append([_read_whole(value, f"Row {r}, number {c} of your basis", "oracle.reduce") for c, value in enumerate(row, 1)])
    if lattice.determinant(rows) == 0:
        raise ValueError("The rows of your basis are not linearly independent: one row is a combination of the others, so they do not form a basis.")
    return rows


def read_polynomial(raw):
    """Check a polynomial for oracle.roots: the numbers in front of 1, x, x^2, and so on."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError('oracle.roots takes one list of whole numbers written as text: the numbers in front of 1, x, x², and so on, such as ["-6", "1", "1"].')
    if not MIN_SIZE <= len(raw) <= MAX_SIZE:
        raise ValueError(f"oracle.roots takes from {MIN_SIZE} to {MAX_SIZE} numbers, but your list has {len(raw)}.")
    h = [_read_whole(value, f"Number {i} of your polynomial", "oracle.roots") for i, value in enumerate(raw, 1)]
    if not any(h):
        raise ValueError("Every number of your polynomial is 0, so every x is a root.")
    return h


def encrypts_to_c(N, c, x):
    """True when the prefix followed by the suffix x encrypts to c."""
    message = int.from_bytes(PREFIX, "big") * 2**SUFFIX_BITS + x
    return 0 <= x < 2**SUFFIX_BITS and message < N and pow(message, 3, N) == c


def explain_suffix(won):
    """Say what happened, in the same words as the page."""
    if won:
        return Result(True, "Message recovered",
                      "The prefix followed by your 8 bytes encrypts to the ciphertext c, so this is the message.")
    return Result(False, "Wrong suffix",
                  "The prefix followed by your 8 bytes does not encrypt to the ciphertext c.")


class MessageSuffixGame(_Game):
    """One fresh game of message-suffix. Your program receives this object as `oracle`."""

    def __init__(self, N=None, c=None):
        super().__init__()
        if N is None:
            N = rsa.cube_key(MODULUS_BITS).N
            secret = secrets.token_bytes(SUFFIX_BYTES)
            c = pow(int.from_bytes(PREFIX + secret, "big"), 3, N)
        self._N, self._c = N, c
        self._info = {"N": str(N), "e": 3, "c": str(c), "prefix": PREFIX, "suffix_bits": SUFFIX_BITS}

    def reduce(self, *args):
        """This lab's exact LLL on a square basis of 2 to 6 rows, every number as decimal text."""
        self._count("reduce", REDUCE_LIMIT)
        return [[str(value) for value in row] for row in lattice.reduce_basis(read_basis(_argument(args)))]

    def roots(self, *args):
        """The whole numbers x from 0 to 2^64 - 1 where the polynomial is 0, as decimal text."""
        self._count("roots", ROOTS_LIMIT)
        return [str(x) for x in lattice.whole_roots(read_polynomial(_argument(args)), 2**SUFFIX_BITS)]

    def finish(self, answer):
        x = read_answer(answer, SUFFIX_BYTES, SUFFIX_SHAPE)
        return explain_suffix(encrypts_to_c(self._N, self._c, x))


def create_game(exercise):
    if exercise == "small-d":
        return SmallDGame()
    if exercise == "message-suffix":
        return MessageSuffixGame()
    raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
