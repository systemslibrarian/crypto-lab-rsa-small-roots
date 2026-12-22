# Exercise: message-suffix. Your program: recover(oracle) -> bytes (8 bytes)
#
# The message is a known prefix followed by 8 secret bytes. It was encrypted with
# textbook RSA and the public exponent 3: c = message^3 mod N.


def recover(oracle) -> bytes:
    info = oracle.info()
    N, c = int(info["N"]), int(info["c"])
    X = 2 ** info["suffix_bits"]                   # the suffix x is a number below X
    A = int.from_bytes(info["prefix"], "big") * X  # the message is A + x, so c = (A + x)^3 mod N

    # TODO: find x. oracle.reduce(rows) shortens the rows of a lattice basis, and
    # oracle.roots(h) finds the whole numbers x from 0 to X - 1 with h(x) = 0.
    # Both take and return every number as text: write str(v) and int(v).
    x = 0

    return x.to_bytes(8, "big")                    # most significant byte first
