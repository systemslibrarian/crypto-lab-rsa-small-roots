# Exercise: message-suffix. Your program: recover(oracle) -> bytes (8 bytes)
#
# The message is A + x. The program knows A (the prefix, moved 64 bits to the left).
# f(x) = (A + x)^3 - c is a multiple of N when x is the suffix, but it is not 0 there. So the
# roots of f do not give the suffix. LLL finds a combination h of N, N*x, N*x^2 and f with small
# numbers. At the suffix, h is still a multiple of N, and it lies between -N and N. So it is 0.


def recover(oracle) -> bytes:
    info = oracle.info()
    N, c = int(info["N"]), int(info["c"])
    X = 2 ** info["suffix_bits"]                    # 0 <= x < X
    A = int.from_bytes(info["prefix"], "big") * X

    # (A + x)^3 - c, as the numbers in front of 1, x, x^2 and x^3.
    f = [(A**3 - c) % N, 3 * A**2 % N, 3 * A % N, 1]

    # Each row is a polynomial whose value at the suffix is a multiple of N: N, N*x, N*x^2 and f.
    # Column i is multiplied by X^i, so a short row is a polynomial with small values below X.
    rows = [
        [N, 0, 0, 0],
        [0, N * X, 0, 0],
        [0, 0, N * X**2, 0],
        [f[0], f[1] * X, f[2] * X**2, X**3],
    ]
    rows = oracle.reduce([[str(value) for value in row] for row in rows])

    for row in rows:
        h = [int(value) // X**i for i, value in enumerate(row)]  # undo the scaling
        for root in oracle.roots([str(value) for value in h]):
            x = int(root)
            if pow(A + x, 3, N) == c:               # encrypt again and compare
                return x.to_bytes(8, "big")
    return bytes(8)
