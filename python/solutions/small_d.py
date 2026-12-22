# Exercise: small-d. Your program: recover(oracle) -> bytes (64 bytes)
#
# The numbers e and d belong together: e*d = 1 + k*(p - 1)*(q - 1) for a whole number k.
# Divide by d*N. Because (p - 1)*(q - 1) is almost N, the public fraction e/N is almost k/d.
# When d is small enough, k/d is so close to e/N that it is one of the convergents of e/N.
from math import isqrt


def convergents(numerator, denominator):
    """The convergents k/d of a fraction: its best approximations, from short to long."""
    k_before, k = 0, 1
    d_before, d = 1, 0
    while denominator:
        a, rest = divmod(numerator, denominator)  # one step of Euclid's algorithm
        k_before, k = k, a * k + k_before
        d_before, d = d, a * d + d_before
        yield k, d
        numerator, denominator = denominator, rest


def wiener(N, e):
    """Test every convergent of e/N. Return d, or None when no convergent factors N."""
    for k, d in convergents(e, N):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k      # this is (p - 1)*(q - 1) when k/d is the right fraction
        s = N - phi + 1             # then this is p + q
        square = s * s - 4 * N      # and this is (p - q)^2
        if square > 0 and isqrt(square) ** 2 == square:
            return d
    return None


def recover(oracle) -> bytes:
    answer = 0
    for number, key in enumerate(oracle.info()["keys"], 1):
        N, e = int(key["N"]), int(key["e"])
        d = wiener(N, e)
        if d is None:
            print(f"Key {number}: no convergent of e/N gives d.")
        else:
            print(f"Key {number}: d has {d.bit_length()} bits.")
            answer = d
    return answer.to_bytes(64, "big")
