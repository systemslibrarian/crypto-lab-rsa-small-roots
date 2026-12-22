# Exercise: small-d. Your program: recover(oracle) -> bytes (64 bytes)
#
# Each game has two RSA keys. The private exponent d of one key is too small.
# You see only N and e of both keys, in a random order.


def decrypts(N, e, d):
    """True when d turns a ciphertext back into the message, here for the message 2."""
    return pow(pow(2, e, N), d, N) == 2


def recover(oracle) -> bytes:
    keys = oracle.info()["keys"]        # two dictionaries: {"N": text, "e": text}
    d = 0
    for key in keys:
        N, e = int(key["N"]), int(key["e"])
        # TODO: find the private exponent d of one of the two keys from N and e.
        # decrypts(N, e, d) tells you whether you have it.

    return d.to_bytes(64, "big")        # most significant byte first
