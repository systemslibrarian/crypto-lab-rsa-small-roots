# RSA Small Roots Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-rsa-small-roots/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/small_d.py` and read it. It already turns N and e into Python numbers.
2. Run it. It returns 64 zero bytes, so it wins no games yet.

   ```sh
   python3 run_game.py starters/small_d.py
   ```

3. Change the program until it wins.
4. Do the same with `starters/message_suffix.py`.

On Windows, type `py` instead of `python3`.

## Exercise 1: a private exponent that is too small (`small_d.py`)

Every game makes two textbook RSA keys. N = p·q has 512 bits. The private exponent d is chosen first,
and e is computed from it, so

    e*d = 1 + k*(p - 1)*(q - 1)    for a whole number k.

| Key | Bits of d | Wiener's guarantee 81·d⁴ < N |
| --- | --- | --- |
| the weak key | 120 | holds |
| the control key | 160 | does not hold |

Your program `recover(oracle)` may call `oracle.info()`, up to 8 times. It returns
`{"keys": [...]}`: a list with two dictionaries, in a random order. Each one holds `N` and `e` of a
public key, as decimal text. There are no other oracle calls. You can test a d inside your program,
because everyone can encrypt with N and e.

Return the d of one of the two keys as 64 bytes, most significant byte first:
`d.to_bytes(64, "big")`. You win when your d decrypts a new random message for one of the two keys.

A convergent is a short fraction that comes very close to a long one. Euclid's algorithm gives the
convergents of e/N one after the other. For these keys there are about 300 of them.

## Exercise 2: a message suffix (`message_suffix.py`)

Every game makes a new key with a 512-bit N and the public exponent 3. The message is the known
prefix `crypto-lab://known-prefix/` followed by 8 secret random bytes. Read as a number, the message
is A + x. A is the prefix followed by 8 zero bytes, and x is the suffix, from 0 to 2^64 - 1. It is
encrypted without padding:

    c = (A + x)^3 mod N

Your program `recover(oracle)` may call:

- `oracle.info()`: a dictionary with `N` and `c` (decimal text), `e` (3), `prefix` (bytes) and
  `suffix_bits` (64). Free, up to 8 calls.
- `oracle.reduce(rows)`: this lab's exact LLL with delta = 3/4, the same reduction as on the page. It
  takes a square basis of 2 to 6 linearly independent rows and returns the reduced rows. Free, up to
  3 calls.
- `oracle.roots(h)`: every whole number x from 0 to 2^64 - 1 with h(x) = 0. It takes a list of 2 to 6
  numbers: the numbers in front of 1, x, x^2 and so on. Free, up to 16 calls.

Both helpers take every number as text, such as `"-42"`, with at most 300 digits. They return text too.

Build a lattice basis. Each row stands for a polynomial whose value at the suffix is a multiple of
N. Multiply column i by X^i with X = 2^64, where the first column has i = 0. Then a short row is a
polynomial with small values for every x below X.

Return x as 8 bytes, most significant byte first: `x.to_bytes(8, "big")`. You win when the prefix
followed by your 8 bytes encrypts to c.

## The rules for both exercises

A wrong return type, a wrong argument or one call too many is an error, and the game ends at the
first broken rule, even when your program catches the error. An error is never a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games. The kit has no time limit, but the page stops a program
that needs more than 4 seconds for one game.

The kit runs your program and the game together on your own computer. So it cannot stop a program
that reads the game's secret values, such as a private exponent, or changes the game's own code. Such
a win shows nothing about the attack. On the page, the game runs outside your Python program, so test
your finished program there too.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the two games and their rules.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: key generation, the LLL reduction, the root search and small helper functions, in plain
  Python, for these games only. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The keys here are weak on purpose, and the encryption has no padding. Real systems should use a
maintained and reviewed library with RSA-OAEP, and should never choose a small private exponent.
