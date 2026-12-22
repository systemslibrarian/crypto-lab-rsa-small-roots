"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import lattice, rsa  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "small-secrets.json").read_text(encoding="utf-8"))
SAVED = FIXTURE["message_suffix"]
SUFFIX = int(SAVED["suffix"])
FILES = {"small-d": "small_d.py", "message-suffix": "message_suffix.py"}


def saved_key(entry):
    return rsa.Key(*(int(entry[name]) for name in ("N", "e", "p", "q", "d", "d_bits")))


SMALL, CONTROL = (saved_key(entry) for entry in FIXTURE["small_d"])


def fixed_small_d():
    return oracle.SmallDGame((SMALL, CONTROL))


def fixed_message():
    return oracle.MessageSuffixGame(int(SAVED["N"]), int(SAVED["c"]))


def program(folder, exercise, change=None):
    source = (ROOT / folder / FILES[exercise]).read_text(encoding="utf-8")
    if change:
        assert source.count(change[0]) == 1, change
        source = source.replace(*change)
    namespace = {"__name__": "__student__"}
    exec(compile(source, FILES[exercise], "exec"), namespace)
    return namespace


def play(recover, game):
    """Play one game as run_game.py does: the same oracle, the same copies of every value."""
    offered, errors = run_game.open_oracle(game)
    with contextlib.redirect_stdout(io.StringIO()):
        answer = recover(offered)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


class FixtureTests(unittest.TestCase):
    def test_keys_and_messages_match_openssl(self):
        for key, entry in zip((SMALL, CONTROL), FIXTURE["small_d"]):
            self.assertEqual((key.p * key.q, key.N.bit_length(), key.d.bit_length()), (key.N, 512, key.d_bits))
            self.assertEqual(pow(int(entry["message"]), key.e, key.N), int(entry["ciphertext"]))
            self.assertEqual(pow(int(entry["ciphertext"]), key.d, key.N), int(entry["message"]))
            self.assertTrue(oracle.decrypts(key, key.d, int(entry["message"])))
        self.assertEqual(oracle.PREFIX.decode(), SAVED["prefix"])
        self.assertTrue(oracle.encrypts_to_c(int(SAVED["N"]), int(SAVED["c"]), SUFFIX))

    def test_the_worked_convergents_match_sympy(self):
        solution = program("solutions", "small-d")
        for key, entry in zip((SMALL, CONTROL), FIXTURE["small_d"]):
            ladder = list(solution["convergents"](key.e, key.N))
            self.assertEqual(len(ladder), entry["convergents"])
            fraction = (int(entry["k"]), key.d)
            self.assertEqual(ladder.index(fraction) if fraction in ladder else -1, entry["position_of_k_over_d"])
        self.assertEqual((solution["wiener"](SMALL.N, SMALL.e), solution["wiener"](CONTROL.N, CONTROL.e)), (SMALL.d, None))
        key = {name: int(value) for name, value in FIXTURE["teaching_key"].items() if name != "convergents"}
        self.assertEqual([[str(k), str(d)] for k, d in solution["convergents"](key["e"], key["N"])], FIXTURE["teaching_key"]["convergents"])
        self.assertEqual(solution["wiener"](key["N"], key["e"]), key["d"])

    def test_reduce_and_roots_match_sympy_and_the_sagemath_example(self):
        for example in [*FIXTURE["lattices"], SAVED, FIXTURE["sagemath_example"]]:
            self.assertEqual(fixed_message().reduce(example["rows"]), example["reduced"])
        for example in (SAVED, FIXTURE["sagemath_example"]):
            self.assertEqual(fixed_message().roots(example["first_row_polynomial"]), example["roots_of_first_row"])
        # By hand: half of a row is rounded away from zero, here 1/2 to 1 and -1/2 to -1.
        self.assertEqual(fixed_message().reduce([["2", "0"], ["1", "5"]]), [["2", "0"], ["-1", "5"]])
        self.assertEqual(fixed_message().reduce([["2", "0"], ["-1", "5"]]), [["2", "0"], ["1", "5"]])
        for example in FIXTURE["polynomials"]:
            self.assertEqual(fixed_message().roots(example["h"]), example["roots"])
        self.assertEqual(lattice.whole_roots([-6, 11, -6, 1], 2**64), [1, 2, 3])


class GameTests(unittest.TestCase):
    def test_info_gives_public_values_only(self):
        public = [{"N": str(key.N), "e": str(key.e)} for key in (SMALL, CONTROL)]
        info = fixed_small_d().info()
        self.assertEqual(list(info), ["keys"])
        self.assertIn(info["keys"], (public, public[::-1]))
        self.assertEqual(fixed_message().info(), {"N": SAVED["N"], "e": 3, "c": SAVED["c"], "prefix": oracle.PREFIX, "suffix_bits": 64})

    def test_every_game_has_new_values(self):
        first, second = oracle.create_game("small-d"), oracle.create_game("small-d")
        keys = first._keys + second._keys
        self.assertEqual(len({key.N for key in keys}), 4)
        self.assertEqual(sorted(key.d_bits for key in first._keys), [120, 160])
        for key in keys:
            self.assertEqual((key.N.bit_length(), key.d.bit_length()), (512, key.d_bits))
        small_first = [fixed_small_d()._keys[0] == SMALL for _ in range(64)]
        self.assertTrue(0 < sum(small_first) < 64)

        messages = [oracle.create_game("message-suffix") for _ in range(2)]
        self.assertNotEqual(messages[0].info()["N"], messages[1].info()["N"])
        self.assertEqual(int(messages[0].info()["N"]).bit_length(), 512)
        solve = program("solutions", "message-suffix")["recover"]
        self.assertEqual(len({solve(game) for game in messages}), 2)
        self.assertEqual({oracle.fresh_message(7) for _ in range(300)}, {2, 3, 4, 5})

    def test_only_a_d_that_decrypts_wins(self):
        def result(d):
            return fixed_small_d().finish(d.to_bytes(64, "big"))

        phi = (SMALL.p - 1) * (SMALL.q - 1)
        for d in (SMALL.d, CONTROL.d, SMALL.d + phi):
            self.assertEqual(result(d).title, "Private exponent recovered")
        self.assertIn("a d of 120 bits, inside Wiener's guarantee. The d of the other key has 160 bits", result(SMALL.d).detail)
        self.assertIn("a d of 160 bits, above Wiener's guarantee.", result(CONTROL.d).detail)
        for d in (1, 2, SMALL.d + 2, SMALL.N, 2**512 - 1):
            self.assertEqual(result(d).title, "This d does not decrypt")
        self.assertEqual(result(0).title, "No private exponent returned")

    def test_every_game_tests_d_with_new_messages(self):
        # After the answer is fixed, each key gets its own new random message from 2 to N - 2.
        seen, real = [], oracle.decrypts

        def record(key, d, message):
            seen.append((key.N, message))
            return real(key, d, message)

        oracle.decrypts = record
        try:
            for _ in range(4):
                self.assertTrue(fixed_small_d().finish(SMALL.d.to_bytes(64, "big")).won)
        finally:
            oracle.decrypts = real
        self.assertEqual(sorted(N for N, _ in seen), sorted([SMALL.N, CONTROL.N] * 4))
        self.assertEqual(len({message for _, message in seen}), 8)
        self.assertTrue(all(2 <= message <= N - 2 for N, message in seen))

    def test_only_the_suffix_that_encrypts_to_c_wins(self):
        self.assertEqual(fixed_message().finish(SUFFIX.to_bytes(8, "big")).title, "Message recovered")
        for x in (0, SUFFIX + 1, SUFFIX ^ 1 << 63, 2**64 - 1):
            self.assertEqual(fixed_message().finish(x.to_bytes(8, "big")).title, "Wrong suffix")

    def test_wrong_answers_arguments_and_extra_calls_are_errors(self):
        for create, length in ((fixed_small_d, 64), (fixed_message, 8)):
            for wrong in (None, bytes(length - 1), bytes(length + 1), 7, "00ff", True, [1, 2], {"d": 1}):
                with self.assertRaises(TypeError, msg=repr(wrong)):
                    create().finish(wrong)
            for argument in ("please", None):
                with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
                    create().info(argument)
            game = create()
            self.assertEqual([game.info() for _ in range(8)][0], game._info)
            with self.assertRaisesRegex(RuntimeError, re.escape("at most 8 calls to oracle.info()")):
                game.info()
        small = [["5", "0"], ["3", "1"]]
        for name, limit, argument in (("reduce", 3, small), ("roots", 16, ["-6", "1", "1"])):
            game = fixed_message()
            for _ in range(limit):
                getattr(game, name)(argument)
            with self.assertRaisesRegex(RuntimeError, re.escape(f"at most {limit} calls to oracle.{name}()")):
                getattr(game, name)(argument)

    def test_a_basis_must_be_a_square_list_of_whole_numbers_as_text(self):
        def square(size):
            return [["1" if r == c else "0" for c in range(size)] for r in range(size)]

        self.assertEqual(len(oracle.read_basis(square(6))), 6)
        self.assertEqual(oracle.read_basis([["-" + "9" * 300, "0"], ["0", "1"]])[0][0], -(10**300 - 1))
        refusals = (
            ("5", "takes one list of rows"),
            ([["1"]], "from 2 to 6 rows, but your basis has 1"),
            (square(7), "from 2 to 6 rows, but your basis has 7"),
            ([["1", "0"], "0 1"], "Row 2 of your basis is not a list"),
            ([["1", "0", "0"], ["0", "1", "0"]], "The length of row 1 is 3"),
            ([[1, 0], [0, 1]], "Row 1, number 1 of your basis is not a whole number written as text"),
            ([["1", "0"], ["0", "1.5"]], "Row 2, number 2"),
            ([["1", "0"], ["0", "+1"]], "Row 2, number 2"),
            ([["1", "0"], ["0", "\u0661"]], "Row 2, number 2"),
            ([["1", "0"], ["0", "1\n"]], "Row 2, number 2"),
            ([["9" * 301, "0"], ["0", "1"]], "has 301 digits"),
            ([["1", "2"], ["2", "4"]], "not linearly independent"),
        )
        for raw, says in refusals:
            with self.assertRaisesRegex(ValueError, says, msg=repr(raw)[:60]):
                fixed_message().reduce(raw)

    def test_a_polynomial_must_be_a_list_of_whole_numbers_as_text(self):
        refusals = (
            ("x", "takes one list of whole numbers"),
            ([], "from 2 to 6 numbers, but your list has 0"),
            (["1"], "from 2 to 6 numbers, but your list has 1"),
            (["1"] * 7, "but your list has 7"),
            ([1, 2], "Number 1 of your polynomial is not a whole number written as text"),
            (["1", "9" * 301], "Number 2 of your polynomial has 301 digits"),
            (["0", "-0"], "every x is a root"),
        )
        for raw, says in refusals:
            with self.assertRaisesRegex(ValueError, says, msg=repr(raw)[:60]):
                fixed_message().roots(raw)


class ProgramTests(unittest.TestCase):
    # Each solution without its key idea: a floating-point e/N keeps only 53 bits, and rows without LLL.
    CONTROLS = {
        "small-d": ("in convergents(e, N):", "in convergents(*(e / N).as_integer_ratio()):"),
        "message-suffix": ("oracle.reduce([[str(value) for value in row] for row in rows])", "[[str(value) for value in row] for row in rows]"),
    }

    def test_solutions_win_and_controls_and_starters_lose(self):
        no_answer = {"small-d": "No private exponent returned", "message-suffix": "Wrong suffix"}
        for exercise in oracle.EXERCISES:
            for _ in range(3):
                self.assertTrue(play(program("solutions", exercise)["recover"], oracle.create_game(exercise)).won)
                lost = play(program("solutions", exercise, self.CONTROLS[exercise])["recover"], oracle.create_game(exercise))
                self.assertEqual(lost.title, no_answer[exercise])
            self.assertEqual(play(program("starters", exercise)["recover"], oracle.create_game(exercise)).title, no_answer[exercise])

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "small_d.py", "small-d: 2/2 wins"),
            ("solutions", "message_suffix.py", "message-suffix: 2/2 wins"),
            ("starters", "small_d.py", "small-d: 0/2 wins"),
            ("starters", "message_suffix.py", "message-suffix: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
