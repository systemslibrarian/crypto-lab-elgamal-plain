"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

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

FIXTURE = json.loads((ROOT / "fixtures" / "message-bit.json").read_text(encoding="utf-8"))
FILES = {"raw-message": "raw_message.py", "subgroup-encoding": "subgroup_encoding.py"}
X, Y, K, C1, MASK = (int(FIXTURE[name], 16) for name in ("x", "y", "k", "c1", "mask"))
NUMBERS = ("p", "g", "y", "c1", "c2", "m0", "m1")


def fixture_trial(row):
    return oracle.Trial(Y, C1, int(row["c2"], 16), int(row["m0"], 16), int(row["m1"], 16), row["hidden_bit"])


def find(exercise, bit):
    return next(
        fixture_trial(row) for row in FIXTURE["games"] if (row["exercise"], row["hidden_bit"]) == (exercise, bit)
    )


def solution(exercise):
    return run_game.load_program(ROOT / "solutions" / FILES[exercise])()


class FixtureTests(unittest.TestCase):
    def test_nist_key_pairs_and_openssl_and_bc_values_are_reproduced(self):
        self.assertEqual((oracle.P, oracle.G), (int(FIXTURE["p"], 16), FIXTURE["g"]))
        self.assertEqual((pow(oracle.G, X, oracle.P), pow(oracle.G, K, oracle.P)), (Y, C1))
        self.assertEqual((pow(Y, K, oracle.P), pow(C1, X, oracle.P)), (MASK, MASK))
        for name, number in (("y", Y), ("c1", C1), ("mask", MASK)):
            self.assertEqual(oracle.is_square(number), FIXTURE[f"{name}_is_square"], name)
        self.assertEqual(len(FIXTURE["games"]), 8)
        for row in FIXTURE["games"]:
            trial = fixture_trial(row)
            plain = row["plain_messages"]
            sent = plain if row["exercise"] == "raw-message" else [oracle.encode(message) for message in plain]
            self.assertEqual(sent, [trial.m0, trial.m1])
            self.assertEqual(oracle.encrypt(sent[trial.bit], Y, K), (C1, trial.c2))
            self.assertEqual(oracle.decrypt(C1, trial.c2, X), sent[trial.bit])
            for name in ("m0", "m1", "c2"):
                self.assertEqual(oracle.is_square(getattr(trial, name)), row[f"{name}_is_square"], name)

    def test_the_encoding_can_be_undone_and_refuses_large_numbers(self):
        for message in (1, 2, 3, 7, 11, oracle.Q):
            code = oracle.encode(message)
            self.assertTrue(oracle.is_square(code))
            self.assertEqual(oracle.decode(code), message)
        for message in (0, oracle.Q + 1):
            with self.assertRaises(ValueError):
                oracle.encode(message)


class GameTests(unittest.TestCase):
    def test_challenge_returns_the_setting_and_seven_public_numbers(self):
        for exercise, setting in (("raw-message", "B"), ("subgroup-encoding", "C")):
            trial = find(exercise, 1)
            sent = oracle.Game(exercise, trial).challenge()
            self.assertEqual(set(sent), {"setting", *NUMBERS})
            self.assertEqual(sent["setting"], setting)
            self.assertEqual({len(sent[name]) for name in NUMBERS}, {256})
            numbers = [int.from_bytes(sent[name], "big") for name in NUMBERS]
            self.assertEqual(numbers, [oracle.P, oracle.G, trial.y, trial.c1, trial.c2, trial.m0, trial.m1])

    def test_an_answer_wins_exactly_when_it_equals_the_hidden_bit(self):
        for exercise in oracle.EXERCISES:
            for bit in (0, 1):
                for guess in (0, 1, False, True):
                    result = oracle.Game(exercise, find(exercise, bit)).finish(guess)
                    self.assertEqual(result.won, guess == bit)
                    self.assertEqual(result.title, "Correct" if guess == bit else "Wrong message")
                    self.assertIn(f"The hidden bit was {bit}: the lab encrypted m{bit}", result.detail)
                    self.assertIn(f"your program answered {int(guess)}.", result.detail)

    def test_every_game_is_new_and_exactly_one_raw_message_is_a_square(self):
        for exercise, squares in (("raw-message", 1), ("subgroup-encoding", 2)):
            first, second = oracle.create_game(exercise).challenge(), oracle.create_game(exercise).challenge()
            for name in ("y", "c1", "c2", "m0", "m1"):
                self.assertNotEqual(first[name], second[name], name)
            for sent in (first, second):
                messages = [int.from_bytes(sent[name], "big") for name in ("m0", "m1")]
                self.assertEqual(sum(map(oracle.is_square, messages)), squares)

    def test_the_hidden_bit_takes_both_values(self):
        # One value in all 60 games has a chance of 2 to the power -59.
        fair, messages = set(), (2, 11)
        original = oracle.draw_messages
        oracle.draw_messages = lambda: messages
        try:
            for _ in range(60):
                fair.add(oracle.draw_trial("raw-message").bit)
                if len(fair) == 2:
                    break
        finally:
            oracle.draw_messages = original
        self.assertEqual(fair, {0, 1})

    def test_wrong_answers_arguments_and_a_second_call_stop_the_game(self):
        for wrong in (None, 2, -1, 0.0, 1.0, "0", b"\x00", [0]):
            with self.assertRaises(TypeError):
                oracle.Game("raw-message", find("raw-message", 0)).finish(wrong)
        for wrong in (("m0",), (1,), (0,), (1, 2), (False,)):
            with self.assertRaises(TypeError):
                oracle.Game("raw-message", find("raw-message", 0)).challenge(*wrong)
        game = oracle.Game("raw-message", find("raw-message", 0))
        self.assertEqual(game.challenge(None)["setting"], "B")
        with self.assertRaisesRegex(RuntimeError, "allows 1 oracle call"):
            game.challenge()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_every_raw_game(self):
        for row in FIXTURE["games"]:
            attack, bit = solution(row["exercise"]), row["hidden_bit"]
            answer = attack(oracle.Game(row["exercise"], fixture_trial(row)))
            self.assertEqual(answer, bit if row["exercise"] == "raw-message" else 0)
        for _ in range(3):
            self.assertTrue(run_game.play(solution("raw-message"), "raw-message").won)

    def test_an_odd_or_even_test_in_place_of_the_square_test_only_guesses(self):
        text = (ROOT / "solutions" / FILES["raw-message"]).read_text(encoding="utf-8")
        control = text.replace("return pow(n, q, p) == 1", "return n % 2 == 0")
        self.assertNotEqual(control, text)
        scope = {}
        exec(compile(control, "control", "exec"), scope)
        # 200 fixed games with the nonces K, K + 1, K + 2 and so on. The same games in every run.
        c1, mask, wins = C1, MASK, 0
        for number in range(200):
            bit = number // 2 % 2
            m0, m1 = ((2, 11), (11, 2))[number % 2]
            trial = oracle.Trial(Y, c1, (m0, m1)[bit] * mask % oracle.P, m0, m1, bit)
            wins += oracle.Game("raw-message", trial).finish(scope["adversary"](oracle.Game("raw-message", trial))).won
            c1, mask = c1 * oracle.G % oracle.P, mask * Y % oracle.P
        self.assertTrue(70 <= wins <= 130, wins)

    def test_the_same_attack_answers_0_after_the_encoding(self):
        for _ in range(3):
            game = oracle.create_game("subgroup-encoding")
            self.assertEqual(solution("subgroup-encoding")(game), 0)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, exercise, line in (
            ("solutions", "raw-message", r"raw-message: 2/2 wins"),
            ("starters", "raw-message", r"raw-message: [012]/2 wins"),
            ("solutions", "subgroup-encoding", r"subgroup-encoding: [012]/2 wins"),
            ("starters", "subgroup-encoding", r"subgroup-encoding: [012]/2 wins"),
        ):
            path = ROOT / folder / FILES[exercise]
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertRegex(done.stdout, line)
            answers = set(re.findall(r"your program answered (\d)", done.stdout))
            if (folder, exercise) != ("solutions", "raw-message"):
                self.assertEqual(answers, {"0"})


if __name__ == "__main__":
    unittest.main()
