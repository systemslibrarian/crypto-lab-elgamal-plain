"""The ElGamal Plain game: which of two known messages did the lab encrypt?

Every game makes a new key and two new messages, flips a fair coin (the hidden bit), and
encrypts m0 when the bit is 0 or m1 when it is 1. Your program sees every public number and
returns 0 or 1.

This file is a separate Python version of the game on the page. It uses only the Python
standard library.
"""

import secrets
from collections import namedtuple

EXERCISES = ("raw-message", "subgroup-encoding")
SETTINGS = {"raw-message": "B", "subgroup-encoding": "C"}
CHALLENGE_LIMIT = 1
NUMBER_BYTES = 256

# RFC 3526, section 3: the 2048-bit MODP Group (Group 14). Its generator is 2.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
Q = (P - 1) // 2
G = 2

Trial = namedtuple("Trial", "y c1 c2 m0 m1 bit")
Result = namedtuple("Result", "won title detail")


def is_square(number):
    """Euler's criterion: number ** Q is 1 modulo P for a square and P - 1 for a non-square."""
    return pow(number, Q, P) == 1


def encode(message):
    """The subgroup encoding: a message from 1 to Q becomes itself or P - message, whichever is a square."""
    if not 1 <= message <= Q:
        raise ValueError("this encoding takes messages from 1 to q")
    return message if is_square(message) else P - message


def decode(number):
    """Undo encode()."""
    return min(number, P - number)


def encrypt(message, y, k):
    """ElGamal with the nonce k: the ciphertext is (c1, c2)."""
    return pow(G, k, P), message * pow(y, k, P) % P


def decrypt(c1, c2, x):
    return c2 * pow(pow(c1, x, P), -1, P) % P


def draw_messages():
    """Two random messages from 1 to Q. Exactly one of them is a square modulo P."""
    m0 = 1 + secrets.randbelow(Q)
    m1 = 1 + secrets.randbelow(Q)
    while is_square(m1) == is_square(m0):
        m1 = 1 + secrets.randbelow(Q)
    return m0, m1


def draw_trial(exercise):
    """A new key, a new nonce, two new messages and a new hidden bit."""
    messages = draw_messages()
    if exercise == "subgroup-encoding":
        messages = tuple(encode(message) for message in messages)
    x = 1 + secrets.randbelow(Q - 1)
    k = 1 + secrets.randbelow(Q - 1)
    y = pow(G, x, P)
    bit = secrets.randbelow(2)
    c1, c2 = encrypt(messages[bit], y, k)
    return Trial(y, c1, c2, messages[0], messages[1], bit)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, trial=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._trial = trial or draw_trial(exercise)
        self._calls = 0

    def challenge(self, *arguments):
        """The setting and the seven public numbers. You may call this once per game."""
        self._calls += 1
        if self._calls > CHALLENGE_LIMIT:
            raise RuntimeError(
                f"Over budget: this game allows {CHALLENGE_LIMIT} oracle call, "
                f"and your program made call number {self._calls} (oracle.challenge)."
            )
        argument = arguments[0] if len(arguments) == 1 else list(arguments)
        if argument not in (None, [], ()):
            raise TypeError("Call oracle.challenge() with nothing between the parentheses.")
        trial = self._trial
        numbers = {"p": P, "g": G, "y": trial.y, "c1": trial.c1, "c2": trial.c2, "m0": trial.m0, "m1": trial.m1}
        return {
            "setting": SETTINGS[self._exercise],
            **{name: number.to_bytes(NUMBER_BYTES, "big") for name, number in numbers.items()},
        }

    def finish(self, answer):
        if answer is None:
            raise TypeError("adversary(oracle) finished without returning anything. End it with return 0 or return 1.")
        # As on the page, True counts as 1 and False counts as 0.
        if not isinstance(answer, int) or answer not in (0, 1):
            raise TypeError("adversary(oracle) must return the whole number 0 or 1: 0 for m0, 1 for m1.")
        guess, bit = int(answer), self._trial.bit
        truth = f"The hidden bit was {bit}: the lab encrypted m{bit}"
        if guess == bit:
            return Result(True, "Correct", f"{truth}, and your program answered {guess}.")
        return Result(False, "Wrong message", f"{truth}, but your program answered {guess}.")


def create_game(exercise):
    return Game(exercise)
