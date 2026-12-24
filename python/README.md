# ElGamal Plain Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-elgamal-plain/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/raw_message.py` and read it. It already turns every value into a Python integer.
2. Run it. It always answers 0, so it wins about half of the games.

   ```sh
   python3 run_game.py starters/raw_message.py
   ```

3. Change the program until it wins every game.
4. Put the same attack into `starters/subgroup_encoding.py`. Predict the result before you run it.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | What the lab encrypts | A correct attack wins |
| --- | --- | --- |
| `raw_message.py` | one of two messages, as it is | every game |
| `subgroup_encoding.py` | one of two messages, after the lab changed both into squares modulo p | about half of the games, because the attack learns nothing |

In both exercises your program calls `oracle.challenge()` once. The result is a dictionary with
`setting` and seven public numbers: `p`, `g`, `y`, `c1`, `c2`, `m0` and `m1`. Each number arrives as
256 bytes, most significant byte first. Return 0 if you think that `m0` was encrypted, or 1 for `m1`.

Every game makes a new key, a new random number k and two new messages. A number is a square modulo p
when it equals some number times itself, modulo p. In the first exercise, exactly one of the two
messages is a square. In the second exercise, the lab replaces each message m that is not a square by
p - m, which is a square. The lab flips a fair coin to choose the hidden bit. It encrypts `m0` when the
bit is 0, and `m1` when it is 1. You win a game when your answer equals the hidden bit.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: ElGamal, the subgroup encoding and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need them for these exercises.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a small teaching program. Real software should use a maintained and reviewed library.
