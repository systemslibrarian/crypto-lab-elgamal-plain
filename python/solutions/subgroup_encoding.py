def number(data: bytes) -> int:
    return int.from_bytes(data, "big")


def adversary(oracle) -> int:
    game = oracle.challenge()
    p, c2, m0 = number(game["p"]), number(game["c2"]), number(game["m0"])
    q = (p - 1) // 2

    def is_square(n: int) -> bool:
        return pow(n, q, p) == 1

    # This is the same attack as in the first exercise. The encoding has made
    # both messages squares, so c2 is a square in every game. The two tests
    # below are always True, the answer is always 0, and it is right only when
    # the hidden bit happens to be 0: in half of the games.
    return 0 if is_square(c2) == is_square(m0) else 1
