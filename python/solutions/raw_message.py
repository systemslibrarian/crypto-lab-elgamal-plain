def number(data: bytes) -> int:
    return int.from_bytes(data, "big")


def adversary(oracle) -> int:
    game = oracle.challenge()
    p, c2, m0 = number(game["p"]), number(game["c2"]), number(game["m0"])
    q = (p - 1) // 2

    def is_square(n: int) -> bool:
        # Euler's criterion: n ** q is 1 modulo p when n is a square,
        # and p - 1 when it is not.
        return pow(n, q, p) == 1

    # c2 is the message times the mask y ** k. The generator 2 is a square
    # modulo this p, so y and the mask are squares too. A square times a square
    # is a square, and a non-square times a square is a non-square.
    # So c2 is a square exactly when the message inside it is a square.
    # Only one of m0 and m1 is a square, so testing c2 and m0 is enough.
    return 0 if is_square(c2) == is_square(m0) else 1
