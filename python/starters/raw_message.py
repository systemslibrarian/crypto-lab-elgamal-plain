def number(data: bytes) -> int:
    """Turn the 256 bytes of one value into one large whole number."""
    return int.from_bytes(data, "big")


def adversary(oracle) -> int:
    game = oracle.challenge()
    p, g, y = number(game["p"]), number(game["g"]), number(game["y"])
    c1, c2 = number(game["c1"]), number(game["c2"])
    m0, m1 = number(game["m0"]), number(game["m1"])
    print("setting", game["setting"], "- p has", p.bit_length(), "bits, g =", g)

    # TODO: decide which message is inside the ciphertext (c1, c2).
    # Remember: c2 = (message * mask) % p, and the mask is y ** k for a secret k.
    # Which property of the message can you still see in c2?
    # Python calculates (a ** b) % p quickly with pow(a, b, p).
    # Return 0 for m0 or 1 for m1. For now this always answers 0.
    return 0
