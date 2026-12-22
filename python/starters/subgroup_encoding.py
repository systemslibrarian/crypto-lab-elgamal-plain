def number(data: bytes) -> int:
    """Turn the 256 bytes of one value into one large whole number."""
    return int.from_bytes(data, "big")


def adversary(oracle) -> int:
    game = oracle.challenge()
    p, g, y = number(game["p"]), number(game["g"]), number(game["y"])
    c1, c2 = number(game["c1"]), number(game["c2"])
    m0, m1 = number(game["m0"]), number(game["m1"])
    print("setting", game["setting"], "- p has", p.bit_length(), "bits, g =", g)

    # TODO: run the attack from the first exercise here, without changing it.
    # First predict how often it wins now. m0 and m1 are the encoded messages.
    # Return 0 for m0 or 1 for m1. For now this always answers 0.
    return 0
