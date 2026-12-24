# crypto-lab-elgamal-plain

## What It Is

This project is an educational, no-backend lab for plain ElGamal encryption, implementing Taher ElGamal's 1985 scheme over RFC 3526 Group 14 (2048-bit) and a toy 11-bit group for transparent arithmetic:

- Opens with a **guided walkthrough** that steps through one full encrypt/decrypt with live values
- Uses BigInt for all modular arithmetic
- Uses square-and-multiply modular exponentiation
- Uses `crypto.getRandomValues` for all randomness
- Demonstrates natural non-determinism (fresh ephemeral `k`)
- Visualizes the discrete-log hardness with an interactive `g^x mod p` scatter plot
- Demonstrates multiplicative homomorphism
- Demonstrates ciphertext re-randomization for mix-net style unlinkability
- Implements the **ElGamal signature scheme** (sign / verify) over a primitive-root group
- Includes an interactive **Security Lab** that lets you break the scheme yourself
- Includes a side-by-side ElGamal vs RSA exhibit
- Explores Cramer–Shoup's validity check with a toy consistent-key histogram and rejection ledger
- Ends with a **Challenge**: students write a Python program that tells which of two messages was encrypted, and measure how often it is right

The app includes two parameter sets:

- TOY group (`p = 2039`) for visible math in the UI
- RFC 3526 Group 14 for realistic large-prime behavior

## When to Use It

Use this project when you want to:

- Understand why ElGamal is the direct ancestor of DSA and, structurally, ECDSA
- Learn discrete-log public-key encryption by stepping through concrete arithmetic
- See core homomorphic behavior: multiply ciphertexts, decrypt a product
- Understand how re-randomization supports mix-nets and private e-voting
- Build intuition for threshold ElGamal and related distributed decryption systems

Do not use this for bulk file encryption. Plain ElGamal ciphertexts are large and malleable; production systems use hybrid authenticated encryption.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-elgamal-plain](https://systemslibrarian.github.io/crypto-lab-elgamal-plain/)**

The demo opens with a guided encrypt/decrypt walkthrough showing live values, plots the discrete-log hardness as a `g^x mod p` scatter, and demonstrates multiplicative homomorphism and ciphertext re-randomization. A Security Lab lets you trigger the failure modes yourself — discrete-log key recovery on the toy group, ephemeral-key reuse, ciphertext malleability, and signature nonce reuse — and an authenticated ElGamal exhibit shows the fix. You can switch between the toy group (`p = 2039`) and RFC 3526 Group 14.

## Challenge: Tell Which Message Was Encrypted

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-elgamal-plain/#challenge) lets
students write and run Python in the page. It has two exercises at intermediate level. Both use the
2048-bit group (RFC 3526 Group 14), and you can run the same program in both.

| Exercise | How the messages are written | Predicted result of the worked attack |
| --- | --- | --- |
| Raw messages | as they are (setting B of the exhibit "Attack: The Bit ElGamal Leaks") | wins every game, signed advantage 1 |
| Subgroup encoding | m stays m when it is a square and becomes p − m when it is not (setting C) | wins half of the games, signed advantage 0 |

Every game makes a new key, a new random `k` and two new messages. Exactly one of the two original
messages is a square modulo p. The lab flips a fair coin to choose the hidden bit. It encrypts `m0`
when the bit is 0, and `m1` when it is 1. The program calls `oracle.challenge()` once and receives the
public numbers `p`, `g`, `y`, `c1`, `c2`, `m0` and `m1`. It must return 0 or 1.

**Win rule.** A game is won when the answer equals the hidden bit. A program that only guesses wins
half of the games. The signed advantage is 2 × success − 1. A Python exception, a second call,
an answer other than 0 or 1, or a timeout stops the run as an error. An error is never counted as a
win or a loss.

The second result shows that the encoding stops this one attack. It does not prove that the
encrypted message is secret: that also needs the Decision Diffie–Hellman assumption. The ciphertext
can still be changed by an attacker, as the exhibit "Attack: Ciphertext Malleability" shows.

The game runs the same function as the exhibit, `runIndCpaGame` in `src/qrGame.ts`. The rules of the
Challenge are in `src/challenge/message-bit.ts`. Python runs in the browser with Pyodide, which is
served from this site. The page loads it when you run a program for the first time.

**Python kit.** The panel links to `elgamal-plain-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- Plain ElGamal is malleable. An attacker can transform ciphertexts algebraically into related plaintexts. (Exhibit 6)
- Reusing ephemeral `k` is catastrophic: it leaks a message in encryption (Exhibit 5) and the entire private key in signatures (Exhibit 9).
- Weak message encodings can leak structure (`m=0`, `m=1`, or low-entropy domains).
- The toy group is intentionally insecure and brute-force breakable. (Exhibit 4)
- Post-quantum note: Shor's algorithm threatens ElGamal over finite fields on a sufficiently capable quantum computer. Fault tolerance helps control errors. Q-Day for ElGamal would also require enough capacity and speed to compromise deployed keys in practice.

## Real-World Usage

Taher ElGamal's 1985 paper, _A Public Key Cryptosystem and a Signature Scheme Based on Discrete Logarithms_, introduced a practical DLP-based public-key design that strongly influenced modern cryptography.

- DSA standardized ElGamal's signature lineage
- Threshold ElGamal is used in distributed decryption and voting pipelines
- Exponential ElGamal appears in privacy-preserving vote tally systems
- Cramer–Shoup: ElGamal-family, IND-CCA2 in the standard model, and not homomorphic
- RFC 3526 Group 14 is widely deployed in historical DH deployments (IPsec, SSH, TLS 1.2 finite-field DH)

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-elgamal-plain
cd crypto-lab-elgamal-plain
npm install
npm run dev
```

## Development & Tests

```bash
npm install
npm run dev     # local dev server
npm run build   # type-check (tsc) + production build
npm test        # Python kit tests, then the Vitest suite (run once)
npm run test:watch
npm run test:e2e  # Playwright: a11y scan, functional claims and the Challenge, against the built page
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

A committed Vitest suite proves the correctness of every primitive and every attack, so the
educational claims are permanent and regression-checked, not ad hoc:

- `modular.test.ts` — modexp, extended GCD, modular inverse, rejection-sampled randomness, primality
- `elgamal.test.ts` — encrypt/decrypt round-trips, non-determinism, homomorphism, re-randomization, text codec
- `attacks.test.ts` — baby-step/giant-step key recovery, and the feasibility guard refusing the 2048-bit group
- `authenticated.test.ts` — authenticated round-trip plus rejection of malleability and forged tags
- `cramerShoup.test.ts` — CS round-trips, subgroup rejection, exact toy-key counts, query leakage, and the toy collision boundary
- `signatures.test.ts` — sign/verify, forgery rejection, the congruence solver, and full key recovery from a reused nonce
- `challenge/message-bit.test.ts` — the rules of the Challenge: 9 tests, with key pairs published by NIST

A Playwright suite then drives the built page in Chromium, so the exhibits are checked as rendered,
not just as modules:

- `e2e/a11y.spec.ts` — axe-core WCAG 2.1 A/AA scan in both themes
- `e2e/claims.spec.ts` — every headline verdict on screen, re-derived from the numbers the page
  itself printed: the walkthrough's ten-step encrypt/decrypt chain, `y = g^x mod p` for the generated
  keypair, the homomorphic product and re-randomized ciphertexts, the mix-net's preserved ballots,
  the baby-step/giant-step recovery together with its own step counter, each attack's recovered
  secret, the authenticated-ElGamal rejection, the signing congruence, and every failure path's
  error message
- `e2e/challenge.spec.ts` — runs real Python in the page and checks the panel, both exercises and the errors

The Python kit has 18 tests of its own (`npm run test:python`). The page and the kit are two separate
versions of the same game, and both must agree with `python/fixtures/message-bit.json`. That file was
made with OpenSSL and GNU `bc`, not with this lab's code.

`npm run test:challenge-mutations` puts 33 deliberate mistakes into the rules of the Challenge, one at a
time. Each one changes the production build and makes a named test fail. The measured hashes are in
`mutation-evidence-challenge.json`.

CI runs both suites on every pull request (`.github/workflows/ci.yml`) and gates the GitHub Pages
deploy on a green run (`.github/workflows/deploy.yml`).

## Security Lab

- **The bit ElGamal leaks (after Exhibit 6):** an unnumbered QR card contrasts deliberately broken full-group ElGamal, the existing subgroup encryption of raw integers, and an explicit quadratic-residue message encoding. Its public-only adversary reveals a message bit in the first two settings; the third defeats this particular adversary. Real round-trips and public-key/c₁ checks do not by themselves establish message secrecy. The original encryption and validation modules are unchanged.

The app does not just describe the failure modes — it lets you trigger them and watch the math:

- **Cracking the key (Exhibit 4):** recovers a toy private key from its public key with a
  baby-step/giant-step discrete-log solver (`src/attacks.ts`). The same routine is hard-guarded
  against the 2048-bit group, encoding the security argument as code.
- **Ephemeral-key reuse (Exhibit 5):** encrypts two messages under one reused `k`; the shared `c1`
  lets an attacker who knows one plaintext recover the other with a single modular division — no
  private key involved.
- **Ciphertext malleability (Exhibit 6):** an attacker multiplies `c2` by a factor `t` with no key
  and no knowledge of the plaintext, and the owner's decryption silently becomes `m·t`, showing why
  plain ElGamal is not CCA-secure.
- **Authenticated ElGamal — the fix (Exhibit 7):** a DHIES/ECIES-style construction
  (`src/authenticated.ts`) derives an HMAC-SHA-256 key from the Diffie-Hellman shared secret and tags
  the ciphertext. The exact Exhibit 6 attack is now detected and decryption is refused — at the cost of
  the homomorphism. Systems that need rerandomization or homomorphic tallying (mix-nets, e-voting) keep
  plain ElGamal and add zero-knowledge proofs of correct encryption and shuffling instead. Cramer–Shoup
  gives up the same properties.
- **Cramer–Shoup (after Exhibit 7):** a five-chapter walkthrough compares a valid ciphertext's publicly
  determined check value with the exactly uniform values of a malformed query across all toy keys
  consistent with the public key. Its rejection ledger shows the remaining keys at a glance, with every
  calculation available for inspection. The toy collision search exposes the limit of a 1019-value hash
  range; Group 14 is used for the round trip only.
- **Signature nonce reuse — total key recovery (Exhibit 9):** signing two messages with the same `k`
  (`src/signatures.ts`) makes the signatures share `r`; solving the resulting linear congruences recovers
  the signer's entire private key. This is the real Sony PS3 ECDSA break, and a far worse outcome than the
  single-message leak from encryption-side reuse (Exhibit 5).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original ElGamal construction.** T. Elgamal. A public key cryptosystem and a signature scheme based on discrete logarithms. IEEE Transactions on Information Theory, 1985, pp. 469-472. [doi:10.1109/TIT.1985.1057074](https://doi.org/10.1109/TIT.1985.1057074). The original journal publication of the encryption and signature constructions.
- **Discrete logarithms in deployed groups.** D. Adrian, K. Bhargavan, Z. Durumeric, P. Gaudry, M. Green, J. A. Halderman, N. Heninger, D. Springall, E. Thomé, L. Valenta, B. VanderSloot, E. Wustrow, S. Zanella-Béguelin, P. Zimmermann. Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice. ACM Conference on Computer and Communications Security (CCS), 2015, pp. 5-17. [doi:10.1145/2810103.2813707](https://doi.org/10.1145/2810103.2813707). Uses the number field sieve, not the generic baby-step/giant-step search of the exhibit “Attack: Cracking the Key”, to compute discrete logarithms in a fixed 512-bit Diffie-Hellman group in about a minute after a week of precomputation, and estimates that 1024-bit groups are within reach of a nation state.
- **Attack on unencoded ElGamal and RSA messages.** D. Boneh, A. Joux, P. Q. Nguyen. Why Textbook ElGamal and RSA Encryption Are Insecure. Advances in Cryptology – ASIACRYPT 2000, 2000, pp. 30-43. [doi:10.1007/3-540-44448-3_3](https://doi.org/10.1007/3-540-44448-3_3). Shows that plain ElGamal and RSA encryption are insecure without preprocessing of the message: a short secret key, such as a key for a symmetric cipher, can often be recovered from the ciphertext with a meet-in-the-middle attack; like the Challenge, it attacks messages that are encrypted as they are.
- **Decision Diffie-Hellman survey.** D. Boneh. The Decision Diffie-Hellman Problem. Algorithmic Number Theory – ANTS III, LNCS 1423, 1998, pp. 48-63. [doi:10.1007/bfb0054851](https://doi.org/10.1007/bfb0054851). A survey of the Decision Diffie-Hellman problem, the assumption that the security of properly encoded ElGamal relies on; the exhibit “Attack: The Bit ElGamal Leaks” takes the Legendre-symbol leak that the Challenge exploits from section 1.1 of this paper.
- **Cross-configuration attacks on ElGamal in OpenPGP.** L. De Feo, B. Poettering, A. Sorniotti. On the (In)Security of ElGamal in OpenPGP. ACM Conference on Computer and Communications Security (CCS), 2021, pp. 2066-2080. [doi:10.1145/3460120.3485257](https://doi.org/10.1145/3460120.3485257). Shows that OpenPGP libraries each implement a slightly different flavour of the ElGamal encryption this lab builds, and that cross-configuration attacks between them recover plaintexts and even secret keys.
- **Analysis of DHIES.** M. Abdalla, M. Bellare, P. Rogaway. The Oracle Diffie-Hellman Assumptions and an Analysis of DHIES. Topics in Cryptology – CT-RSA 2001, LNCS 2020, 2001, pp. 143-158. [doi:10.1007/3-540-45353-9_12](https://doi.org/10.1007/3-540-45353-9_12). Defines the Oracle Diffie-Hellman assumptions and analyzes DHIES, the Diffie-Hellman encryption scheme with a MAC that the exhibit “Defense: Authenticated ElGamal” follows to reject the mauled ciphertext.
- **Original Cramer–Shoup paper.** R. Cramer, V. Shoup. A Practical Public Key Cryptosystem Provably Secure against Adaptive Chosen Ciphertext Attack. Advances in Cryptology – CRYPTO '98, LNCS 1462, 1998, pp. 13-25. [doi:10.1007/bfb0055717](https://doi.org/10.1007/bfb0055717). Introduces the Cramer–Shoup cryptosystem and proves it secure against adaptive chosen-ciphertext attack; the Cramer–Shoup exhibit walks through its validity check.
- **Published group parameters.** T. Kivinen, M. Kojo. More Modular Exponential (MODP) Diffie-Hellman groups for Internet Key Exchange (IKE). RFC 3526, 2003. [doi:10.17487/RFC3526](https://doi.org/10.17487/RFC3526). The RFC defining Group 14, separately from the lab’s small arithmetic example.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)
- [Paillier Gate](https://systemslibrarian.github.io/crypto-lab-paillier-gate/)
- [Threshold Decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)
- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`: `npm run reading:write` writes them into this README, and the page renders them from the same files in `src/further-reading.ts`. The build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
