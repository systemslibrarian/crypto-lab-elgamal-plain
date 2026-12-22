/**
 * The words and settings of the Challenge panel. The panel itself is a shared component.
 * The game and its rules are in challenge/message-bit.ts.
 */

import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import rawMessageSolution from '../python/solutions/raw_message.py?raw';
import subgroupEncodingSolution from '../python/solutions/subgroup_encoding.py?raw';
import rawMessageStarter from '../python/starters/raw_message.py?raw';
import subgroupEncodingStarter from '../python/starters/subgroup_encoding.py?raw';
import { NUMBER_BYTES, createMessageBitChallenge } from './challenge/message-bit';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return 0; }';

const API_HINT =
  `def adversary(oracle) -> int. Call oracle.challenge() with nothing between the parentheses. It returns a dictionary with "setting" (the text "B" or "C") and seven numbers: "p", "g", "y", "c1", "c2", "m0" and "m1". Each number arrives as ${NUMBER_BYTES} bytes, most significant byte first. The function number() in the starter turns each one into a Python integer.`;

const INPUT_HINT = 'Return the whole number 0 if you think that m0 was encrypted, or 1 for m1.';

const EXPLANATION =
  'Success is the share of games in which your answer equals the hidden bit. The hidden bit is a fair coin, so a program that only guesses wins about half of the games. The signed advantage is 2 × success − 1. It is 1 for a program that is always right, about 0 for a program that only guesses, and −1 for a program that is always wrong. The result describes your program against this lab’s ElGamal. It does not prove that a setting is secure.';

const BUDGET = 'You may call oracle.challenge() once per game, and you give one answer per game.';

export const rawMessage: StudentExercise<0 | 1> = {
  id: 'elgamal-raw-message',
  label: 'Raw messages: which one was encrypted?',
  description:
    'This is setting B of the exhibit “Attack: The Bit ElGamal Leaks”. The group, the key and the random k are chosen correctly, but the message is encrypted as it is, without any encoding.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'distinguishing', explanation: EXPLANATION },
  card: {
    construction:
      'This is the encryption from the exhibit “How ElGamal Works”, in the 2048-bit group: c1 = g^k mod p and c2 = m · y^k mod p. The factor y^k is the mask that hides the message. The group is this large so that no program can try every key.',
    game:
      'The lab picks two messages at random. Exactly one of them is a square modulo p, which means that it equals some number times itself, modulo p. The other one is a non-square. Then the lab encrypts one of the two and gives you both messages, the public key and the ciphertext.',
    budget: BUDGET,
    predict:
      'Before you run anything, predict how often a program can be right when it sees only public numbers. Is it half of the games, or more?',
    links: [
      { href: 'https://doi.org/10.17487/RFC3526', label: 'RFC 3526, section 3: the prime p and the generator 2 of this group' },
      { href: 'https://doi.org/10.1109/TIT.1985.1057074', label: 'T. ElGamal (1985): the original encryption scheme' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: rawMessageStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: rawMessageSolution,
    title: 'Test whether c2 is a square',
    prediction: 'Every fresh game is won: 100% success, signed advantage 1.',
    explanation:
      'Euler’s criterion tests for a square with one power: n^q mod p is 1 for a square and p − 1 for a non-square, where q = (p − 1) / 2. The exhibit shows the same test as the Legendre symbol: 1 for a square and −1 for a non-square. The generator 2 is a square modulo this p (you can check this with the same test), so the public key and the mask are squares too. Multiplying by a square keeps a square a square, and it keeps a non-square a non-square. So c2 has the same property as the message inside it. Only one of the two messages is a square, so this one property tells you which message it is. A new random k in every game does not hide this property. The attack finds neither the key nor k. The next exercise shows what the subgroup encoding changes.',
  },
  createGame: () => createMessageBitChallenge('raw-message'),
};

export const subgroupEncoding: StudentExercise<0 | 1> = {
  id: 'elgamal-subgroup-encoding',
  label: 'Subgroup encoding: run the same attack again',
  description:
    'This is setting C of the exhibit “Attack: The Bit ElGamal Leaks”. The lab first changes each message into a square. It keeps m when m is a square, and it uses p − m when m is a non-square. Then it encrypts one of the two encoded messages in the same way as before.',
  inputHint: `${INPUT_HINT} Use the program from the first exercise without changes. Your code stays in the editor when you choose another exercise.`,
  apiHint: API_HINT,
  metric: { kind: 'distinguishing', explanation: EXPLANATION },
  card: {
    construction:
      'The group and the encryption are the same as in the first exercise, and every game still has a new key. Only the messages are different: m0 and m1 are now the encoded messages. The squares modulo p form a subgroup: when you multiply two squares, you get a square again. The receiver can undo the encoding. The original message is always the smaller of m and p − m, because the lab picks only messages from 1 to (p − 1) / 2.',
    game:
      'The lab picks the two messages in the same way as before and then encodes both. It encrypts one of the two encoded messages and gives you both of them, the public key and the ciphertext.',
    budget: BUDGET,
    predict:
      'Before you run anything, predict the success rate of your program from the first exercise. Which answers will its tests give now?',
    links: [
      { href: 'https://doi.org/10.17487/RFC3526', label: 'RFC 3526, section 3: the prime p and the generator 2 of this group' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: subgroupEncodingStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: subgroupEncodingSolution,
    title: 'The same test learns nothing',
    prediction: 'Half of the games are won: 50% success, signed advantage 0. One run of 20 games usually shows between 5 and 15 wins.',
    explanation:
      'Now m0, m1 and the mask are all squares, so c2 is a square in every game. The test gives the same result for both messages. This program then always answers 0, and that is right only when the hidden bit is 0. This shows that one attack fails. It does not prove that the setting is secure. Besides a new random k for every message, the security argument for ElGamal needs two things: every message must lie in the same subgroup as the mask, and an attacker who sees the public key and c1 must not be able to tell the mask from a random member of that subgroup. The encoding gives the first one. The second one is an assumption, called Decision Diffie–Hellman (DDH). The encoding also does not stop an attacker from changing a ciphertext, as the exhibit “Attack: Ciphertext Malleability” shows.',
  },
  createGame: () => createMessageBitChallenge('subgroup-encoding'),
};

export function mountElGamalChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [rawMessage, subgroupEncoding],
    kind: 'Distinguish',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Tell which of two known messages is inside an ElGamal ciphertext, without the private key.',
    intro:
      'In the exhibit “Attack: The Bit ElGamal Leaks”, a built-in attacker guessed which message was encrypted. Now you write this attacker in Python and measure how often it is right. Your program sees only public numbers: the public key, the ciphertext and the two possible messages. In the second exercise, you run the same program again after the lab has changed how messages are written as numbers.',
    rules:
      'Every game makes a new key, a new random k and two new messages. The lab flips a fair coin to choose the hidden bit. It encrypts m0 when the bit is 0, and m1 when the bit is 1. You win a game when your answer equals the hidden bit. A Python exception, a second call to the oracle, an answer other than 0 or 1, or a timeout stops the run as an error. An error is never counted as a win or a loss.',
    worlds: [
      { label: 'HIDDEN BIT 0', title: 'm0 was encrypted', description: 'The right answer is 0.' },
      { label: 'HIDDEN BIT 1', title: 'm1 was encrypted', description: 'The right answer is 1.' },
    ],
    worldsLabel: 'The two possible cases in every game',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and new messages. Your Python runs inside this page, separate from the lab’s own code, so it cannot read the hidden bit. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows the public numbers that your program received, each written as hexadecimal text, and which message was encrypted. The private key and k are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter without changing it. It always answers 0. Compare its wins with the number of games in which the hidden bit was 0, and explain what you see.',
        'Write down your prediction for the first exercise. Then write the attack and measure it.',
        'Swap 0 and 1 in the last line of your program. Predict the success rate and the signed advantage, then measure them.',
        'Predict what the unchanged attack does in the second exercise. Run it, and explain the result with the words square and non-square.',
        'Suppose that the lab picked both raw messages at random, without the rule that exactly one is a square. About half of all numbers are squares. Calculate the success rate of the attack in that case.',
      ],
      handIn: 'Hand in your program, the results of both exercises (use the button “Export experiment JSON” after each run) and your answers to the last two steps.',
    },
    defaultTrials: 20,
    maxTrials: 50,
    pythonKit: { href: 'elgamal-plain-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'elgamal-plain-challenge.json',
  });
}
