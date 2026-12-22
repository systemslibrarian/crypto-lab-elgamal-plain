/**
 * Challenge game: the lab encrypts one of two known messages, and the student's program
 * says which one.
 *
 * One game is one trial of `runIndCpaGame`, the same function that the exhibit "The Bit
 * ElGamal Leaks" runs. It creates the key, chooses the hidden bit, encrypts with the lab's
 * own ElGamal and checks that the ciphertext decrypts. Nothing here re-implements it. This
 * file only draws the two messages, hands out the public numbers and compares the answer
 * with the hidden bit.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { GROUP14 } from '../groups';
import { randomBigInt } from '../modular';
import { runIndCpaGame, type Setting, type Trial } from '../qrGame';
import { legendre } from '../residuosity';

/** How the two messages are turned into numbers before one of them is encrypted. */
export type MessageForm = 'raw-message' | 'subgroup-encoding';

/** RFC 3526 Group 14. In the toy group a program could simply try all 1018 private keys. */
export const CHALLENGE_GROUP = GROUP14;
/** `oracle.challenge()` may be called once per game. */
export const CHALLENGE_LIMIT = 1;
/** Every number is sent as this many bytes, most significant byte first. */
export const NUMBER_BYTES = 256;
/** The settings of the exhibit that the two exercises use. */
export const SETTINGS: Readonly<Record<MessageForm, Setting>> = {
  'raw-message': 'B',
  'subgroup-encoding': 'C',
};

const isSquare = (value: bigint): boolean => legendre(value, CHALLENGE_GROUP.p) === 1;

/** Two random messages from 1 to q. Exactly one of them is a square modulo p. */
export function drawMessages(): readonly [bigint, bigint] {
  const draw = (): bigint => randomBigInt(CHALLENGE_GROUP.q + 1n);
  const m0 = draw();
  let m1 = draw();
  while (isSquare(m1) === isSquare(m0)) m1 = draw();
  return [m0, m1];
}

/** A new key, a new nonce, two new messages and a new hidden bit. */
export async function drawTrial(form: MessageForm): Promise<Trial> {
  const [m0, m1] = drawMessages();
  const { rows } = await runIndCpaGame(SETTINGS[form], m0, m1, 1, { group: CHALLENGE_GROUP });
  const trial = rows[0]!;
  if (!trial.roundTrip) throw new Error('The lab could not decrypt its own ciphertext, so this game does not count.');
  return trial;
}

/** The number as exactly 256 bytes, most significant byte first. */
export function toBytes(value: bigint): Uint8Array {
  const text = value.toString(16).padStart(NUMBER_BYTES * 2, '0');
  return Uint8Array.from({ length: NUMBER_BYTES }, (_, index) => Number.parseInt(text.slice(index * 2, index * 2 + 2), 16));
}

export interface GuessEvaluation {
  readonly bit: 0 | 1;
  readonly guess: 0 | 1;
  /** The only win condition: the answer equals the hidden bit. */
  readonly won: boolean;
}

export function evaluateGuess(guess: 0 | 1, trial: Trial): GuessEvaluation {
  return { bit: trial.truth, guess, won: guess === trial.truth };
}

/** Say what happened in one plain sentence. */
export function explainGuess(result: GuessEvaluation): { readonly title: string; readonly detail: string } {
  const truth = `The hidden bit was ${result.bit}: the lab encrypted m${result.bit}`;
  return result.won
    ? { title: 'Correct', detail: `${truth}, and your program answered ${result.guess}.` }
    : { title: 'Wrong message', detail: `${truth}, but your program answered ${result.guess}.` };
}

function readBit(raw: unknown): 0 | 1 {
  if (raw === 0 || raw === 1) return raw;
  throw new Error('adversary(oracle) must return the whole number 0 or 1: 0 for m0, 1 for m1.');
}

export interface MessageBitOptions {
  /** A fixed trial for tests. Real games always draw a new one. */
  readonly trial?: Trial;
}

/** One fresh game for the browser Challenge. */
export async function createMessageBitChallenge(
  form: MessageForm,
  options: MessageBitOptions = {},
): Promise<StudentGame<0 | 1>> {
  const trial = options.trial ?? await drawTrial(form);
  const { p, g, y, c1, c2, m0, m1 } = trial;

  return createBudgetedGame<0 | 1>({
    budget: CHALLENGE_LIMIT,
    methods: {
      challenge: {
        counted: true,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.challenge() with nothing between the parentheses.');
          return {
            setting: SETTINGS[form],
            p: toBytes(p),
            g: toBytes(g),
            y: toBytes(y),
            c1: toBytes(c1),
            c2: toBytes(c2),
            m0: toBytes(m0),
            m1: toBytes(m1),
          };
        },
      },
    },
    parseResult: readBit,
    judge(answer: 0 | 1): KitJudgement {
      const result = evaluateGuess(answer, trial);
      return {
        won: result.won,
        ...explainGuess(result),
        distinguishing: { bit: result.bit, guess: result.guess },
        record: {
          exercise: form,
          setting: SETTINGS[form],
          hidden_bit: result.bit,
          answer: result.guess,
          m0_is_square: isSquare(m0),
          m1_is_square: isSquare(m1),
          c2_is_square: isSquare(c2),
          exhibit_attacker_answer: trial.guess,
        },
      };
    },
  });
}
