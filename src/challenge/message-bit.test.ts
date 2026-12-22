import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { afterEach, describe, expect, it, vi } from 'vitest';

import fixtureText from '../../python/fixtures/message-bit.json?raw';
import { decrypt, encryptWithEphemeral } from '../elgamal';
import { GROUP14 } from '../groups';
import { legendreDistinguisher, runIndCpaGame, type Trial } from '../qrGame';
import { decodeFromSubgroup, encodeToSubgroup, legendre } from '../residuosity';
import {
  CHALLENGE_GROUP,
  CHALLENGE_LIMIT,
  NUMBER_BYTES,
  SETTINGS,
  createMessageBitChallenge,
  drawMessages,
  drawTrial,
  evaluateGuess,
  explainGuess,
  toBytes,
  type MessageForm,
} from './message-bit';

// The real function, only watched, so that one test can return a game that must be refused.
vi.mock('../qrGame', async (importOriginal) => {
  const real = await importOriginal<typeof import('../qrGame')>();
  return { ...real, runIndCpaGame: vi.fn(real.runIndCpaGame) };
});

interface FixtureGame {
  exercise: MessageForm;
  plain_messages: [number, number];
  hidden_bit: 0 | 1;
  m0: string;
  m1: string;
  c2: string;
  m0_is_square: boolean;
  m1_is_square: boolean;
  c2_is_square: boolean;
}

/** NIST key pairs. The other values were computed with OpenSSL and GNU bc. */
const fixture = JSON.parse(fixtureText) as Record<'p' | 'x' | 'y' | 'k' | 'c1' | 'mask', string> & { g: number; games: FixtureGame[] };

const hex = (value: string): bigint => BigInt(`0x${value}`);
const { p, q } = GROUP14;
const FORMS: readonly MessageForm[] = ['raw-message', 'subgroup-encoding'];
const LONG = 60_000;

/** The public numbers of one fixture game, as the lab's own trial. */
function fixtureTrial(row: FixtureGame): Trial {
  const numbers = {
    p, g: GROUP14.g, y: hex(fixture.y), c1: hex(fixture.c1), c2: hex(row.c2), m0: hex(row.m0), m1: hex(row.m1),
  };
  const guess = legendreDistinguisher(numbers);
  return {
    ...numbers, truth: row.hidden_bit, guess, correct: guess === row.hidden_bit, roundTrip: true,
    subgroupChecks: true, repeated: false, ly: 1, lc1: 1, lc2: row.c2_is_square ? 1 : -1,
  };
}

const find = (exercise: MessageForm, bit: 0 | 1): Trial =>
  fixtureTrial(fixture.games.find((row) => row.exercise === exercise && row.hidden_bit === bit)!);

type Sent = { setting: string } & Record<'p' | 'g' | 'y' | 'c1' | 'c2' | 'm0' | 'm1', Uint8Array>;
const ask = async (game: StudentGame<0 | 1>, argument: unknown = null): Promise<Sent> =>
  await game.oracles.challenge(argument as never) as unknown as Sent;
const toNumber = (bytes: Uint8Array): bigint => bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);

interface GameRecord {
  hidden_bit: number;
  answer: number;
  exhibit_attacker_answer: number;
  m0_is_square: boolean;
  m1_is_square: boolean;
  c2_is_square: boolean;
}

/** The attack from the worked solution, written with the lab's own square test. */
const attack = (sent: Sent): 0 | 1 =>
  legendre(toNumber(sent.c2), p) === legendre(toNumber(sent.m0), p) ? 0 : 1;

afterEach(() => { vi.restoreAllMocks(); });

describe('Message bit Challenge', () => {
  it('pins the group, the settings, the one call and the eight values that it returns', async () => {
    expect(CHALLENGE_GROUP).toBe(GROUP14);
    expect(CHALLENGE_LIMIT).toBe(1);
    expect(NUMBER_BYTES).toBe(256);
    expect(SETTINGS).toEqual({ 'raw-message': 'B', 'subgroup-encoding': 'C' });
    for (const form of FORMS) {
      const trial = find(form, 1);
      const sent = await ask(await createMessageBitChallenge(form, { trial }));
      expect(Object.keys(sent).sort()).toEqual(['c1', 'c2', 'g', 'm0', 'm1', 'p', 'setting', 'y']);
      expect(sent.setting).toBe(SETTINGS[form]);
      for (const name of ['p', 'g', 'y', 'c1', 'c2', 'm0', 'm1'] as const) {
        expect(sent[name], name).toHaveLength(256);
        expect(toNumber(sent[name]), name).toBe(trial[name]);
      }
    }
    expect([...toBytes(258n).slice(-3)]).toEqual([0, 1, 2]);
  });

  it('agrees with the NIST key pairs and with the values from OpenSSL and bc', () => {
    expect(hex(fixture.p)).toBe(p);
    expect(BigInt(fixture.g)).toBe(GROUP14.g);
    expect(fixture.games).toHaveLength(8);
    for (const row of fixture.games) {
      const plain = row.plain_messages.map(BigInt);
      const sent = [hex(row.m0), hex(row.m1)];
      expect(row.exercise === 'raw-message' ? plain : plain.map((m) => encodeToSubgroup(m, p))).toEqual(sent);
      const { c1, c2, group } = encryptWithEphemeral(sent[row.hidden_bit]!, hex(fixture.y), GROUP14, hex(fixture.k));
      expect(c1).toBe(hex(fixture.c1));
      expect(c2).toBe(hex(row.c2));
      expect(decrypt({ c1, c2, group }, hex(fixture.x), GROUP14)).toBe(sent[row.hidden_bit]);
      expect([sent[0]!, sent[1]!, c2].map((value) => legendre(value, p) === 1))
        .toEqual([row.m0_is_square, row.m1_is_square, row.c2_is_square]);
    }
  }, LONG);

  it('counts an answer as a win exactly when it equals the hidden bit', async () => {
    for (const form of FORMS) {
      for (const bit of [0, 1] as const) {
        const trial = find(form, bit);
        for (const guess of [0, 1] as const) {
          expect(evaluateGuess(guess, trial)).toEqual({ bit, guess, won: guess === bit });
          const outcome = await (await createMessageBitChallenge(form, { trial })).finish(guess);
          expect(outcome).toMatchObject({ won: guess === bit, distinguishing: { bit, guess } });
          expect(outcome.title).toBe(guess === bit ? 'Correct' : 'Wrong message');
          expect(outcome.detail).toContain(`The hidden bit was ${bit}: the lab encrypted m${bit}`);
          expect(outcome.detail).toContain(`your program answered ${guess}`);
        }
      }
    }
    expect(explainGuess({ bit: 1, guess: 1, won: true }).title).toBe('Correct');
  }, LONG);

  it('draws two messages from 1 to q, exactly one of them a square, in either order', () => {
    const squareFirst = new Set<boolean>();
    for (let round = 0; round < 40 && (round < 10 || squareFirst.size < 2); round += 1) {
      const [m0, m1] = drawMessages();
      for (const message of [m0, m1]) {
        expect(message >= 1n && message <= q).toBe(true);
      }
      expect(legendre(m0, p) * legendre(m1, p)).toBe(-1);
      squareFirst.add(legendre(m0, p) === 1);
    }
    // One order in all 40 rounds has a chance of 2 to the power -39.
    expect(squareFirst.size).toBe(2);
  }, LONG);

  it('makes a new key, a new nonce and new messages for every game', async () => {
    for (const form of FORMS) {
      const [first, second] = [await drawTrial(form), await drawTrial(form)];
      for (const name of ['y', 'c1', 'c2', 'm0', 'm1'] as const) {
        expect(first[name], name).not.toBe(second[name]);
      }
      for (const trial of [first, second]) {
        expect([trial.p, trial.g, trial.roundTrip]).toEqual([p, GROUP14.g, true]);
        const squares = [trial.m0, trial.m1].filter((message) => legendre(message, p) === 1).length;
        expect(squares).toBe(form === 'raw-message' ? 1 : 2);
        if (form === 'subgroup-encoding') {
          expect(decodeFromSubgroup(trial.m0, p) <= q).toBe(true);
        }
      }
      // The same is true for two games as the page makes them.
      const games = [await createMessageBitChallenge(form), await createMessageBitChallenge(form)];
      const [one, two] = [await ask(games[0]!), await ask(games[1]!)];
      for (const name of ['y', 'c1', 'c2', 'm0', 'm1'] as const) {
        expect(toNumber(one[name]), `${form} ${name}`).not.toBe(toNumber(two[name]));
      }
    }
  }, LONG);

  it('refuses a game when the lab cannot decrypt its own ciphertext', async () => {
    for (const form of FORMS) {
      const rows = [{ ...find(form, 0), roundTrip: false }];
      vi.mocked(runIndCpaGame).mockResolvedValueOnce({ rows } as unknown as Awaited<ReturnType<typeof runIndCpaGame>>);
      await expect(createMessageBitChallenge(form)).rejects.toThrow(/could not decrypt its own ciphertext/);
      // One trial of the exhibit's own game, in the right setting and group.
      expect(runIndCpaGame).toHaveBeenLastCalledWith(
        SETTINGS[form], expect.any(BigInt), expect.any(BigInt), 1, { group: GROUP14 },
      );
    }
  }, LONG);

  it('takes the hidden bit from one random byte of the browser', async () => {
    const real = crypto.getRandomValues.bind(crypto);
    for (const byte of [0, 1, 254, 255]) {
      vi.spyOn(crypto, 'getRandomValues').mockImplementation(((array: Uint8Array<ArrayBuffer>) =>
        array.length === 1 ? array.fill(byte) : real(array)) as typeof real);
      for (const form of FORMS) {
        expect((await drawTrial(form)).truth, `${form} ${byte}`).toBe(byte & 1);
      }
      vi.restoreAllMocks();
    }
  }, LONG);

  it('is always won on raw messages, and the same attack always answers 0 after the encoding', async () => {
    for (let round = 0; round < 6; round += 1) {
      const raw = await createMessageBitChallenge('raw-message');
      const won = await raw.finish(raw.parseResult(attack(await ask(raw))));
      expect(won).toMatchObject({ won: true, title: 'Correct' });
      const record = won.record as unknown as GameRecord;
      expect(record).toMatchObject({ exercise: 'raw-message', setting: 'B' });
      expect(record.m0_is_square).not.toBe(record.m1_is_square);
      expect(record.answer).toBe(record.hidden_bit);
      expect(record.exhibit_attacker_answer).toBe(record.hidden_bit);
      expect(record.c2_is_square).toBe(record.hidden_bit === 0 ? record.m0_is_square : record.m1_is_square);

      const encoded = await createMessageBitChallenge('subgroup-encoding');
      const answer = attack(await ask(encoded));
      expect(answer).toBe(0);
      const outcome = await encoded.finish(answer);
      expect(outcome.won).toBe((outcome.record as unknown as GameRecord).hidden_bit === 0);
      expect(outcome.record).toMatchObject({
        exercise: 'subgroup-encoding', setting: 'C',
        m0_is_square: true, m1_is_square: true, c2_is_square: true, exhibit_attacker_answer: 0,
      });
    }
  }, LONG);

  it('stops the game on another answer, an argument to challenge() or a second call', async () => {
    const trial = find('raw-message', 0);
    const game = await createMessageBitChallenge('raw-message', { trial });
    for (const wrong of [2, -1, 0.5, '0', '1', null, undefined, true, [0], new Uint8Array(1)]) {
      expect(() => game.parseResult(wrong), String(wrong)).toThrow(/must return the whole number 0 or 1/);
    }
    expect([game.parseResult(0), game.parseResult(1)]).toEqual([0, 1]);
    for (const wrong of [1, 'm0', [1], {}, new Uint8Array(1)]) {
      const other = await createMessageBitChallenge('raw-message', { trial });
      await expect(ask(other, wrong), String(wrong)).rejects.toThrow(/oracle\.challenge\(\) with nothing between/);
    }
    expect((await ask(await createMessageBitChallenge('raw-message', { trial }), [])).setting).toBe('B');
    await ask(game);
    await expect(ask(game)).rejects.toThrow(/allows 1 oracle call/);
  });
});
