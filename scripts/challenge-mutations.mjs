/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/message-bit.ts';
export const testFile = 'src/challenge/message-bit.test.ts';

const contract = 'pins the group, the settings, the one call and the eight values that it returns';
const judged = 'counts an answer as a win exactly when it equals the hidden bit';
const messages = 'draws two messages from 1 to q, exactly one of them a square, in either order';
const newGame = 'makes a new key, a new nonce and new messages for every game';
const decrypts = 'refuses a game when the lab cannot decrypt its own ciphertext';
const fairBit = 'takes the hidden bit from one random byte of the browser';
const attacked = 'is always won on raw messages, and the same attack always answers 0 after the encoding';
const errors = 'stops the game on another answer, an argument to challenge() or a second call';

export const mutations = [
  // The win condition.
  { name: 'the opposite answer wins', owner: judged,
    before: 'won: guess === trial.truth };',
    after: 'won: guess !== trial.truth };' },
  { name: 'every answer wins', owner: judged,
    before: 'won: guess === trial.truth };',
    after: 'won: true };' },
  { name: 'the answer 1 always wins', owner: judged,
    before: 'won: guess === trial.truth };',
    after: 'won: guess === 1 };' },
  { name: 'the answer of the built-in attacker decides', owner: judged,
    before: 'won: guess === trial.truth };',
    after: 'won: trial.correct };' },
  { name: 'the reported hidden bit is the answer', owner: judged,
    before: 'return { bit: trial.truth, guess,',
    after: 'return { bit: guess, guess,' },
  { name: 'the advantage is measured with the wrong bit', owner: judged,
    before: 'distinguishing: { bit: result.bit, guess: result.guess },',
    after: 'distinguishing: { bit: result.guess, guess: result.guess },' },

  { name: 'the message to the student names the wrong hidden bit', owner: judged,
    before: 'const truth = `The hidden bit was ${result.bit}: the lab encrypted m${result.bit}`;',
    after: 'const truth = `The hidden bit was ${1 - result.bit}: the lab encrypted m${1 - result.bit}`;' },
  { name: 'a lost game is called correct', owner: judged,
    before: "title: 'Wrong message',",
    after: "title: 'Correct'," },

  // The messages, the key and the hidden bit.
  { name: 'both messages may have the same character', owner: messages,
    before: 'while (isSquare(m1) === isSquare(m0)) m1 = draw();',
    after: '' },
  { name: 'both messages always have the same character', owner: messages,
    before: 'while (isSquare(m1) === isSquare(m0)) m1 = draw();',
    after: 'while (isSquare(m1) !== isSquare(m0)) m1 = draw();' },
  { name: 'm0 is always the square', owner: messages,
    before: 'while (isSquare(m1) === isSquare(m0)) m1 = draw();\n  return [m0, m1];',
    after: 'while (isSquare(m1) === isSquare(m0)) m1 = draw();\n  return isSquare(m0) ? [m0, m1] : [m1, m0];' },
  { name: 'messages may be larger than q', owner: messages,
    before: 'randomBigInt(CHALLENGE_GROUP.q + 1n)',
    after: 'randomBigInt(CHALLENGE_GROUP.p)' },
  { name: 'every game has the same messages', owner: newGame,
    before: 'const [m0, m1] = drawMessages();',
    after: 'const [m0, m1] = [2n, 11n];' },
  { name: 'the same game is played again and again', owner: newGame,
    before: 'const trial = options.trial ?? await drawTrial(form);',
    after: 'const kept = SETTINGS as unknown as Record<string, Trial>;\n  const trial = options.trial ?? (kept[`${form} again`] ??= await drawTrial(form));' },
  { name: 'a ciphertext that does not decrypt still counts', owner: decrypts,
    before: 'if (!trial.roundTrip) throw',
    after: 'if (trial.m0 === 0n) throw' },
  { name: 'the hidden bit is always 0', owner: fairBit,
    before: '{ group: CHALLENGE_GROUP });',
    after: '{ group: CHALLENGE_GROUP, bit: () => 0 });' },
  { name: 'the first exercise encodes its messages', owner: contract,
    before: "'raw-message': 'B',",
    after: "'raw-message': 'C'," },
  { name: 'the second exercise encrypts raw messages', owner: contract,
    before: "'subgroup-encoding': 'C',",
    after: "'subgroup-encoding': 'B'," },
  { name: 'every game uses raw messages', owner: attacked,
    before: 'await runIndCpaGame(SETTINGS[form],',
    after: "await runIndCpaGame('B'," },
  { name: 'the toy group is used', owner: contract,
    before: 'export const CHALLENGE_GROUP = GROUP14;',
    after: 'export const CHALLENGE_GROUP = { ...GROUP14, p: 2039n, q: 1019n };' },

  // What each game hands out.
  { name: 'two calls are allowed', owner: contract,
    before: 'export const CHALLENGE_LIMIT = 1;',
    after: 'export const CHALLENGE_LIMIT = 2;' },
  { name: 'the call is not counted', owner: errors,
    before: 'counted: true,',
    after: 'counted: false,' },
  { name: 'numbers are one byte shorter', owner: contract,
    before: 'export const NUMBER_BYTES = 256;',
    after: 'export const NUMBER_BYTES = 255;' },
  { name: 'numbers are sent with the least significant byte first', owner: contract,
    before: 'return Uint8Array.from({ length: NUMBER_BYTES }, (_, index) => Number.parseInt(text.slice(index * 2, index * 2 + 2), 16));',
    after: 'return Uint8Array.from({ length: NUMBER_BYTES }, (_, index) => Number.parseInt(text.slice(index * 2, index * 2 + 2), 16)).reverse();' },
  { name: 'the wrong setting is named', owner: contract,
    before: 'setting: SETTINGS[form],\n            p:',
    after: "setting: 'A',\n            p:" },
  { name: 'c1 is sent as c2', owner: contract,
    before: 'c2: toBytes(c2),',
    after: 'c2: toBytes(c1),' },
  { name: 'm0 and m1 are swapped', owner: contract,
    before: 'm0: toBytes(m0),\n            m1: toBytes(m1),',
    after: 'm0: toBytes(m1),\n            m1: toBytes(m0),' },
  { name: 'the hidden bit is sent along', owner: contract,
    before: 'm1: toBytes(m1),\n',
    after: 'm1: toBytes(m1),\n            bit: trial.truth,\n' },

  // Errors.
  { name: 'an argument to challenge() is ignored', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (!empty && argument === 0) throw' },
  { name: 'any number is an answer', owner: errors,
    before: 'if (raw === 0 || raw === 1) return raw;',
    after: "if (typeof raw === 'number') return raw as 0 | 1;" },
  { name: 'text is an answer', owner: errors,
    before: 'if (raw === 0 || raw === 1) return raw;',
    after: "if (raw === 0 || raw === 1 || raw === '0' || raw === '1') return Number(raw) as 0 | 1;" },
  { name: 'the record names the wrong character for m0', owner: attacked,
    before: 'm0_is_square: isSquare(m0),',
    after: 'm0_is_square: isSquare(m1),' },
  { name: 'the record names the wrong character for c2', owner: attacked,
    before: 'c2_is_square: isSquare(c2),',
    after: 'c2_is_square: !isSquare(c2),' },
];
