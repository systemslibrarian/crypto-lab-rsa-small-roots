import { describe, expect, it } from 'vitest';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import fixture from '../../python/fixtures/small-secrets.json';
import type { LatticeChallenge } from '../attacks/public';
import { finiteBound } from '../coppersmith/bounds';
import { bitLength, inverse, powMod } from '../math/integer';
import type { SmallDKey } from '../simulator/oracle';
import { wienerAttack, withinWienerGuarantee } from '../wiener/attack';
import { convergents } from '../wiener/cf';
import {
  CONTROL_D_BITS,
  D_BYTES,
  INFO_LIMIT,
  MAX_DIGITS,
  MAX_SIZE,
  MIN_SIZE,
  MODULUS_BITS,
  PREFIX,
  REDUCE_LIMIT,
  ROOTS_LIMIT,
  SMALL_D_BITS,
  SUFFIX_BITS,
  SUFFIX_BYTES,
  createMessageSuffixChallenge,
  createSmallDChallenge,
  evaluateExponent,
  evaluateSuffix,
  explainExponent,
  explainSuffix,
  freshMessage,
  readBasis,
  readPolynomial,
} from './small-secrets';

/**
 * The rules of the two Challenge games. The fixture was made with the OpenSSL command line and
 * SymPy, never with this lab's code.
 */
type Game = StudentGame<Uint8Array>;
type PublicKeys = { keys: { N: string; e: string }[] };
type MessageInfo = { N: string; e: number; c: string; prefix: Uint8Array; suffix_bits: number };
type MessageChallenge = Extract<LatticeChallenge, { scenario: 'message' }>;

const bytesOf = (value: bigint, length: number): Uint8Array =>
  Uint8Array.from({ length }, (_, i) => Number((value >> BigInt(8 * (length - 1 - i))) & 255n));
const dBytes = (d: bigint): Uint8Array => bytesOf(d, D_BYTES);
const suffixBytes = (x: bigint): Uint8Array => bytesOf(x, SUFFIX_BYTES);

const toKey = (entry: (typeof fixture.small_d)[number]): SmallDKey => ({
  N: BigInt(entry.N), e: BigInt(entry.e), p: BigInt(entry.p), q: BigInt(entry.q), dPriv: BigInt(entry.d), dBits: entry.d_bits,
  verification: { message: BigInt(entry.message), ciphertext: BigInt(entry.ciphertext), decrypted: BigInt(entry.message), roundTrip: true },
});
const [small, control] = fixture.small_d.map(toKey) as [SmallDKey, SmallDKey];
const smallDGame = (): Game => createSmallDChallenge({ keys: [small, control] });

const saved = fixture.message_suffix;
const suffix = BigInt(saved.suffix);
const ciphertext: MessageChallenge = {
  scenario: 'message', N: BigInt(saved.N), e: 3, ciphertext: BigInt(saved.c), suffixBits: 64,
  prefixValue: BigInt(`0x${Buffer.from(saved.prefix).toString('hex')}`),
};
const suffixGame = (): Game => createMessageSuffixChallenge({ challenge: ciphertext });

const publicKeys = async (game: Game): Promise<PublicKeys['keys']> => (await game.oracles.info([]) as unknown as PublicKeys).keys;
const messageInfo = async (game: Game): Promise<MessageInfo> => await game.oracles.info([]) as unknown as MessageInfo;
const text = (rows: readonly (readonly bigint[])[]): string[][] => rows.map((row) => row.map(String));

/** e/N as a floating-point number, written as an exact fraction: only 53 bits of it are right. */
function floatFraction(e: bigint, N: bigint): [bigint, bigint] {
  let value = Number(e) / Number(N);
  let below = 1n;
  while (!Number.isInteger(value)) {
    value *= 2;
    below *= 2n;
  }
  return [BigInt(value), below];
}

/** The worked Python program for one key: test every convergent of a fraction near e/N. */
function wiener(N: bigint, e: bigint, [numerator, denominator]: readonly [bigint, bigint]): bigint {
  for (const { k, d } of convergents(numerator, denominator)) {
    if (k === 0n || (e * d - 1n) % k !== 0n) continue;
    const s = N - (e * d - 1n) / k + 1n;
    const square = s * s - 4n * N;
    if (square <= 0n) continue;
    let root = BigInt(Math.floor(Math.sqrt(Number(square))));
    for (let step = 0; step < 12; step += 1) root = (root + square / root) / 2n;
    if (root * root === square) return d;
  }
  return 0n;
}

async function solveSmallD(game: Game, exact: boolean): Promise<Uint8Array> {
  let answer = 0n;
  for (const key of await publicKeys(game)) {
    const [N, e] = [BigInt(key.N), BigInt(key.e)];
    answer = wiener(N, e, exact ? [e, N] : floatFraction(e, N)) || answer;
  }
  return dBytes(answer);
}

/** The worked Python program, step for step. Without LLL it tests the rows as they are. */
async function solveSuffix(game: Game, withLll: boolean): Promise<Uint8Array> {
  const info = await messageInfo(game);
  const [N, c] = [BigInt(info.N), BigInt(info.c)];
  const X = 1n << BigInt(info.suffix_bits);
  const A = BigInt(`0x${Buffer.from(info.prefix).toString('hex')}`) * X;
  const f = [((A ** 3n - c) % N + N) % N, (3n * A * A) % N, (3n * A) % N];
  let rows = text([[N, 0n, 0n, 0n], [0n, N * X, 0n, 0n], [0n, 0n, N * X ** 2n, 0n], [f[0]!, f[1]! * X, f[2]! * X ** 2n, X ** 3n]]);
  if (withLll) rows = await game.oracles.reduce(rows) as string[][];
  for (const row of rows) {
    const h = row.map((value, i) => String(BigInt(value) / X ** BigInt(i)));
    for (const root of await game.oracles.roots(h) as string[]) {
      if (powMod(A + BigInt(root), 3n, N) === c) return suffixBytes(BigInt(root));
    }
  }
  return suffixBytes(0n);
}

describe('RSA Small Roots Challenge', () => {
  it('pins the sizes, the limits and what info() discloses', async () => {
    expect([MODULUS_BITS, SMALL_D_BITS, CONTROL_D_BITS, D_BYTES]).toEqual([512, 120, 160, 64]);
    expect([PREFIX, SUFFIX_BITS, SUFFIX_BYTES]).toEqual(['crypto-lab://known-prefix/', 64, 8]);
    expect([INFO_LIMIT, REDUCE_LIMIT, ROOTS_LIMIT, MIN_SIZE, MAX_SIZE, MAX_DIGITS]).toEqual([8, 3, 16, 2, 6, 300]);
    const both = await smallDGame().oracles.info([]) as unknown as PublicKeys;
    expect(Object.keys(both)).toEqual(['keys']);
    expect([...both.keys].sort((a, b) => a.N.length - b.N.length)).toEqual(
      [...fixture.small_d].sort((a, b) => a.N.length - b.N.length).map(({ N, e }) => ({ N, e })),
    );
    expect(await suffixGame().oracles.info([])).toEqual({
      N: saved.N, e: 3, c: saved.c, prefix: new TextEncoder().encode(saved.prefix), suffix_bits: 64,
    });
  });

  it('the bounds that the page names hold for every 512-bit modulus', () => {
    const [least, most] = [(1n << 511n) + 1n, (1n << 512n) - 1n];
    expect(withinWienerGuarantee(least, 1n << BigInt(SMALL_D_BITS))).toBe(true);
    expect(withinWienerGuarantee(most, 1n << BigInt(CONTROL_D_BITS - 1))).toBe(false);
    // The lattice with 4 rows (m = 1, t = 1) covers up to 84 unknown bits.
    for (const N of [least, most]) expect(finiteBound(N, 3, 1, 1, 'message', 1n << 64n)).toMatchObject({ n: 4, bits: 84, satisfied: true });
  });

  it('reproduces the OpenSSL round trips and the SymPy convergents', () => {
    for (const [index, entry] of fixture.small_d.entries()) {
      const key = [small, control][index]!;
      expect([key.p * key.q, bitLength(key.N), bitLength(key.dPriv)]).toEqual([key.N, 512, entry.d_bits]);
      expect(inverse(key.dPriv, (key.p - 1n) * (key.q - 1n))).toBe(key.e);
      expect(powMod(BigInt(entry.message), key.e, key.N)).toBe(BigInt(entry.ciphertext));
      expect(powMod(BigInt(entry.ciphertext), key.dPriv, key.N)).toBe(BigInt(entry.message));
      const ladder = [...convergents(key.e, key.N)];
      expect(ladder).toHaveLength(entry.convergents);
      expect(ladder.findIndex(({ k, d }) => k === BigInt(entry.k) && d === key.dPriv)).toBe(entry.position_of_k_over_d);
      // The trap: a floating-point e/N gives the right convergents only at the start.
      const rough = [...convergents(...floatFraction(key.e, key.N))];
      expect(rough.findIndex(({ k, d }, i) => k !== ladder[i]!.k || d !== ladder[i]!.d)).toBe(entry.float_convergents_that_are_right);
      expect(bitLength(rough.at(-1)!.d)).toBeLessThan(SMALL_D_BITS / 2);
    }
    expect(fixture.small_d.map((entry) => entry.position_of_k_over_d >= 0)).toEqual([true, false]);
    const teaching = fixture.teaching_key;
    expect([...convergents(BigInt(teaching.e), BigInt(teaching.N))].map(({ k, d }) => [String(k), String(d)])).toEqual(teaching.convergents);
    expect(wiener(BigInt(teaching.N), BigInt(teaching.e), [BigInt(teaching.e), BigInt(teaching.N)])).toBe(BigInt(teaching.d));
  });

  it('reproduces the SymPy reductions and roots, and the root 4 of the SageMath example', async () => {
    const reduce = async (rows: string[][]): Promise<unknown> => suffixGame().oracles.reduce(rows);
    const roots = async (h: string[]): Promise<unknown> => suffixGame().oracles.roots(h);
    for (const { rows, reduced } of [...fixture.lattices, saved, fixture.sagemath_example]) expect(await reduce(rows)).toEqual(reduced);
    for (const example of [saved, fixture.sagemath_example]) expect(await roots(example.first_row_polynomial)).toEqual(example.roots_of_first_row);
    expect([saved.roots_of_first_row, fixture.sagemath_example.roots_of_first_row]).toEqual([[saved.suffix], ['4']]);
    // By hand: half of a row is rounded away from zero, here 1/2 to 1 and -1/2 to -1.
    expect(await reduce([['2', '0'], ['1', '5']])).toEqual([['2', '0'], ['-1', '5']]);
    expect(await reduce([['2', '0'], ['-1', '5']])).toEqual([['2', '0'], ['1', '5']]);
    for (const { h, roots: expected } of fixture.polynomials) expect(await roots(h), h.join()).toEqual(expected);
  });

  it('small-d is won with exact fractions, and lost with floating-point fractions', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createSmallDChallenge();
      expect(await game.finish(await solveSmallD(game, true))).toMatchObject({ won: true, title: 'Private exponent recovered' });
      const trap = createSmallDChallenge();
      expect(await trap.finish(await solveSmallD(trap, false))).toMatchObject({ won: false, title: 'No private exponent returned' });
    }
  });

  it('message-suffix is won with LLL, and lost without it', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createMessageSuffixChallenge();
      expect(await game.finish(await solveSuffix(game, true))).toMatchObject({ won: true, title: 'Message recovered' });
      const without = createMessageSuffixChallenge();
      expect(await without.finish(await solveSuffix(without, false))).toMatchObject({ won: false, title: 'Wrong suffix' });
    }
  });

  it('makes one key with a small d and one control key for every game', async () => {
    const seen = new Set<string>();
    for (let game = 0; game < 2; game += 1) {
      const widths: number[] = [];
      for (const { N, e } of await publicKeys(createSmallDChallenge())) {
        seen.add(N);
        expect(bitLength(BigInt(N))).toBe(MODULUS_BITS);
        const found = wienerAttack({ scenario: 'wiener', N: BigInt(N), e: BigInt(e) }).recovered;
        widths.push(found ? bitLength(found.d) : 0);
      }
      // This lab's own attack finds the small d, and finds nothing for the control key.
      expect(widths.sort((a, b) => a - b)).toEqual([0, SMALL_D_BITS]);
    }
    expect(seen.size).toBe(4);
  });

  it('gives the two keys in a random order', async () => {
    let smallFirst = 0;
    for (let game = 0; game < 64; game += 1) smallFirst += Number((await publicKeys(smallDGame()))[0]!.N === String(small.N));
    expect(smallFirst).toBeGreaterThan(0);
    expect(smallFirst).toBeLessThan(64);
  });

  it('judges d with a new random message in every game', async () => {
    const messages = new Set<string>();
    for (let game = 0; game < 4; game += 1) {
      const outcome = await smallDGame().finish(dBytes(small.dPriv));
      for (const key of (outcome.record as { keys: { test_message: string }[] }).keys) messages.add(key.test_message);
    }
    expect(messages.size).toBe(8);
    const fromSmallN = Array.from({ length: 300 }, () => freshMessage(7n));
    expect([...new Set(fromSmallN)].sort()).toEqual([2n, 3n, 4n, 5n]);
  });

  it('makes a new modulus and a new suffix for every message', async () => {
    const [first, second] = [await messageInfo(createMessageSuffixChallenge()), await messageInfo(createMessageSuffixChallenge())];
    expect(bitLength(BigInt(first.N))).toBe(MODULUS_BITS);
    expect(first.N).not.toBe(second.N);
    const answers: string[] = [];
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createMessageSuffixChallenge();
      const answer = await solveSuffix(game, true);
      expect(await game.finish(answer)).toMatchObject({ won: true });
      answers.push(Buffer.from(answer).toString('hex'));
    }
    expect(answers[0]).not.toBe(answers[1]);
  });

  it('accepts every d that decrypts for one of the two keys, and no other d', async () => {
    const message = BigInt(fixture.small_d[0]!.message);
    const decrypts = (d: bigint): readonly boolean[] =>
      evaluateExponent(dBytes(d), [small, control], [message % small.N, message % control.N]).decrypts;
    expect(decrypts(small.dPriv)).toEqual([true, false]);
    expect(decrypts(control.dPriv)).toEqual([false, true]);
    // d plus (p - 1)(q - 1) does the same as d.
    expect(decrypts(small.dPriv + (small.p - 1n) * (small.q - 1n))).toEqual([true, false]);
    for (const wrong of [0n, 1n, 2n, small.dPriv - 1n, small.dPriv + 2n, small.e % (1n << 512n), small.N, (1n << 512n) - 1n]) {
      expect(decrypts(wrong), String(wrong)).toEqual([false, false]);
    }
    for (const [d, won] of [[small.dPriv, true], [control.dPriv, true], [small.dPriv + 2n, false], [0n, false]] as const) {
      expect((await smallDGame().finish(dBytes(d))).won).toBe(won);
    }
  });

  it('accepts only the suffix that encrypts to c', async () => {
    expect(evaluateSuffix(suffixBytes(suffix), ciphertext)).toEqual({ x: suffix, encryptsToC: true });
    for (const wrong of [0n, suffix + 1n, suffix ^ (1n << 63n), (1n << 64n) - 1n]) {
      expect(evaluateSuffix(suffixBytes(wrong), ciphertext)).toEqual({ x: wrong, encryptsToC: false });
    }
    expect((await suffixGame().finish(suffixBytes(suffix))).won).toBe(true);
    expect((await suffixGame().finish(suffixBytes(suffix + 1n))).won).toBe(false);
  });

  it('says what happened in plain words', () => {
    const say = ({ title, detail }: { title: string; detail: string }): string => `${title}: ${detail}`;
    const exponent = (d: bigint, decrypts: boolean[]): string =>
      say(explainExponent({ d, decrypts, won: decrypts.includes(true) }, [CONTROL_D_BITS, SMALL_D_BITS]));
    expect(exponent(0n, [false, false])).toBe('No private exponent returned: Your program returned 64 zero bytes, which is the number 0. A private exponent is larger than 1.');
    expect(exponent(5n, [false, false])).toBe('This d does not decrypt: The game encrypted a new random message for each of the two keys. The d that you returned decrypted neither of them.');
    expect(exponent(5n, [false, true])).toBe("Private exponent recovered: Your d decrypts a new random message for key number 2. The game made this key with a d of 120 bits, inside Wiener's guarantee. The d of the other key has 160 bits, which is above it.");
    expect(exponent(5n, [true, false])).toBe("Private exponent recovered: Your d decrypts a new random message for key number 1. The game made this key with a d of 160 bits, above Wiener's guarantee.");
    expect(say(explainSuffix({ x: 1n, encryptsToC: true }))).toBe('Message recovered: The prefix followed by your 8 bytes encrypts to the ciphertext c, so this is the message.');
    expect(say(explainSuffix({ x: 1n, encryptsToC: false }))).toBe('Wrong suffix: The prefix followed by your 8 bytes does not encrypt to the ciphertext c.');
  });

  it('stops the game on a wrong return type', () => {
    const wrongTypes = [[12345, 'a number'], ['00ff', 'text'], [true, 'True or False'], [[1, 2], 'a list'], [{ d: 1 }, 'a dictionary']] as const;
    for (const [game, length, call] of [[smallDGame(), D_BYTES, 'd.to_bytes(64, "big")'], [suffixGame(), SUFFIX_BYTES, 'x.to_bytes(8, "big")']] as const) {
      const answer = Uint8Array.from({ length }, (_, i) => i);
      expect(game.parseResult(answer)).toEqual(answer);
      expect(() => game.parseResult(new Uint8Array(length - 1))).toThrow(`${call}, but it returned ${length - 1} bytes.`);
      expect(() => game.parseResult(new Uint8Array(length + 1))).toThrow(`returned ${length + 1} bytes.`);
      expect(() => game.parseResult(new Uint8Array(1))).toThrow(/returned 1 byte\.$/);
      for (const [wrong, what] of wrongTypes) expect(() => game.parseResult(wrong)).toThrow(`${call}, but it returned ${what}.`);
    }
  });

  it('stops the game on a wrong argument or one call too many', async () => {
    const ends = async (create: () => Game, call: (game: Game) => Promise<unknown>, says: RegExp): Promise<void> => {
      const game = create();
      await expect(call(game)).rejects.toThrow(says);
      await expect(game.oracles.info([])).rejects.toThrow(/ended/);
    };
    const times = (count: number, call: (game: Game) => Promise<unknown>) => async (game: Game): Promise<void> => {
      for (let i = 0; i < count; i += 1) await call(game);
    };
    const askInfo = (game: Game): Promise<unknown> => game.oracles.info([]);
    const reduce = (game: Game): Promise<unknown> => game.oracles.reduce([['5', '0'], ['3', '1']]);
    const roots = (game: Game): Promise<unknown> => game.oracles.roots(['-6', '1', '1']);
    for (const create of [smallDGame, suffixGame]) {
      await ends(create, (g) => g.oracles.info('please'), /oracle\.info\(\) with nothing between the parentheses/);
      await ends(create, (g) => g.oracles.info(null), /oracle\.info\(\) with nothing between the parentheses/);
      await times(INFO_LIMIT, askInfo)(create());
      await ends(create, times(INFO_LIMIT + 1, askInfo), /at most 8 calls to oracle\.info\(\)/);
    }
    await ends(suffixGame, times(REDUCE_LIMIT + 1, reduce), /at most 3 calls to oracle\.reduce\(\)/);
    await ends(suffixGame, times(ROOTS_LIMIT + 1, roots), /at most 16 calls to oracle\.roots\(\)/);
    // Every allowed call in one game: each method keeps its own limit.
    const full = suffixGame();
    await times(INFO_LIMIT, askInfo)(full);
    await times(REDUCE_LIMIT, reduce)(full);
    await times(ROOTS_LIMIT, roots)(full);
    expect(await full.finish(suffixBytes(suffix))).toMatchObject({ won: true });
  });

  it('refuses a basis that is not a square list of whole numbers as text', async () => {
    const square = (size: number): string[][] => Array.from({ length: size }, (_, r) =>
      Array.from({ length: size }, (_v, c) => (r === c ? '1' : '0')));
    const long = (digits: number): string => `-${'9'.repeat(digits)}`;
    expect(readBasis(square(MIN_SIZE))).toEqual([[1n, 0n], [0n, 1n]]);
    expect(readBasis(square(MAX_SIZE))).toHaveLength(6);
    expect(readBasis([[long(300), '0'], ['0', '1']])[0]![0]).toBe(-(10n ** 300n - 1n));
    const refusals: [unknown, RegExp][] = [
      ['5', /oracle\.reduce takes one list of rows/],
      [[['1']], /from 2 to 6 rows, but your basis has 1/],
      [square(7), /from 2 to 6 rows, but your basis has 7/],
      [[['1', '0'], '0 1'], /Row 2 of your basis is not a list/],
      [[['1', '0', '0'], ['0', '1', '0']], /must be square: 2 rows with 2 numbers each\. The length of row 1 is 3/],
      [[[1, 0], [0, 1]], /Row 1, number 1 of your basis is not a whole number written as text/],
      [[['1', '0'], ['0', '1.5']], /Row 2, number 2 .* Write str\(x\)/],
      [[['1', '0'], ['0', '+1']], /Row 2, number 2/],
      [[['1', ' 0'], ['0', '1']], /Row 1, number 2/],
      [[[long(301), '0'], ['0', '1']], /Row 1, number 1 of your basis has 301 digits\. oracle\.reduce takes at most 300/],
      [[['1', '2'], ['2', '4']], /not linearly independent/],
      [[['0', '0'], ['0', '0']], /not linearly independent/],
    ];
    for (const [raw, says] of refusals) expect(() => readBasis(raw), String(says)).toThrow(says);
    await expect(suffixGame().oracles.reduce([['1', '2'], ['2', '4']])).rejects.toThrow(/not linearly independent/);
  });

  it('refuses a polynomial that is not a list of whole numbers as text', async () => {
    expect(readPolynomial(['-6', '1'])).toEqual([-6n, 1n]);
    expect(readPolynomial(['0', '0', '0', '0', '0', '-7'])).toEqual([0n, 0n, 0n, 0n, 0n, -7n]);
    const refusals: [unknown, RegExp][] = [
      ['x', /oracle\.roots takes one list of whole numbers/],
      [[], /from 2 to 6 numbers, but your list has 0/],
      [['1'], /from 2 to 6 numbers, but your list has 1/],
      [['1', '0', '0', '0', '0', '0', '1'], /but your list has 7/],
      [[1, 2], /Number 1 of your polynomial is not a whole number written as text/],
      [['1', '9'.repeat(301)], /Number 2 of your polynomial has 301 digits\. oracle\.roots takes at most 300/],
      [['0', '-0'], /Every number of your polynomial is 0/],
    ];
    for (const [raw, says] of refusals) expect(() => readPolynomial(raw), String(says)).toThrow(says);
    await expect(suffixGame().oracles.roots(['0', '0'])).rejects.toThrow(/every x is a root/);
  });

  it('records the checks with the result', async () => {
    const outcome = await smallDGame().finish(dBytes(small.dPriv));
    const record = outcome.record as { exercise: string; returned_d: string; keys: Record<string, unknown>[] };
    expect([record.exercise, record.returned_d]).toEqual(['small-d', String(small.dPriv)]);
    for (const key of record.keys) {
      const isSmall = key.N === String(small.N);
      expect(key).toEqual({
        N: String((isSmall ? small : control).N), e: String((isSmall ? small : control).e),
        private_exponent_bits: isSmall ? 120 : 160, returned_d_decrypts: isSmall, test_message: expect.stringMatching(/^[0-9]+$/),
      });
    }
    const lost = (await smallDGame().finish(dBytes(small.dPriv + 2n))).record as { returned_d: string; keys: Record<string, unknown>[] };
    expect([lost.returned_d, ...lost.keys.map((key) => key.returned_d_decrypts)]).toEqual([String(small.dPriv + 2n), false, false]);
    const game = suffixGame();
    await game.oracles.reduce([['5', '0'], ['3', '1']]);
    await game.oracles.roots(['-6', '1', '1']);
    await game.oracles.roots(['-6', '1', '1']);
    expect((await game.finish(suffixBytes(suffix))).record).toEqual({
      exercise: 'message-suffix', N: saved.N, c: saved.c, returned_suffix: saved.suffix, encrypts_to_c: true, reduce_calls: 1, roots_calls: 2,
    });
    expect((await suffixGame().finish(suffixBytes(suffix + 1n))).record).toMatchObject({
      returned_suffix: String(suffix + 1n), encrypts_to_c: false, reduce_calls: 0, roots_calls: 0,
    });
  });
});
