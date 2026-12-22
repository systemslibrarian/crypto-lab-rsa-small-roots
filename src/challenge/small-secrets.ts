/**
 * Challenge games: recover a small RSA secret, as the exhibits above the panel do.
 *
 * "small-d": every game makes two keys with the lab's `generateSmallDKey`. One private exponent
 * is inside Wiener's guarantee. The other one is above it and is the control: the same program
 * finds nothing there. The answer is judged with the lab's `verifyWiener`, on a new random message.
 *
 * "message-suffix": every game makes a key with the lab's `generateKey` and a known-prefix message
 * with the lab's `example`. `oracle.reduce` runs the lab's exact LLL and `oracle.roots` its Sturm
 * search. The answer is judged with the lab's `verifyCandidate`, which encrypts the message again.
 *
 * Nothing here repeats the key generation, the reduction, the root search or the RSA checks.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { verifyCandidate, type LatticeChallenge } from '../attacks/public';
import { integerRoots } from '../coppersmith/roots';
import { reduceLLL } from '../lattice/lll';
import { Budget } from '../math/integer';
import { determinant, type Matrix } from '../math/matrix';
import { example, generateKey, generateSmallDKey, randomBelow, type SmallDKey } from '../simulator/oracle';
import { verifyWiener } from '../wiener/attack';

/** Every modulus N has this many bits, the smallest size that the exhibits offer. */
export const MODULUS_BITS = 512;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;

/** Bits of the small private exponent. 81·d⁴ < N holds for every such d and every 512-bit N. */
export const SMALL_D_BITS = 120;
/** Bits of the control's private exponent, above Wiener's bound of about 126 bits. */
export const CONTROL_D_BITS = 160;
/** The private exponent is returned as this many bytes, most significant byte first. */
export const D_BYTES = MODULUS_BITS / 8;

/** The known prefix, as in the exhibit "Recover a message suffix". */
export const PREFIX = 'crypto-lab://known-prefix/';
/** Bits of the unknown suffix, the default of the same exhibit. */
export const SUFFIX_BITS = 64;
/** The suffix is returned as this many bytes, most significant byte first. */
export const SUFFIX_BYTES = SUFFIX_BITS / 8;
/** `oracle.reduce()` is free up to this many calls. */
export const REDUCE_LIMIT = 3;
/** `oracle.roots()` is free up to this many calls. */
export const ROOTS_LIMIT = 16;
/** The smallest and the largest basis, and also the shortest and the longest polynomial. */
export const MIN_SIZE = 2;
export const MAX_SIZE = 6;
/** Digits of one number in a basis or a polynomial. */
export const MAX_DIGITS = 300;

const toNumber = (bytes: Uint8Array): bigint => bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);

/** Check the shape of the answer. A wrong shape ends the game as an error, never as a loss. */
export function readAnswer(raw: unknown, length: number, shape: string): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length !== length) throw new Error(`${shape}, but it returned ${raw.length} ${raw.length === 1 ? 'byte' : 'bytes'}.`);
    return raw.slice();
  }
  const kind = typeof raw === 'string' ? 'text'
    : typeof raw === 'number' ? 'a number'
      : typeof raw === 'boolean' ? 'True or False'
        : Array.isArray(raw) ? 'a list' : 'a dictionary';
  throw new Error(`${shape}, but it returned ${kind}.`);
}

/** `oracle.info()` arrives as an empty list. */
const isEmpty = (argument: unknown): boolean => Array.isArray(argument) && argument.length === 0;

/** The free method info(), with its own limit. */
function infoMethod(info: WireValue): (argument: unknown) => WireValue {
  let calls = 0;
  return (argument) => {
    calls += 1;
    if (calls > INFO_LIMIT) throw new Error(`This game allows at most ${INFO_LIMIT} calls to oracle.info().`);
    if (!isEmpty(argument)) throw new Error('Call oracle.info() with nothing between the parentheses.');
    return info;
  };
}

/* ---------- small-d: Wiener's continued-fraction attack ---------- */

const D_SHAPE = `recover(oracle) must return the private exponent d as ${D_BYTES} bytes, most significant byte first, such as d.to_bytes(${D_BYTES}, "big")`;

export interface ExponentEvaluation {
  /** The answer as a number. */
  readonly d: bigint;
  /** For each key: does this d turn the ciphertext of the test message back into the message? */
  readonly decrypts: readonly boolean[];
  /** Win condition: d decrypts for one of the two keys. */
  readonly won: boolean;
}

/** A new test message from 2 to N − 2. The messages 0, 1 and N − 1 never change under an odd power. */
export const freshMessage = (N: bigint): bigint => randomBelow(N - 3n) + 2n;

/** Encrypt one message for each key and decrypt it with the returned d. */
export function evaluateExponent(
  answer: Uint8Array,
  keys: readonly SmallDKey[],
  messages: readonly bigint[],
): ExponentEvaluation {
  const d = toNumber(answer);
  // Any d that decrypts is a private exponent of the key: d + (p − 1)(q − 1) also counts.
  const decrypts = keys.map((key, index) =>
    verifyWiener({ scenario: 'wiener', N: key.N, e: key.e }, d, key.p, key.q, messages[index]).roundTrip);
  return { d, decrypts, won: decrypts.includes(true) };
}

/** Say what happened in plain words. */
export function explainExponent(
  result: ExponentEvaluation,
  bits: readonly number[],
): { readonly title: string; readonly detail: string } {
  if (result.d === 0n) {
    return {
      title: 'No private exponent returned',
      detail: `Your program returned ${D_BYTES} zero bytes, which is the number 0. A private exponent is larger than 1.`,
    };
  }
  if (!result.won) {
    return {
      title: 'This d does not decrypt',
      detail: 'The game encrypted a new random message for each of the two keys. The d that you returned decrypted neither of them.',
    };
  }
  const index = result.decrypts.indexOf(true);
  const width = bits[index]!;
  const place = width === SMALL_D_BITS
    ? `inside Wiener's guarantee. The d of the other key has ${CONTROL_D_BITS} bits, which is above it`
    : "above Wiener's guarantee";
  return {
    title: 'Private exponent recovered',
    detail: `Your d decrypts a new random message for key number ${index + 1}. The game made this key with a d of ${width} bits, ${place}.`,
  };
}

export interface SmallDOptions {
  /** Two fixed keys for tests. Real games always make new keys. */
  readonly keys?: readonly [SmallDKey, SmallDKey];
}

/** One fresh game of "small-d" for the browser Challenge. */
export function createSmallDChallenge(options: SmallDOptions = {}): StudentGame<Uint8Array> {
  const [first, second] = options.keys
    ?? [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)];
  // The program is not told which key is which, so the order is random.
  const keys = randomBelow(2n) === 0n ? [first, second] : [second, first];
  const info: WireValue = { keys: keys.map((key) => ({ N: key.N.toString(), e: key.e.toString() })) };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT + 1,
    methods: { info: { counted: false, run: infoMethod(info) } },
    parseResult: (raw) => readAnswer(raw, D_BYTES, D_SHAPE),
    judge(answer: Uint8Array): KitJudgement {
      const messages = keys.map((key) => freshMessage(key.N));
      const result = evaluateExponent(answer, keys, messages);
      const bits = keys.map((key) => key.dBits);
      return {
        won: result.won,
        ...explainExponent(result, bits),
        record: {
          exercise: 'small-d',
          keys: keys.map((key, index) => ({
            N: key.N.toString(),
            e: key.e.toString(),
            private_exponent_bits: bits[index]!,
            test_message: messages[index]!.toString(),
            returned_d_decrypts: result.decrypts[index]!,
          })),
          returned_d: result.d.toString(),
        },
      };
    },
  });
}

/* ---------- message-suffix: Coppersmith's method with the lab's LLL ---------- */

const SUFFIX_SHAPE = `recover(oracle) must return the suffix as ${SUFFIX_BYTES} bytes, most significant byte first, such as x.to_bytes(${SUFFIX_BYTES}, "big")`;

type MessageChallenge = Extract<LatticeChallenge, { scenario: 'message' }>;

const DECIMAL = /^-?[0-9]+$/;

/** One whole number, written as text. `where` names its place for the error message. */
function readWhole(value: unknown, where: string, method: string): bigint {
  if (typeof value !== 'string' || !DECIMAL.test(value)) {
    throw new Error(`${where} is not a whole number written as text, such as "-42". Write str(x) for every number.`);
  }
  const digits = value.replace('-', '').length;
  if (digits > MAX_DIGITS) {
    throw new Error(`${where} has ${digits} digits. ${method} takes at most ${MAX_DIGITS} digits for one number.`);
  }
  return BigInt(value);
}

/** Check a basis for oracle.reduce. Every refusal ends the game as an error. */
export function readBasis(raw: unknown): Matrix {
  if (!Array.isArray(raw)) {
    throw new Error('oracle.reduce takes one list of rows. Each row is a list of whole numbers written as text, such as [["7", "0"], ["3", "1"]].');
  }
  if (raw.length < MIN_SIZE || raw.length > MAX_SIZE) {
    throw new Error(`oracle.reduce takes from ${MIN_SIZE} to ${MAX_SIZE} rows, but your basis has ${raw.length}.`);
  }
  const rows = raw.map((row: unknown, r) => {
    if (!Array.isArray(row)) throw new Error(`Row ${r + 1} of your basis is not a list.`);
    if (row.length !== raw.length) {
      throw new Error(`The basis must be square: ${raw.length} rows with ${raw.length} numbers each. The length of row ${r + 1} is ${row.length}.`);
    }
    return row.map((value: unknown, c) => readWhole(value, `Row ${r + 1}, number ${c + 1} of your basis`, 'oracle.reduce'));
  });
  if (determinant(rows) === 0n) {
    throw new Error('The rows of your basis are not linearly independent: one row is a combination of the others, so they do not form a basis.');
  }
  return rows;
}

/** Check a polynomial for oracle.roots: the numbers in front of 1, x, x², and so on. */
export function readPolynomial(raw: unknown): bigint[] {
  if (!Array.isArray(raw)) {
    throw new Error('oracle.roots takes one list of whole numbers written as text: the numbers in front of 1, x, x², and so on, such as ["-6", "1", "1"].');
  }
  if (raw.length < MIN_SIZE || raw.length > MAX_SIZE) {
    throw new Error(`oracle.roots takes from ${MIN_SIZE} to ${MAX_SIZE} numbers, but your list has ${raw.length}.`);
  }
  const h = raw.map((value: unknown, i) => readWhole(value, `Number ${i + 1} of your polynomial`, 'oracle.roots'));
  if (h.every((value) => value === 0n)) {
    throw new Error('Every number of your polynomial is 0, so every x is a root.');
  }
  return h;
}

export interface SuffixEvaluation {
  /** The answer as a number. */
  readonly x: bigint;
  /** Win condition: the prefix followed by the answer encrypts to c. */
  readonly encryptsToC: boolean;
}

/** Encrypt the prefix followed by the returned suffix, and compare with c. */
export function evaluateSuffix(answer: Uint8Array, challenge: MessageChallenge): SuffixEvaluation {
  const x = toNumber(answer);
  return { x, encryptsToC: verifyCandidate(challenge, x) };
}

/** Say what happened in plain words. */
export function explainSuffix(result: SuffixEvaluation): { readonly title: string; readonly detail: string } {
  if (result.encryptsToC) {
    return {
      title: 'Message recovered',
      detail: `The prefix followed by your ${SUFFIX_BYTES} bytes encrypts to the ciphertext c, so this is the message.`,
    };
  }
  return {
    title: 'Wrong suffix',
    detail: `The prefix followed by your ${SUFFIX_BYTES} bytes does not encrypt to the ciphertext c.`,
  };
}

export interface MessageSuffixOptions {
  /** A fixed ciphertext for tests. Real games always make a new key and a new suffix. */
  readonly challenge?: MessageChallenge;
}

/** One fresh game of "message-suffix" for the browser Challenge. */
export function createMessageSuffixChallenge(options: MessageSuffixOptions = {}): StudentGame<Uint8Array> {
  const challenge = options.challenge
    ?? example(generateKey(MODULUS_BITS), 'message', SUFFIX_BITS, PREFIX).challenge as MessageChallenge;
  const info: WireValue = {
    N: challenge.N.toString(),
    e: challenge.e,
    c: challenge.ciphertext.toString(),
    prefix: new TextEncoder().encode(PREFIX),
    suffix_bits: SUFFIX_BITS,
  };
  let reduceCalls = 0;
  let rootsCalls = 0;

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    // Each public method keeps its own limit. The failing call is at most call number 28.
    publicLimit: INFO_LIMIT + REDUCE_LIMIT + ROOTS_LIMIT + 1,
    methods: {
      info: { counted: false, run: infoMethod(info) },
      reduce: {
        counted: false,
        run(argument: unknown): WireValue {
          reduceCalls += 1;
          if (reduceCalls > REDUCE_LIMIT) throw new Error(`This game allows at most ${REDUCE_LIMIT} calls to oracle.reduce().`);
          return reduceLLL(readBasis(argument)).B.map((row) => row.map(String));
        },
      },
      roots: {
        counted: false,
        run(argument: unknown): WireValue {
          rootsCalls += 1;
          if (rootsCalls > ROOTS_LIMIT) throw new Error(`This game allows at most ${ROOTS_LIMIT} calls to oracle.roots().`);
          // At most 5 roots of 64 bits each, so the search is short and needs no limit of its own.
          const unlimited = new Budget(Infinity, Infinity, Infinity);
          return integerRoots(readPolynomial(argument), 1n << BigInt(SUFFIX_BITS), unlimited).roots.map(String);
        },
      },
    },
    parseResult: (raw) => readAnswer(raw, SUFFIX_BYTES, SUFFIX_SHAPE),
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateSuffix(answer, challenge);
      return {
        won: result.encryptsToC,
        ...explainSuffix(result),
        record: {
          exercise: 'message-suffix',
          N: challenge.N.toString(),
          c: challenge.ciphertext.toString(),
          returned_suffix: result.x.toString(),
          encrypts_to_c: result.encryptsToC,
          reduce_calls: reduceCalls,
          roots_calls: rootsCalls,
        },
      };
    },
  });
}
