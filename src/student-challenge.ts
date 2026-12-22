import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import suffixSolution from '../python/solutions/message_suffix.py?raw';
import smallDSolution from '../python/solutions/small_d.py?raw';
import suffixStarter from '../python/starters/message_suffix.py?raw';
import smallDStarter from '../python/starters/small_d.py?raw';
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
} from './challenge/small-secrets';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(8); }';

const WIENER = {
  href: 'https://doi.org/10.1109/18.54902',
  label: 'Wiener (1990): Cryptanalysis of Short RSA Secret Exponents',
};
const RFC_8017_PRIVATE_KEY = {
  href: 'https://doi.org/10.17487/RFC8017',
  label: 'RFC 8017, section 3.2: the RSA private key and its exponent d',
};
const COPPERSMITH = {
  href: 'https://doi.org/10.1007/s001459900030',
  label: 'Coppersmith (1997): Small Solutions to Polynomial Equations, and Low Exponent RSA Vulnerabilities',
};
const RFC_8017_KNOWN_PART = {
  href: 'https://doi.org/10.17487/RFC8017',
  label: 'RFC 8017, section 7.2: this attack works when a large part of the message is known, and RSAES-OAEP overcomes it',
};

const SMALL_D_HINT = `def recover(oracle) -> bytes. oracle.info() returns {"keys": [...]}: a list with two dictionaries. Each one holds "N" and "e" of a public key, as decimal text. Return the private exponent d of one of the two keys as ${D_BYTES} bytes.`;
const SUFFIX_HINT = `def recover(oracle) -> bytes. oracle.info() returns a dictionary with "N" and "c" (decimal text), "e" (3), "prefix" (bytes) and "suffix_bits" (${SUFFIX_BITS}). oracle.reduce(rows) takes a square basis of ${MIN_SIZE} to ${MAX_SIZE} rows, with every number written as text, and returns the rows after this lab’s LLL, again as text. oracle.roots(h) takes the numbers in front of 1, x, x² and so on as text, and returns a list of the whole numbers x from 0 to 2^${SUFFIX_BITS} − 1 with h(x) = 0, as text.`;

export const smallD: StudentExercise<Uint8Array> = {
  id: 'rsa-small-d',
  label: 'Recover a private exponent that is too small',
  description:
    'Two RSA keys, made as in “Recover a small private exponent” above. The private exponent d of one key is too small. The other key is the control: its d is too long for Wiener’s attack. Write Wiener’s attack yourself and see which key it breaks.',
  inputHint: `Return d as ${D_BYTES} bytes, most significant byte first: d.to_bytes(${D_BYTES}, "big").`,
  apiHint: SMALL_D_HINT,
  metric: {
    kind: 'recovery',
    explanation: `Success is the share of fresh games you won. A game counts as won only when your d decrypts a new random message for one of the two keys. A guessed ${SMALL_D_BITS}-bit d has less than 1 chance in 2^100 per game. The result is about this lab’s keys, which are weak on purpose.`,
  },
  card: {
    construction: `Two textbook RSA keys. N = p·q has ${MODULUS_BITS} bits. The lab chooses d first and computes e from it, so e·d = 1 + k·(p − 1)·(q − 1) for a whole number k. One d has ${SMALL_D_BITS} bits. Then 81·d⁴ < N holds, so Wiener’s guarantee covers this key. The other d has ${CONTROL_D_BITS} bits, which is above the guarantee. That key is the control: the same program finds nothing there.`,
    game: `oracle.info() gives N and e of both keys, in a random order. Find the d of one key and return it as ${D_BYTES} bytes. You win when your d decrypts a new random message for one of the two keys.`,
    budget: `oracle.info() is free up to ${INFO_LIMIT} times, and there are no other oracle calls. You can test a d inside your program, because everyone can encrypt with N and e. You get one answer per game.`,
    predict: 'Before you run anything: which of the two keys can Wiener’s attack break, and why? What will your program find for the other key?',
    notes: [
      'N and e arrive as decimal text. Write int(...) to use them.',
      'A convergent is a short fraction that comes very close to a long one. Euclid’s algorithm gives the convergents of e/N one after the other. For these keys there are about 300 of them.',
      `When this attack finds nothing, that does not make the key safe. It only shows that this attack does not reach a d of ${CONTROL_D_BITS} bits.`,
    ],
    links: [WIENER, RFC_8017_PRIVATE_KEY],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: smallDStarter, apiHint: SMALL_D_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: smallDSolution,
    title: 'Test every convergent of e/N',
    prediction: `Every fresh game is won: 100% success. The program finds the d of ${SMALL_D_BITS} bits, and it finds nothing for the d of ${CONTROL_D_BITS} bits.`,
    explanation:
      `Divide e·d = 1 + k·(p − 1)·(q − 1) by d·N. Because (p − 1)·(q − 1) is almost N, the public fraction e/N is almost k/d. A theorem of Legendre says: when k/d is closer to e/N than 1/(2·d²), then k/d is one of the convergents of e/N. For a small d this is true, and 81·d⁴ < N is enough. So the program takes every convergent k/d and computes what (p − 1)·(q − 1) would be, then p + q, and then (p − q)². When this last number is a perfect square, N is factored and d is right. For the d of ${CONTROL_D_BITS} bits, k/d is not close enough to e/N. It is not among the convergents, so the same program finds nothing. The program uses whole numbers only. A floating-point number keeps only 53 bits of e/N, so it gives the right convergents only for a d of up to about 26 bits. The repair is not to choose a small d. Usually e is chosen first, for example 65537, and d is computed from it. Then d is about as long as N.`,
  },
  createGame: () => createSmallDChallenge(),
};

export const messageSuffix: StudentExercise<Uint8Array> = {
  id: 'rsa-message-suffix',
  label: 'Recover a message suffix with your own lattice',
  description:
    'The known-prefix message of “Recover a message suffix” above. Build the lattice basis yourself. The lab’s LLL and its root search are helpers that you can call.',
  inputHint: `Return the suffix x as ${SUFFIX_BYTES} bytes, most significant byte first: x.to_bytes(${SUFFIX_BYTES}, "big").`,
  apiHint: SUFFIX_HINT,
  metric: {
    kind: 'recovery',
    explanation: `Success is the share of fresh games you won. A game counts as won only when the prefix followed by your ${SUFFIX_BYTES} bytes encrypts to the ciphertext c. A guess has 1 chance in 2^${SUFFIX_BITS} per game. The result is about textbook RSA without padding, for a message that is mostly known.`,
  },
  card: {
    construction: `Textbook RSA (RSA without padding) with the public exponent 3 and an N of ${MODULUS_BITS} bits. The message is the known prefix ${PREFIX} followed by ${SUFFIX_BYTES} secret random bytes. Read as a number, the message is A + x. A is the prefix followed by ${SUFFIX_BYTES} zero bytes, and x is the suffix, from 0 to 2^${SUFFIX_BITS} − 1. The ciphertext is c = (A + x)³ mod N.`,
    game: `You receive N, c and the prefix. Build a lattice basis. Each row stands for a polynomial whose value at the suffix is a multiple of N. Let oracle.reduce shorten the rows, and let oracle.roots find the roots of a short row. Return x as ${SUFFIX_BYTES} bytes. You win when the prefix followed by your ${SUFFIX_BYTES} bytes encrypts to c.`,
    budget: `oracle.reduce() is free up to ${REDUCE_LIMIT} times, for ${MIN_SIZE} to ${MAX_SIZE} linearly independent rows. oracle.roots() is free up to ${ROOTS_LIMIT} times, for polynomials with ${MIN_SIZE} to ${MAX_SIZE} numbers. One number may have at most ${MAX_DIGITS} digits. oracle.info() is free up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict: `Before you run anything: with 4 rows and an N of ${MODULUS_BITS} bits, the lab’s sufficient bound covers up to 84 unknown bits. Your suffix has ${SUFFIX_BITS}. What success rate do you expect with LLL, and what without it?`,
    notes: [
      'Numbers arrive as decimal text: write int(...) to use them. oracle.reduce and oracle.roots want every number as text: write str(x) for each one.',
      `As in the exhibit above, multiply column i of the basis by X^i with X = 2^${SUFFIX_BITS}. The first column has i = 0. Then a short row is a polynomial with small values for every x below X.`,
      'oracle.reduce runs this lab’s exact LLL with δ = 3/4. It returns a basis of the same lattice with shorter rows.',
    ],
    links: [COPPERSMITH, RFC_8017_KNOWN_PART],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: suffixStarter, apiHint: SUFFIX_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: suffixSolution,
    title: 'Reduce four polynomials and find the root of a short one',
    prediction: 'Every fresh game is won with LLL: 100% success. Without LLL no game is won.',
    explanation:
      `At the suffix, f(x) = (A + x)³ − c is a multiple of N. So are N, N·x and N·x², and so is every sum of whole-number multiples of these four. But f(x) is not 0 at the suffix, so the roots of f do not give the suffix. LLL finds a combination h with much smaller numbers. Because column i carries the factor X^i, a short row means that h(x) is small for every x from 0 to X − 1. With 4 rows and ${SUFFIX_BITS} unknown bits, the first row that LLL returns is always short enough: at the suffix, h(x) lies between −N and N. The only multiple of N in that range is 0. So the suffix is a root of h over the whole numbers, and oracle.roots finds it. This lab has no fixed version of this encryption, so there is no game against one. RFC 8017, section 7.2, describes the attack on a message with a large known part and says that the RSAES-OAEP scheme overcomes it. OAEP uses new random bytes to change the whole message before the encryption.`,
  },
  createGame: () => createMessageSuffixChallenge(),
};

export function mountSmallRootsChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [smallD, messageSuffix],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a small RSA secret from public numbers: a private exponent that is too small, or the missing end of a message.',
    intro:
      'Above, the lab runs Wiener’s attack and the lattice attack for you. Now you write them yourself in Python. In the first exercise your program sees two public keys and finds the private exponent that is too small. In the second exercise it builds a lattice, lets the lab’s LLL shorten the rows, and finds the missing bytes of a message.',
    rules:
      `Every game makes new keys and new secrets. You win a game of the first exercise when your d decrypts a new random message for one of the two keys. You win a game of the second exercise when the known prefix followed by your ${SUFFIX_BYTES} bytes encrypts to the ciphertext. An exception, a wrong return type, a broken limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys. Your Python runs inside this page. The keys, the LLL and the final check run in the page outside your program. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows each call that your program made in the last game and what came back. A secret of the game appears here only when your program found it.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Find the largest number of bits that d may have so that 81·d⁴ < N holds for an N of ${MODULUS_BITS} bits. Compare it with the two keys of the first exercise.`,
        'Run the worked program of the first exercise. Read what the last game printed: which key gave a d, and which key gave none?',
        'Change convergents(e, N) to convergents(*(e / N).as_integer_ratio()). Now the program starts from a floating-point number. Predict the success rate, run the program, and explain the result.',
        'In the second exercise, use the rows as they are, without oracle.reduce. Explain why no row leads to the suffix.',
        'Say what makes each of the two secrets easy to find, and how to avoid it. Is a key safe when your program finds nothing?',
      ],
      handIn: 'Hand in your programs, the exported results of both exercises and your answers to steps 1, 3 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'rsa-small-roots-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'rsa-small-roots-challenge.json',
    onMount: (mounted) => {
      // The worked program prints two lines. The shared panel gives the box with the printed text
      // the same name as the section around it, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
