/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/small-secrets.ts';
export const testFile = 'src/challenge/small-secrets.test.ts';

const contract = 'pins the sizes, the limits and what info() discloses';
const lattice = 'reproduces the SymPy reductions and roots, and the root 4 of the SageMath example';
const keys = 'makes one key with a small d and one control key for every game';
const order = 'gives the two keys in a random order';
const message = 'judges d with a new random message in every game';
const newMessage = 'makes a new modulus and a new suffix for every message';
const exponent = 'accepts every d that decrypts for one of the two keys, and no other d';
const suffix = 'accepts only the suffix that encrypts to c';
const words = 'says what happened in plain words';
const types = 'stops the game on a wrong return type';
const calls = 'stops the game on a wrong argument or one call too many';
const basis = 'refuses a basis that is not a square list of whole numbers as text';
const polynomial = 'refuses a polynomial that is not a list of whole numbers as text';
const record = 'records the checks with the result';

export const mutations = [
  // The win conditions, each removed, loosened or made too strict.
  { name: 'every d wins', owner: exponent,
    before: 'return { d, decrypts, won: decrypts.includes(true) };',
    after: 'return { d, decrypts, won: true };' },
  { name: 'd must decrypt for both keys', owner: exponent,
    before: 'return { d, decrypts, won: decrypts.includes(true) };',
    after: 'return { d, decrypts, won: !decrypts.includes(false) };' },
  { name: 'only the first key counts', owner: exponent,
    before: 'return { d, decrypts, won: decrypts.includes(true) };',
    after: 'return { d, decrypts, won: decrypts[0] === true };' },
  { name: 'the ciphertext check is replaced by the product p times q', owner: exponent,
    before: 'key.p, key.q, messages[index]).roundTrip);',
    after: 'key.p, key.q, messages[index]).product);' },
  { name: 'both keys are tested with the first public key', owner: exponent,
    before: "verifyWiener({ scenario: 'wiener', N: key.N, e: key.e }, d,",
    after: "verifyWiener({ scenario: 'wiener', N: keys[0]!.N, e: keys[0]!.e }, d," },
  { name: 'every suffix wins', owner: suffix,
    before: 'encryptsToC: verifyCandidate(challenge, x) };',
    after: 'encryptsToC: true };' },
  { name: 'the judge of the suffix is turned around', owner: suffix,
    before: 'won: result.encryptsToC,',
    after: 'won: !result.encryptsToC,' },
  { name: 'the answer is read with the least significant byte first', owner: suffix,
    before: 'bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);',
    after: 'bytes.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);' },

  // What is new in every game.
  { name: 'the small d is above the guarantee', owner: keys,
    before: '?? [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)];',
    after: '?? [generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)];' },
  { name: 'the control key is weak too', owner: keys,
    before: '?? [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)];',
    after: '?? [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, SMALL_D_BITS)];' },
  { name: 'every game repeats the first two keys', owner: keys,
    before: '?? [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)];',
    after: '?? ((globalThis as any).firstKeys ??= [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)]);' },
  { name: 'the weak key always comes first', owner: order,
    before: 'const keys = randomBelow(2n) === 0n ? [first, second] : [second, first];',
    after: 'const keys = [first, second];' },
  { name: 'the test message is always the same', owner: message,
    before: 'const messages = keys.map((key) => freshMessage(key.N));',
    after: 'const messages = keys.map(() => 42n);' },
  { name: 'the test message may be 0 or 1', owner: message,
    before: 'randomBelow(N - 3n) + 2n;',
    after: 'randomBelow(N - 3n);' },
  { name: 'the test message may be N - 1', owner: message,
    before: 'randomBelow(N - 3n) + 2n;',
    after: 'randomBelow(N - 2n) + 2n;' },
  { name: 'every game repeats the first message', owner: newMessage,
    before: "?? example(generateKey(MODULUS_BITS), 'message', SUFFIX_BITS, PREFIX).challenge as MessageChallenge;",
    after: "?? ((globalThis as any).firstMessage ??= example(generateKey(MODULUS_BITS), 'message', SUFFIX_BITS, PREFIX).challenge);" },
  { name: 'the modulus is longer than the page says', owner: newMessage,
    before: "?? example(generateKey(MODULUS_BITS), 'message', SUFFIX_BITS, PREFIX).challenge as MessageChallenge;",
    after: "?? example(generateKey(768), 'message', SUFFIX_BITS, PREFIX).challenge as MessageChallenge;" },

  // The sizes, and what info() hands out.
  { name: 'a smaller private exponent than the page says', owner: contract,
    before: 'export const SMALL_D_BITS = 120;', after: 'export const SMALL_D_BITS = 96;' },
  { name: 'a control exponent inside the guarantee', owner: contract,
    before: 'export const CONTROL_D_BITS = 160;', after: 'export const CONTROL_D_BITS = 124;' },
  { name: 'info() gives away a private exponent', owner: contract,
    before: 'e: key.e.toString() })) };',
    after: 'e: key.e.toString(), d: key.dPriv.toString() })) };' },
  { name: 'info() swaps N and e', owner: contract,
    before: 'const info: WireValue = { keys: keys.map((key) => ({ N: key.N.toString(), e: key.e.toString() })) };',
    after: 'const info: WireValue = { keys: keys.map((key) => ({ N: key.e.toString(), e: key.N.toString() })) };' },
  { name: 'info() gives N in place of c', owner: contract,
    before: '    c: challenge.ciphertext.toString(),\n    prefix:',
    after: '    c: challenge.N.toString(),\n    prefix:' },
  { name: 'info() withholds the prefix', owner: contract,
    before: 'prefix: new TextEncoder().encode(PREFIX),',
    after: 'prefix: new Uint8Array(0),' },
  { name: 'another prefix than the page says', owner: contract,
    before: "export const PREFIX = 'crypto-lab://known-prefix/';",
    after: "export const PREFIX = 'crypto-lab://other-prefix/';" },

  // The limits.
  { name: 'more info calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'info calls are not limited', owner: calls,
    before: 'if (calls > INFO_LIMIT) throw', after: 'if (calls > INFO_LIMIT * 100) throw' },
  { name: 'more reductions than the page says', owner: contract,
    before: 'export const REDUCE_LIMIT = 3;', after: 'export const REDUCE_LIMIT = 4;' },
  { name: 'reductions are not limited', owner: calls,
    before: 'if (reduceCalls > REDUCE_LIMIT) throw', after: 'if (reduceCalls > REDUCE_LIMIT * 100) throw' },
  { name: 'more root searches than the page says', owner: contract,
    before: 'export const ROOTS_LIMIT = 16;', after: 'export const ROOTS_LIMIT = 17;' },
  { name: 'root searches are not limited', owner: calls,
    before: 'if (rootsCalls > ROOTS_LIMIT) throw', after: 'if (rootsCalls > ROOTS_LIMIT * 100) throw' },
  { name: 'all helpers share a limit that is too small', owner: calls,
    before: 'publicLimit: INFO_LIMIT + REDUCE_LIMIT + ROOTS_LIMIT + 1,', after: 'publicLimit: ROOTS_LIMIT + 1,' },
  { name: 'info() ignores a wrong argument', owner: calls,
    before: "if (!isEmpty(argument)) throw new Error('Call oracle.info()", after: "if (isEmpty(null)) throw new Error('Call oracle.info()" },

  // The shape of the answer.
  { name: 'a short answer is accepted', owner: types,
    before: 'if (raw.length !== length) throw', after: 'if (raw.length > length) throw' },
  { name: 'a long answer is accepted', owner: types,
    before: 'if (raw.length !== length) throw', after: 'if (raw.length < length) throw' },
  { name: 'a wrong type is named wrongly', owner: types,
    before: ": typeof raw === 'boolean' ? 'True or False'", after: ": typeof raw === 'boolean' ? 'a number'" },

  // The basis and the polynomial.
  { name: 'a basis with one row is accepted', owner: contract,
    before: 'export const MIN_SIZE = 2;', after: 'export const MIN_SIZE = 1;' },
  { name: 'a larger basis is accepted', owner: contract,
    before: 'export const MAX_SIZE = 6;', after: 'export const MAX_SIZE = 7;' },
  { name: 'longer numbers are accepted', owner: contract,
    before: 'export const MAX_DIGITS = 300;', after: 'export const MAX_DIGITS = 301;' },
  { name: 'the digits of a number are not limited', owner: basis,
    before: 'if (digits > MAX_DIGITS) {', after: 'if (digits > MAX_DIGITS * 100) {' },
  { name: 'the minus sign counts as a digit', owner: basis,
    before: "const digits = value.replace('-', '').length;", after: 'const digits = value.length;' },
  { name: 'numbers need not be decimal text', owner: basis,
    before: "if (typeof value !== 'string' || !DECIMAL.test(value)) {", after: "if (typeof value !== 'string') {" },
  { name: 'spaces and plus signs are accepted', owner: basis,
    before: 'const DECIMAL = /^-?[0-9]+$/;', after: 'const DECIMAL = /^\\s*[-+]?[0-9]+\\s*$/;' },
  { name: 'the basis need not be square', owner: basis,
    before: 'if (row.length !== raw.length) {', after: 'if (row.length === 0) {' },
  { name: 'the number of rows is not checked', owner: basis,
    before: "if (raw.length < MIN_SIZE || raw.length > MAX_SIZE) {\n    throw new Error(`oracle.reduce takes",
    after: "if (raw.length === 0) {\n    throw new Error(`oracle.reduce takes" },
  { name: 'dependent rows are not named', owner: basis,
    before: 'if (determinant(rows) === 0n) {', after: 'if (rows.length === 0) {' },
  { name: 'the length of the polynomial is not checked', owner: polynomial,
    before: "if (raw.length < MIN_SIZE || raw.length > MAX_SIZE) {\n    throw new Error(`oracle.roots takes",
    after: "if (raw.length === 0) {\n    throw new Error(`oracle.roots takes" },
  { name: 'the zero polynomial is not named', owner: polynomial,
    before: 'if (h.every((value) => value === 0n)) {', after: 'if (h.length === 0) {' },
  { name: 'oracle.reduce returns the rows unchanged', owner: lattice,
    before: 'return reduceLLL(readBasis(argument)).B.map((row) => row.map(String));',
    after: 'return readBasis(argument).map((row) => row.map(String));' },
  { name: 'oracle.roots searches a smaller range', owner: lattice,
    before: '1n << BigInt(SUFFIX_BITS), unlimited)', after: '1n << BigInt(SUFFIX_BITS - 8), unlimited)' },

  // The words that the student reads, and the record.
  { name: 'zero bytes are not named', owner: words,
    before: 'if (result.d === 0n) {', after: 'if (result.d < 0n) {' },
  { name: 'the wrong key is named', owner: words,
    before: 'for key number ${index + 1}.', after: 'for key number ${index}.' },
  { name: 'the control key is called weak', owner: words,
    before: 'const place = width === SMALL_D_BITS', after: 'const place = width >= SMALL_D_BITS' },
  { name: 'a recovered message is called wrong', owner: words,
    before: 'if (result.encryptsToC) {', after: 'if (!result.encryptsToC) {' },
  { name: 'the record hides which key was broken', owner: record,
    before: 'returned_d_decrypts: result.decrypts[index]!,', after: 'returned_d_decrypts: result.won,' },
  { name: 'the record forgets the root searches', owner: record,
    before: 'roots_calls: rootsCalls,', after: 'roots_calls: 0,' },
  { name: 'the record names another d', owner: record,
    before: 'returned_d: result.d.toString(),', after: "returned_d: '0'," },
  { name: 'the record gives both keys the bits of the small d', owner: record,
    before: 'private_exponent_bits: bits[index]!,', after: 'private_exponent_bits: SMALL_D_BITS,' },
  { name: 'the record always says that the suffix encrypts to c', owner: record,
    before: 'encrypts_to_c: result.encryptsToC,', after: 'encrypts_to_c: true,' },
  { name: 'the record shows another test message', owner: message,
    before: 'test_message: messages[index]!.toString(),', after: "test_message: '42'," },

  // Added in review: the size of the small-d keys, e in info(), and every root.
  { name: 'the keys of small-d are longer than the page says', owner: keys,
    before: '?? [generateSmallDKey(MODULUS_BITS, SMALL_D_BITS), generateSmallDKey(MODULUS_BITS, CONTROL_D_BITS)];',
    after: '?? [generateSmallDKey(768, SMALL_D_BITS), generateSmallDKey(768, CONTROL_D_BITS)];' },
  { name: 'info() gives another public exponent', owner: contract,
    before: '    e: challenge.e,\n', after: '    e: 65537,\n' },
  { name: 'oracle.roots returns only the first root', owner: lattice,
    before: 'unlimited).roots.map(String);', after: 'unlimited).roots.slice(0, 1).map(String);' },
];
