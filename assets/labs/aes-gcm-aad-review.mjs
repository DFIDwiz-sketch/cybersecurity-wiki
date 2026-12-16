import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const algorithm = 'aes-256-gcm';
const options = { authTagLength: 16 };

function seal(key, nonce, aad, plaintext) {
  const cipher = createCipheriv(algorithm, key, nonce, options);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { nonce, ciphertext, tag: cipher.getAuthTag() };
}

function open(key, aad, record) {
  const { nonce, ciphertext, tag } = record;
  if (nonce.length !== 12 || tag.length !== options.authTagLength) {
    throw new RangeError('Invalid lab record length');
  }

  const decipher = createDecipheriv(algorithm, key, nonce, options);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const pending = decipher.update(ciphertext);
  try {
    const tail = decipher.final();
    return Buffer.concat([pending, tail]);
  } finally {
    // Never return plaintext if final() throws.
    pending.fill(0);
  }
}

function changed(input) {
  const copy = Buffer.from(input);
  copy[0] ^= 1;
  return copy;
}

const key = randomBytes(32);
const nonce = randomBytes(12);
const aad = Buffer.from('format=1|kind=receipt', 'utf8');
const plaintext = Buffer.from('Fictional receipt, total 0.', 'utf8');
const record = seal(key, nonce, aad, plaintext);

const cases = [
  ['matching-inputs', () => assert.deepEqual(open(key, aad, record), plaintext)],
  ['changed-aad', () => assert.throws(() =>
    open(key, Buffer.from('format=2|kind=receipt', 'utf8'), record))],
  ['changed-ciphertext', () => assert.throws(() =>
    open(key, aad, { ...record, ciphertext: changed(record.ciphertext) }))],
  ['changed-tag', () => assert.throws(() =>
    open(key, aad, { ...record, tag: changed(record.tag) }))],
  ['wrong-nonce', () => assert.throws(() =>
    open(key, aad, { ...record, nonce: changed(record.nonce) }))],
  ['wrong-key', () => assert.throws(() => open(changed(key), aad, record))],
  ['truncated-tag', () => assert.throws(() =>
    open(key, aad, { ...record, tag: record.tag.subarray(0, 15) }), RangeError)],
  ['empty-plaintext', () => {
    // An independently generated key for this separate test record.
    const testKey = randomBytes(32);
    const empty = seal(testKey, randomBytes(12), aad, Buffer.alloc(0));
    assert.equal(open(testKey, aad, empty).length, 0);
    assert.throws(() => open(testKey, Buffer.alloc(0), empty));
  }],
];

for (const [name, verify] of cases) {
  verify();
  process.stdout.write(`PASS ${name}\n`);
}
