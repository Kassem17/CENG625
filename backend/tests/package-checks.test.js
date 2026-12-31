// Tests the backend's own security checks (the same functions the controllers call).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  accessRole, canonicalJSON, isRsa3072PublicKey, manifestMatchesUpload, sha256Hex,
  verifyManifestSignature, wrappedKeysMatchManifest
} from '../src/utils/packageChecks.js';
import { errorHandler } from '../src/middleware/errors.js';

const pair = modulusLength => crypto.generateKeyPairSync('rsa', { modulusLength });
const spki = key => key.export({ type: 'spki', format: 'der' }).toString('base64');
const signer = pair(3072);
const sign = manifest => crypto.sign('sha256', Buffer.from(canonicalJSON(manifest)),
  { key: signer.privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }).toString('base64');

const upload = () => {
  const data = { originalName: 'a.txt', mimeType: 'text/plain', size: 3, iv: 'aXZpdml2aXY=', ciphertextSha256: 'a'.repeat(64) };
  return { ...data, manifest: { version: 4, senderId: 'alice', ...data } };
};

test('only RSA-3072 public keys are accepted', () => {
  assert.equal(isRsa3072PublicKey(spki(signer.publicKey)), true);
  assert.equal(isRsa3072PublicKey(spki(pair(2048).publicKey)), false);
  assert.equal(isRsa3072PublicKey('not a key'), false);
});

test('signed manifest must match the upload and the logged-in sender', () => {
  assert.equal(manifestMatchesUpload(upload(), 'alice'), true);
  assert.equal(manifestMatchesUpload(upload(), 'mallory'), false);
  assert.equal(manifestMatchesUpload({ ...upload(), originalName: 'virus.exe' }, 'alice'), false);
});

test('manifest signature is rejected after any change', () => {
  const { manifest } = upload();
  const signature = sign(manifest);
  assert.equal(verifyManifestSignature(manifest, signature, spki(signer.publicKey)), true);
  assert.equal(verifyManifestSignature({ ...manifest, size: 4 }, signature, spki(signer.publicKey)), false);
  assert.equal(verifyManifestSignature(manifest, signature, spki(pair(3072).publicKey)), false);
});

test('a swapped or added wrapped key is detected', () => {
  const wrappedKey = crypto.randomBytes(384).toString('base64');
  const signed = [{ recipientId: 'bob', wrappedKeySha256: sha256Hex(Buffer.from(wrappedKey, 'base64')) }];
  assert.equal(wrappedKeysMatchManifest([{ recipientId: 'bob', wrappedKey }], signed), true);
  assert.equal(wrappedKeysMatchManifest([{ recipientId: 'bob', wrappedKey: crypto.randomBytes(384).toString('base64') }], signed), false);
  assert.equal(wrappedKeysMatchManifest([{ recipientId: 'bob', wrappedKey }, { recipientId: 'eve', wrappedKey }], signed), false);
});

test('access control: owner, recipient, stranger, revoked and deleted', () => {
  const file = { owner: 'alice', wrappedKeys: [{ recipient: 'bob' }], revokedRecipients: [], deletedAt: null };
  assert.equal(accessRole(file, 'alice'), 'owner');
  assert.equal(accessRole(file, 'bob'), 'recipient');
  assert.equal(accessRole(file, 'charlie'), null);
  assert.equal(accessRole({ ...file, revokedRecipients: ['bob'] }, 'bob'), null);
  assert.equal(accessRole({ ...file, deletedAt: new Date() }, 'alice'), null);
});

test('invalid input is answered with 400, not 500', () => {
  for (const name of ['ZodError', 'CastError', 'SyntaxError']) {
    let status;
    const res = { status(code) { status = code; return this; }, json() {} };
    errorHandler(Object.assign(new Error('bad'), { name }), {}, res);
    assert.equal(status, 400, name);
  }
});
