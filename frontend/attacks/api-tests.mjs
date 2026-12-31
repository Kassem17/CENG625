// Invalid-input and access-control tests against the running API.  Usage: npm run test:api
// Use a test database. Restart the backend first if you have hit a rate limit.
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const C = await import(pathToFileURL(path.join(here, '../src/crypto/crypto.js')).href);
const API = process.env.API_ORIGIN || 'http://127.0.0.1:5000';
const results = [];

async function call(method, url, { token, json, form, raw } = {}) {
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  if (json || raw) headers['content-type'] = 'application/json';
  const res = await fetch(API + url, { method, headers, body: raw ?? (json ? JSON.stringify(json) : form) });
  return { status: res.status, data: await res.json().catch(() => null) };
}
function check(name, expected, { status }) {
  results.push({ case: name, expected, actual: status, result: status === expected ? 'PASS' : 'FAIL' });
}
async function makeUser(name) {
  const email = `${name}.${Date.now()}@lab.test`;
  const password = `${name}-test-password`;
  const keys = await C.createKeyMaterial(password);
  const body = { name, email, password: await C.deriveLoginSecret(email, password), ...keys };
  const res = await call('POST', '/api/auth/register', { json: body });
  if (res.status !== 201) throw new Error(`register failed: ${res.status} ${JSON.stringify(res.data)}`);
  return { ...res.data.user, token: res.data.token, password, body, private: await C.unlockPrivateKeys(keys.encryptedPrivateKeyBackup, password) };
}
function formOf({ ciphertext, metadata }) {
  const form = new FormData();
  form.append('ciphertext', new Blob([ciphertext]), 'encrypted.bin');
  form.append('metadata', typeof metadata === 'string' ? metadata : JSON.stringify(metadata));
  return form;
}

const alice = await makeUser('alice');
const bob = await makeUser('bob');
const charlie = await makeUser('charlie');
const file = Object.assign(new Blob(['test content'], { type: 'text/plain' }), { name: 'note.txt' });
const pack = await C.encryptForRecipients(file, [bob], alice.private.signingPrivate, alice.id);
const upload = await call('POST', '/api/files', { token: alice.token, form: formOf(pack) });
check('Valid upload', 201, upload);
const url = `/api/files/${upload.data.file.id}`;

check('Download without a token', 401, await call('GET', `${url}/ciphertext`));
check('Download with a forged token', 401, await call('GET', `${url}/ciphertext`, { token: 'x.y.z' }));
check('Download as a non-recipient', 403, await call('GET', `${url}/ciphertext`, { token: charlie.token }));
check('Revoke by someone who is not the owner', 404, await call('POST', `${url}/revoke`, { token: charlie.token, json: { recipientId: bob.id } }));
check('Malformed file ID', 400, await call('GET', '/api/files/not-an-id', { token: alice.token }));
check('Body that is not JSON', 400, await call('POST', '/api/auth/login', { raw: '{broken' }));
check('Register with invalid fields', 400, await call('POST', '/api/auth/register', { json: { email: 'nope' } }));
check('Register an existing email', 409, await call('POST', '/api/auth/register', { json: alice.body }));
check('Login with a wrong password', 401, await call('POST', '/api/auth/login', { json: { email: alice.email, password: '0'.repeat(64) } }));
check('Upload with metadata that is not JSON', 400, await call('POST', '/api/files', { token: alice.token, form: formOf({ ciphertext: pack.ciphertext, metadata: '{broken' }) }));
check('Upload with no recipient', 400, await call('POST', '/api/files', { token: alice.token, form: formOf({ ciphertext: pack.ciphertext, metadata: { ...pack.metadata, wrappedKeys: [] } }) }));
check('Upload above the size limit', 413, await call('POST', '/api/files', { token: alice.token, form: formOf({ ciphertext: new Uint8Array(51 * 1024 * 1024), metadata: pack.metadata }) }));

check('Download as the recipient', 200, { status: (await fetch(`${API}${url}/ciphertext`, { headers: { authorization: `Bearer ${bob.token}` } })).status });
check('Owner revokes the recipient', 200, await call('POST', `${url}/revoke`, { token: alice.token, json: { recipientId: bob.id } }));
check('Download after revocation', 403, await call('GET', `${url}/ciphertext`, { token: bob.token }));
check('Delete by someone who is not the owner', 404, await call('DELETE', url, { token: charlie.token }));
check('Owner deletes the file', 200, await call('DELETE', url, { token: alice.token }));
check('Download after deletion', 404, await call('GET', `${url}/ciphertext`, { token: alice.token }));
check('Replay of a deleted package', 409, await call('POST', '/api/files', { token: alice.token, form: formOf(pack) }));

const newPassword = 'bob-new-password-456';
const change = {
  currentPassword: await C.deriveLoginSecret(bob.email, bob.password),
  newPassword: await C.deriveLoginSecret(bob.email, newPassword),
  encryptedPrivateKeyBackup: await C.rewrapPrivateKeys(bob.encryptedPrivateKeyBackup, bob.password, newPassword),
};
check('Password change with a wrong current password', 403, await call('POST', '/api/auth/password', { token: bob.token, json: { ...change, currentPassword: '0'.repeat(64) } }));
check('Password change', 200, await call('POST', '/api/auth/password', { token: bob.token, json: change }));
check('Old session after password change', 401, await call('GET', '/api/auth/me', { token: bob.token }));

console.table(results);
const failed = results.filter(r => r.result === 'FAIL').length;
console.log(`${results.length - failed} of ${results.length} passed.`);
process.exitCode = failed ? 1 : 0;
