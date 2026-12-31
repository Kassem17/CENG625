// Attack lab. Needs MongoDB and the backend running.  Usage: npm run attacks
// Uses the app's real crypto.js and trustStore.js against the real API.
// The UI's "sender/recipient must be trusted" gate is reproduced by calling the same trustStore functions.
import nodeCrypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { startProxy } from './proxy.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const appSrc = path.resolve(process.env.APP_SRC || path.join(here, '../src'));
const load = (f) => import(pathToFileURL(path.join(appSrc, 'crypto', f)).href);
const store = new Map();
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
const C = await load('crypto.js');
const T = await load('trustStore.js');
const API = process.env.API_ORIGIN || 'http://127.0.0.1:5000';
const b64 = (x) => Buffer.from(x).toString('base64');
const unb64 = (x) => Buffer.from(x, 'base64');
const results = [];

async function call(base, url, { token, json, form, bytes } = {}) {
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  if (json) headers['content-type'] = 'application/json';
  const res = await fetch(base + url, {
    method: json || form ? 'POST' : 'GET', headers, body: json ? JSON.stringify(json) : form,
  });
  const data = bytes && res.ok ? new Uint8Array(await res.arrayBuffer()) : await res.json();
  return { status: res.status, ok: res.ok, data };
}
const must = (r) => { if (!r.ok) throw new Error(`${r.status} ${JSON.stringify(r.data)}`); return r.data; };
const loginValue = (email, pw) => (C.deriveLoginSecret ? C.deriveLoginSecret(email, pw) : pw);

async function makeUser(name) {
  const email = `${name}.${Date.now()}@lab.test`;
  const password = `${name}-very-secret-password`;
  const keys = await C.createKeyMaterial(password);
  const { token, user } = must(await call(API, '/api/auth/register', {
    json: { name, email, password: await loginValue(email, password), ...keys },
  }));
  return { ...user, token, password, private: await C.unlockPrivateKeys(user.encryptedPrivateKeyBackup, password) };
}
const fileOf = (text, name) => Object.assign(new Blob([text], { type: 'text/plain' }), { name });
function formOf({ ciphertext, metadata }) {
  const form = new FormData();
  form.append('ciphertext', new Blob([ciphertext]), 'encrypted.bin');
  form.append('metadata', JSON.stringify(metadata));
  return form;
}
const encrypt = (text, name, to, from) =>
  C.encryptForRecipients(fileOf(text, name), [to], from.private.signingPrivate, from.id);

// The receiving client. pin=false models a careless app that accepts any public key it is given.
async function receive(base, who, id, { pin = true } = {}) {
  const { file } = must(await call(base, `/api/files/${id}`, { token: who.token }));
  const bytes = must(await call(base, `/api/files/${id}/ciphertext`, { token: who.token, bytes: true }));
  const signingKey = pin ? await T.requireTrustedSender(file.owner, file.owner.id) : file.owner.signingPublicKey;
  const blob = await C.decryptSharedFile(bytes, file, who.private.encryptionPrivate, signingKey);
  return { name: file.manifest.originalName, text: await blob.text() };
}
async function rejects(fn) {
  try { return { blocked: false, detail: await fn() }; } catch (e) { return { blocked: true, detail: e.message || e.name }; }
}
function report(title, action, { blocked, detail }, consequence) {
  results.push({ attack: title, result: blocked ? 'BLOCKED' : 'SUCCEEDED' });
  console.log(`\n=== ${results.length}. ${title} ===\nOscar does : ${action}`);
  console.log(`Result     : ${blocked ? 'ATTACK FAILED (blocked)' : 'ATTACK PASSED'}`);
  console.log(`Evidence   : ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`);
  console.log(`If it passed: ${consequence}`);
}

console.log('Creating Alice, Bob and Mallory (RSA-3072 keys, takes a few seconds)...');
const alice = await makeUser('alice');
const bob = await makeUser('bob');
const mallory = await makeUser('mallory');
// Alice and Bob compared fingerprints out of band (in person or by phone).
const aliceFp = await C.fingerprint(alice.signingPublicKey);
T.saveTrustedSigningKey(alice.id, aliceFp, aliceFp);
const bobFp = await T.getRecipientFingerprints(bob);

const SECRET = 'Salary report: the bonus is 5000 USD';
const sent = await encrypt(SECRET, 'report.txt', bob, alice);

// 1. Eavesdropping on the upload
let wire;
let proxy = await startProxy(API, { request: (req, body) => { if (req.url === '/api/files') wire = body; } });
const { file } = must(await call(proxy.url, '/api/files', { token: alice.token, form: formOf(sent) }));
proxy.close();
const clean = await receive(API, bob, file.id);
if (clean.text !== SECRET) throw new Error('Normal transfer failed');
console.log('Normal transfer: Bob decrypted exactly what Alice sent.');
report('Eavesdropping', 'records the whole upload and searches it for the secret text',
  { blocked: !wire.includes(SECRET), detail: `secret found: ${wire.includes(SECRET)}; filename visible: ${wire.includes('report.txt')}` },
  'Oscar would read the file. (Filename, size and recipient ID ARE visible without HTTPS.)');

// 2-4. Tampering on the download path
const tamperDownload = async (title, action, hook, consequence) => {
  const p = await startProxy(API, { response: hook });
  report(title, action, await rejects(() => receive(p.url, bob, file.id)), consequence);
  p.close();
};
const edit = (fn) => (req, body) => {
  if (!/\/files\/[a-f0-9]{24}$/.test(req.url)) return body;
  const data = JSON.parse(body); fn(data.file); return Buffer.from(JSON.stringify(data));
};
await tamperDownload('Modify the encrypted file', 'flips 1 bit of the ciphertext during download',
  (req, body) => { if (req.url.endsWith('/ciphertext')) body[0] ^= 1; return body; },
  'Bob would accept altered contents, e.g. a changed amount.');
await tamperDownload('Rename the file', 'changes report.txt to virus.exe',
  edit((f) => { f.originalName = f.manifest.originalName = 'virus.exe'; }),
  'Bob would save a file under a dangerous name.');
await tamperDownload('Swap the wrapped AES key', "replaces Bob's encrypted AES key",
  edit((f) => { f.wrappedKey = b64(nodeCrypto.randomBytes(384)); }),
  "Bob's client would use a key chosen by Oscar.");

// 5. Tampering on the upload path
proxy = await startProxy(API, {
  request: (req, body) => {
    if (req.url === '/api/files') body[body.indexOf('\r\n\r\n', body.indexOf('encrypted.bin')) + 4] ^= 1;
    return body;
  },
});
const up = await call(proxy.url, '/api/files', { token: alice.token, form: formOf(await encrypt(SECRET, 'report.txt', bob, alice)) });
proxy.close();
report('Modify during upload', "flips 1 bit of Alice's upload", { blocked: !up.ok, detail: `HTTP ${up.status}: ${up.data.message || 'stored'}` },
  'The server would store a corrupted file under Alice\'s name.');

// 6. Forged file with a substituted sender key
const forged = await C.encryptForRecipients(fileOf('Please send the money to account OSCAR-999', 'report.txt'),
  [bob], mallory.private.signingPrivate, alice.id);
const forgedHook = (req, body) => {
  if (req.url.endsWith('/ciphertext')) return Buffer.from(forged.ciphertext);
  return edit((f) => {
    Object.assign(f, forged.metadata, { wrappedKey: forged.metadata.wrappedKeys[0].wrappedKey });
    f.owner.signingPublicKey = mallory.signingPublicKey;
  })(req, body);
};
for (const pin of [true, false]) {
  const p = await startProxy(API, { response: forgedHook });
  report(`Forge a file as "Alice" (${pin ? 'fingerprint pinned' : 'NO fingerprint check'})`,
    'sends his own file, signature and public key in place of Alice\'s',
    await rejects(() => receive(p.url, bob, file.id, { pin })),
    'Bob believes a fake instruction really came from Alice.');
  p.close();
}

// Genuine key while Bob checks the sender, attacker key and file when he presses Decrypt.
{
  let seen = 0;
  const p = await startProxy(API, {
    response: (req, body) => {
      if (/\/files\/[a-f0-9]{24}$/.test(req.url) && ++seen === 1) return body;
      return forgedHook(req, body);
    },
  });
  must(await call(p.url, `/api/files/${file.id}`, { token: bob.token }));   // dialog opens
  report('Swap the sender key after the fingerprint check', 'sends the real key first, then his own key and file',
    await rejects(() => receive(p.url, bob, file.id)), 'A forged file is opened even though Bob verified Alice.');
  p.close();
}

// 7. Substituted recipient public key
for (const pin of [true, false]) {
  let captured;
  const p = await startProxy(API, {
    request: (req, body) => { if (req.url === '/api/files') captured = body; },
    response: (req, body) => {
      if (!req.url.startsWith('/api/users/search')) return body;
      const data = JSON.parse(body); data.users[0].encryptionPublicKey = mallory.encryptionPublicKey;
      return Buffer.from(JSON.stringify(data));
    },
  });
  const outcome = await rejects(async () => {
    const found = must(await call(p.url, `/api/users/search?q=${encodeURIComponent(bob.email)}`, { token: alice.token })).users[0];
    if (pin && !T.saveTrustedKeyPair(bob.id, await T.getRecipientFingerprints(found), bobFp.encryption, bobFp.signing)) {
      throw new Error("Fingerprint mismatch: Alice's client refused to encrypt, nothing was sent");
    }
    must(await call(p.url, '/api/files', { token: alice.token, form: formOf(await encrypt(SECRET, 'report.txt', found, alice)) }));
    // Oscar decrypts the captured upload with HIS private key.
    const request = new Response(captured, { headers: { 'content-type': `multipart/form-data; boundary=${captured.toString('latin1', 2, captured.indexOf('\r\n'))}` } });
    const form = await request.formData();
    const meta = JSON.parse(form.get('metadata'));
    const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, mallory.private.encryptionPrivate, unb64(meta.wrappedKeys[0].wrappedKey));
    const aes = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(meta.iv) }, aes, await form.get('ciphertext').arrayBuffer());
    return `Oscar read: "${Buffer.from(plain)}"`;
  });
  p.close();
  report(`Fake recipient key (${pin ? 'fingerprint checked' : 'NO fingerprint check'})`,
    "replaces Bob's public key with his own when Alice searches for Bob", outcome,
    'Total loss of confidentiality: Oscar reads the file.');
}

// 8. Replay of a captured upload
const replay = await call(API, '/api/files', { token: alice.token, form: formOf(sent) });
report('Replay the upload', "resends Alice's captured request (with her captured token)",
  { blocked: !replay.ok, detail: `HTTP ${replay.status}: ${replay.data.message || 'stored a second copy'}` },
  'Bob receives duplicates, e.g. the same payment order twice.');

// 9. Steal the password from the login, then unlock the private keys
let login;
proxy = await startProxy(API, { request: (req, body) => { if (req.url === '/api/auth/login') login = JSON.parse(body); } });
const session = must(await call(proxy.url, '/api/auth/login', { json: { email: bob.email, password: await loginValue(bob.email, bob.password) } }));
proxy.close();
report('Unlock private keys with sniffed login', "reads Bob's login request and key backup, then tries to decrypt the backup",
  await rejects(async () => {
    await C.unlockPrivateKeys(session.user.encryptedPrivateKeyBackup, login.password);
    return "Oscar now holds Bob's private keys";
  }),
  "Oscar decrypts every file ever sent to Bob and can sign as Bob. (The sniffed value can still log in, so HTTPS is required.)");

// Why integrity matters: the same edit on unauthenticated AES-CTR
const key = nodeCrypto.randomBytes(32), iv = nodeCrypto.randomBytes(16);
const ctr = nodeCrypto.createCipheriv('aes-256-ctr', key, iv).update('PAY 100 USD');
ctr[4] ^= '1'.charCodeAt(0) ^ '9'.charCodeAt(0);
console.log(`\nDemo: with AES-CTR and no tag, Oscar turns "PAY 100 USD" into "${nodeCrypto.createDecipheriv('aes-256-ctr', key, iv).update(ctr)}" without the key.`);

console.log('\nSUMMARY'); console.table(results);
const unexpected = results.filter((r) => (r.result === 'SUCCEEDED') !== r.attack.includes('NO fingerprint'));
console.log(unexpected.length ? `${unexpected.length} unexpected result(s).` : 'All protections behaved as expected (the two "NO fingerprint check" cases are meant to succeed).');
process.exitCode = unexpected.length ? 1 : 0;
