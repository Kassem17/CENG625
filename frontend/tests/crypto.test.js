import nodeCrypto from "node:crypto";
import test from "node:test";
import assert from "node:assert/strict";
const {
  createKeyMaterial,
  unlockPrivateKeys,
  encryptForRecipients,
  decryptSharedFile,
  verifySharedFilePackage,
  fingerprint,
  canonicalJSON,
} = await import("../src/crypto/crypto.js");

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

test("AES-GCM + RSA-OAEP + RSA-PSS end-to-end and tamper rejection", async () => {
  const sender = await createKeyMaterial("SecureShare-demo-password-2026");
  const senderPrivate = await unlockPrivateKeys(
    sender.encryptedPrivateKeyBackup,
    "SecureShare-demo-password-2026",
  );

  const bobPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const bobSpki = await crypto.subtle.exportKey("spki", bobPair.publicKey);
  const bobPkcs8 = await crypto.subtle.exportKey("pkcs8", bobPair.privateKey);
  const bobPrivate = await crypto.subtle.importKey(
    "pkcs8",
    bobPkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );

  const originalText =
    "SecureShare cryptography verification test — confidential message.";
  const file = new Blob([originalText], { type: "text/plain" });
  Object.defineProperty(file, "name", { value: "proof.txt" });
  const result = await encryptForRecipients(
    file,
    [
      {
        id: "bob-test-id",
        encryptionPublicKey: b64(bobSpki),
      },
    ],
    senderPrivate.signingPrivate,
    "alice-test-id",
  );

  const recipient = result.metadata.wrappedKeys[0];
  const nodeSigningKey = nodeCrypto.createPublicKey({
    key: Buffer.from(sender.signingPublicKey, "base64"),
    format: "der",
    type: "spki",
  });
  assert.equal(
    nodeCrypto.verify(
      "sha256",
      Buffer.from(canonicalJSON(result.metadata.manifest)),
      {
        key: nodeSigningKey,
        padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32,
      },
      Buffer.from(result.metadata.signature, "base64"),
    ),
    true,
    "Node backend must verify the browser-generated RSA-PSS signature",
  );
  const details = {
    ...result.metadata,
    owner: { id: "alice-test-id" },
    recipientId: "bob-test-id",
    wrappedKey: recipient.wrappedKey,
  };
  const signatureReport = await verifySharedFilePackage(
    result.ciphertext,
    details,
    sender.signingPublicKey,
  );
  assert.equal(signatureReport.signatureValid, true);
  assert.equal(signatureReport.packageValid, true);
  assert.ok(
    Object.values(signatureReport.checks).every((check) => check.passed),
  );

  const plaintext = await decryptSharedFile(
    result.ciphertext,
    details,
    bobPrivate,
    sender.signingPublicKey,
  );
  assert.equal(
    await plaintext.text(),
    originalText,
    "recipient must recover exact original plaintext",
  );

  const tamperedCiphertext = new Uint8Array(result.ciphertext.slice(0));
  tamperedCiphertext[0] ^= 1;
  await assert.rejects(
    () =>
      decryptSharedFile(
        tamperedCiphertext,
        details,
        bobPrivate,
        sender.signingPublicKey,
      ),
    /fingerprint mismatch/,
  );

  const tamperedManifest = {
    ...details,
    manifest: { ...details.manifest, originalName: "attacker.txt" },
  };
  await assert.rejects(
    () =>
      decryptSharedFile(
        result.ciphertext,
        tamperedManifest,
        bobPrivate,
        sender.signingPublicKey,
      ),
    /Digital signature verification failed/,
  );

  const alteredSignature = {
    ...details,
    signature: b64(crypto.getRandomValues(new Uint8Array(384))),
  };
  await assert.rejects(
    () =>
      decryptSharedFile(
        result.ciphertext,
        alteredSignature,
        bobPrivate,
        sender.signingPublicKey,
      ),
    /Digital signature verification failed/,
  );

  const wrongPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  await assert.rejects(() =>
    decryptSharedFile(
      result.ciphertext,
      details,
      wrongPair.privateKey,
      sender.signingPublicKey,
    ),
  );

  const tamperedWrappedKey = {
    ...details,
    wrappedKey: b64(crypto.getRandomValues(new Uint8Array(384))),
  };
  await assert.rejects(
    () =>
      decryptSharedFile(
        result.ciphertext,
        tamperedWrappedKey,
        bobPrivate,
        sender.signingPublicKey,
      ),
    /WRAPPED KEY TAMPERING DETECTED/,
  );

  await assert.rejects(
    () =>
      unlockPrivateKeys(
        sender.encryptedPrivateKeyBackup,
        "Wrong-password-for-test",
      ),
    /decrypt|operation|authentication|data/i,
  );
});

test("private-key backup is encrypted and password protected", async () => {
  const material = await createKeyMaterial(
    "SecureShare-private-backup-test-password",
  );
  assert.deepEqual(
    Object.keys(material).sort(),
    [
      "encryptedPrivateKeyBackup",
      "encryptionPublicKey",
      "signingPublicKey",
    ].sort(),
    "registration output must not contain unlocked private-key objects",
  );
  const backup = material.encryptedPrivateKeyBackup;
  assert.equal(
    Buffer.from(backup.salt, "base64").length,
    16,
    "backup uses a random 16-byte salt",
  );
  assert.equal(
    Buffer.from(backup.iv, "base64").length,
    12,
    "AES-GCM uses a 12-byte nonce",
  );
  assert.equal(
    backup.iterations,
    600000,
    "PBKDF2 iteration count is explicitly recorded",
  );
  assert.ok(
    Buffer.from(backup.ciphertext, "base64").length > 32,
    "private-key bundle is represented as ciphertext",
  );
  await assert.rejects(
    () => unlockPrivateKeys(backup, "incorrect-password-for-backup-test"),
    /decrypt|operation|authentication|data/i,
  );
  const unlocked = await unlockPrivateKeys(
    backup,
    "SecureShare-private-backup-test-password",
  );
  assert.ok(unlocked.encryptionPrivate);
  assert.ok(unlocked.signingPrivate);
});

test("public-key fingerprint is a 64-character SHA-256 hex digest", async () => {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
  const value = await fingerprint(b64(spki));
  assert.match(value, /^[a-f0-9]{64}$/);
});

test("fingerprint trust pin requires both independently supplied key fingerprints and detects key changes", async () => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (key) => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => store.set(key, value),
  };
  const { saveTrustedKeyPair, isKeyPairTrusted } =
    await import("../src/crypto/trustStore.js");
  const current = { encryption: "a".repeat(64), signing: "b".repeat(64) };
  assert.equal(
    saveTrustedKeyPair("recipient-1", current, "a".repeat(64), "c".repeat(64)),
    false,
    "a mismatched signing fingerprint must not be trusted",
  );
  assert.equal(isKeyPairTrusted("recipient-1", current), false);
  assert.equal(
    saveTrustedKeyPair("recipient-1", current, "A".repeat(64), "B".repeat(64)),
    true,
  );
  assert.equal(isKeyPairTrusted("recipient-1", current), true);
  assert.equal(
    isKeyPairTrusted("recipient-1", { ...current, encryption: "c".repeat(64) }),
    false,
    "a changed public key must invalidate the previous trust pin",
  );
  delete globalThis.localStorage;
});

test("canonical JSON is independent of object insertion order", () => {
  const a = { z: 1, nested: { b: true, a: "x" }, list: [{ y: 2, x: 1 }] };
  const b = { list: [{ x: 1, y: 2 }], nested: { a: "x", b: true }, z: 1 };
  assert.equal(canonicalJSON(a), canonicalJSON(b));
});

test("sender signing-key trust pin rejects mismatches and detects key changes", async () => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (key) => store.get(key) || null,
    setItem: (key, value) => store.set(key, value),
  };
  const { saveTrustedSigningKey, isSigningKeyTrusted } =
    await import("../src/crypto/trustStore.js");
  const fp = "d".repeat(64);
  assert.equal(saveTrustedSigningKey("alice-id", fp, "e".repeat(64)), false);
  assert.equal(isSigningKeyTrusted("alice-id", fp), false);
  assert.equal(saveTrustedSigningKey("alice-id", fp, fp.toUpperCase()), true);
  assert.equal(isSigningKeyTrusted("alice-id", fp), true);
  assert.equal(isSigningKeyTrusted("alice-id", "f".repeat(64)), false);
  delete globalThis.localStorage;
});

test("login secret differs from the password and is bound to the email", async () => {
  const { deriveLoginSecret } = await import("../src/crypto/crypto.js");
  const a = await deriveLoginSecret("A@x.com", "correct horse battery");
  assert.match(a, /^[a-f0-9]{64}$/);
  assert.equal(a, await deriveLoginSecret("a@x.com", "correct horse battery"));
  assert.notEqual(
    a,
    await deriveLoginSecret("b@x.com", "correct horse battery"),
  );
});

test("sender key is re-checked against the pin on the response being decrypted", async () => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
  };
  const T = await import("../src/crypto/trustStore.js");
  const alice = await createKeyMaterial("alice-password-123");
  const oscar = await createKeyMaterial("oscar-password-123");
  const fp = await fingerprint(alice.signingPublicKey);
  T.saveTrustedSigningKey("alice", fp, fp);
  assert.equal(
    await T.requireTrustedSender(
      { id: "alice", signingPublicKey: alice.signingPublicKey },
      "alice",
    ),
    alice.signingPublicKey,
  );
  await assert.rejects(
    () =>
      T.requireTrustedSender(
        { id: "alice", signingPublicKey: oscar.signingPublicKey },
        "alice",
      ),
    /not trusted/,
  );
  await assert.rejects(
    () =>
      T.requireTrustedSender(
        { id: "oscar", signingPublicKey: alice.signingPublicKey },
        "alice",
      ),
    /not trusted/,
  );
  T.setTrustScope("another-account");
  assert.equal(
    T.isSigningKeyTrusted("alice", fp),
    false,
    "pins are not shared between accounts",
  );
  T.setTrustScope(null);
  delete globalThis.localStorage;
});

test("password change re-encrypts the same private keys", async () => {
  const { rewrapPrivateKeys } = await import("../src/crypto/crypto.js");
  const user = await createKeyMaterial("old-password-123");
  const next = await rewrapPrivateKeys(
    user.encryptedPrivateKeyBackup,
    "old-password-123",
    "new-password-456",
  );
  assert.notEqual(next.salt, user.encryptedPrivateKeyBackup.salt);
  assert.ok((await unlockPrivateKeys(next, "new-password-456")).signingPrivate);
  await assert.rejects(() => unlockPrivateKeys(next, "old-password-123"));
  await assert.rejects(() =>
    rewrapPrivateKeys(next, "wrong-password-000", "x-password-789"),
  );
});
