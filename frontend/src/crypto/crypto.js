const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (value) => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
const hex = (bytes) =>
  [...new Uint8Array(bytes)]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");

// Deterministic JSON serialization: recursively sort object keys before signing/verifying.
export function canonicalJSON(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJSON(value[key])}`)
    .join(",")}}`;
}

export async function sha256(data) {
  return hex(await crypto.subtle.digest("SHA-256", data));
}

async function deriveBackupKey(password, salt, iterations) {
  const material = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// The server only ever receives this derived value, never the password that
// protects the private-key backup.
export async function deriveLoginSecret(email, password) {
  const material = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const salt = enc.encode(`secureshare-auth-v1:${email.trim().toLowerCase()}`);
  return hex(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
      material,
      256,
    ),
  );
}

export async function createKeyMaterial(password) {
  // Generate both pairs concurrently to shorten registration.
  const [encryption, signing] = await Promise.all([
    crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    ),
    crypto.subtle.generateKey(
      {
        name: "RSA-PSS",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    ),
  ]);

  const encPrivate = await crypto.subtle.exportKey(
    "pkcs8",
    encryption.privateKey,
  );
  const signPrivate = await crypto.subtle.exportKey(
    "pkcs8",
    signing.privateKey,
  );
  const encPublic = await crypto.subtle.exportKey("spki", encryption.publicKey);
  const signPublic = await crypto.subtle.exportKey("spki", signing.publicKey);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const iterations = 600000;
  const backupKey = await deriveBackupKey(password, salt, iterations);
  const privateBundle = enc.encode(
    JSON.stringify({
      encryptionPrivate: b64(encPrivate),
      signingPrivate: b64(signPrivate),
    }),
  );
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    backupKey,
    privateBundle,
  );

  return {
    encryptionPublicKey: b64(encPublic),
    signingPublicKey: b64(signPublic),
    encryptedPrivateKeyBackup: {
      salt: b64(salt),
      iv: b64(iv),
      ciphertext: b64(ciphertext),
      iterations,
    },
  };
}

export async function unlockPrivateKeys(backup, password) {
  const key = await deriveBackupKey(
    password,
    unb64(backup.salt),
    backup.iterations,
  );
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(backup.iv) },
    key,
    unb64(backup.ciphertext),
  );
  const bundle = JSON.parse(dec.decode(plaintext));
  const encryptionPrivate = await crypto.subtle.importKey(
    "pkcs8",
    unb64(bundle.encryptionPrivate),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );
  const signingPrivate = await crypto.subtle.importKey(
    "pkcs8",
    unb64(bundle.signingPrivate),
    { name: "RSA-PSS", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return { encryptionPrivate, signingPrivate };
}

// Password change: decrypt the backup with the old password and re-encrypt the same
// private keys under a new salt, IV and password-derived key.
export async function rewrapPrivateKeys(backup, oldPassword, newPassword) {
  const oldKey = await deriveBackupKey(
    oldPassword,
    unb64(backup.salt),
    backup.iterations,
  );
  const bundle = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(backup.iv) },
    oldKey,
    unb64(backup.ciphertext),
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const iterations = 600000;
  const newKey = await deriveBackupKey(newPassword, salt, iterations);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    newKey,
    bundle,
  );
  return {
    salt: b64(salt),
    iv: b64(iv),
    ciphertext: b64(ciphertext),
    iterations,
  };
}

export async function encryptForRecipients(
  file,
  recipients,
  signingPrivate,
  senderId,
) {
  if (!senderId) throw new Error("Sender ID is required.");
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = await file.arrayBuffer();
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    plaintext,
  );
  const rawAes = await crypto.subtle.exportKey("raw", aesKey);

  const wrappedKeys = await Promise.all(
    recipients.map(async (recipient) => {
      const recipientId = String(recipient._id || recipient.id);
      const publicKey = await crypto.subtle.importKey(
        "spki",
        unb64(recipient.encryptionPublicKey),
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["encrypt"],
      );
      const wrapped = await crypto.subtle.encrypt(
        { name: "RSA-OAEP" },
        publicKey,
        rawAes,
      );
      const wrappedKey = b64(wrapped);
      return {
        recipientId,
        wrappedKey,
        wrappedKeySha256: await sha256(unb64(wrappedKey)),
      };
    }),
  );

  const digest = await sha256(ciphertext);
  const manifest = {
    version: 4,
    senderId: String(senderId),
    packageId: crypto.randomUUID(),
    originalName: file.name,
    mimeType: file.type || "application/octet-stream",
    size: file.size,
    iv: b64(iv),
    ciphertextSha256: digest,
    recipientKeyDigests: wrappedKeys
      .map(({ recipientId, wrappedKeySha256 }) => ({
        recipientId,
        wrappedKeySha256,
      }))
      .sort((a, b) => a.recipientId.localeCompare(b.recipientId)),
    createdAt: new Date().toISOString(),
  };
  const canonical = canonicalJSON(manifest);
  const signature = b64(
    await crypto.subtle.sign(
      { name: "RSA-PSS", saltLength: 32 },
      signingPrivate,
      enc.encode(canonical),
    ),
  );
  return {
    ciphertext,
    metadata: { ...manifest, manifest, signature, wrappedKeys },
  };
}

export async function verifySharedFilePackage(
  ciphertext,
  details,
  signingPublicKey,
) {
  const checks = {
    ciphertextDigest: {
      label: "Ciphertext SHA-256 digest",
      passed: false,
      detail: "",
    },
    signature: {
      label: "RSA-PSS digital signature",
      passed: false,
      detail: "",
    },
    wrappedKey: {
      label: "Recipient wrapped-key binding",
      passed: false,
      detail: "",
    },
    metadata: {
      label: "Signed metadata consistency",
      passed: false,
      detail: "",
    },
  };
  try {
    checks.ciphertextDigest.passed =
      (await sha256(ciphertext)) === details.manifest?.ciphertextSha256;
    checks.ciphertextDigest.detail = checks.ciphertextDigest.passed
      ? "Encrypted file matches the digest in the signed manifest."
      : "Encrypted file digest differs from the signed manifest.";
  } catch (e) {
    checks.ciphertextDigest.detail = e.message;
  }
  try {
    const key = await crypto.subtle.importKey(
      "spki",
      unb64(signingPublicKey),
      { name: "RSA-PSS", hash: "SHA-256" },
      false,
      ["verify"],
    );
    checks.signature.passed = await crypto.subtle.verify(
      { name: "RSA-PSS", saltLength: 32 },
      key,
      unb64(details.signature),
      enc.encode(canonicalJSON(details.manifest)),
    );
    checks.signature.detail = checks.signature.passed
      ? "Signature matches the exact canonical manifest for this public key."
      : "Signature does not match the manifest.";
  } catch (e) {
    checks.signature.detail = e.message || "Signature verification failed.";
  }
  try {
    const rid = String(details.recipientId || "");
    const wrappedDigest = await sha256(unb64(details.wrappedKey));
    const entry = details.manifest?.recipientKeyDigests?.find(
      (x) => x.recipientId === rid,
    );
    checks.wrappedKey.passed = Boolean(
      entry && entry.wrappedKeySha256 === wrappedDigest,
    );
    checks.wrappedKey.detail = checks.wrappedKey.passed
      ? "Recipient AES-key envelope is covered by the sender signature."
      : "Recipient AES-key envelope is missing or modified.";
  } catch (e) {
    checks.wrappedKey.detail =
      e.message || "Could not verify recipient key envelope.";
  }
  const m = details.manifest || {};
  checks.metadata.passed =
    m.senderId === String(details.owner?.id) &&
    details.originalName === m.originalName &&
    details.mimeType === m.mimeType &&
    details.size === m.size &&
    details.iv === m.iv &&
    details.ciphertextSha256 === m.ciphertextSha256;
  checks.metadata.detail = checks.metadata.passed
    ? "Displayed metadata matches the signed manifest."
    : "Displayed metadata differs from the signed manifest.";
  return {
    checks,
    signatureValid: checks.signature.passed,
    packageValid: Object.values(checks).every((x) => x.passed),
    algorithm: "RSA-PSS",
    hash: "SHA-256",
    keySize: 3072,
    saltLength: 32,
    manifest: details.manifest,
    signature: details.signature,
  };
}

export async function decryptSharedFile(
  ciphertext,
  details,
  encryptionPrivate,
  signingPublicKey,
) {
  const digest = await sha256(ciphertext);
  if (digest !== details.manifest.ciphertextSha256)
    throw new Error(
      "Ciphertext fingerprint mismatch: file may have been modified.",
    );
  const verifyKey = await crypto.subtle.importKey(
    "spki",
    unb64(signingPublicKey),
    { name: "RSA-PSS", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: 32 },
    verifyKey,
    unb64(details.signature),
    enc.encode(canonicalJSON(details.manifest)),
  );
  if (!valid)
    throw new Error(
      "Digital signature verification failed. Do not trust this file.",
    );

  const recipientId = String(details.recipientId || "");
  const wrappedKeyDigest = await sha256(unb64(details.wrappedKey));
  const signedRecipientEntry = details.manifest.recipientKeyDigests?.find(
    (x) => x.recipientId === recipientId,
  );
  if (
    !signedRecipientEntry ||
    signedRecipientEntry.wrappedKeySha256 !== wrappedKeyDigest
  ) {
    throw new Error(
      "WRAPPED KEY TAMPERING DETECTED: this recipient key is not covered by the sender signature.",
    );
  }
  if (
    details.manifest.senderId !== String(details.owner?.id) ||
    details.originalName !== details.manifest.originalName ||
    details.mimeType !== details.manifest.mimeType ||
    details.size !== details.manifest.size ||
    details.iv !== details.manifest.iv ||
    details.ciphertextSha256 !== details.manifest.ciphertextSha256
  ) {
    throw new Error(
      "SIGNED METADATA MISMATCH: file metadata differs from the signed manifest.",
    );
  }
  const rawAes = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    encryptionPrivate,
    unb64(details.wrappedKey),
  );
  const aesKey = await crypto.subtle.importKey(
    "raw",
    rawAes,
    "AES-GCM",
    false,
    ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(details.manifest.iv) },
    aesKey,
    ciphertext,
  );
  return new Blob([plaintext], {
    type: details.manifest.mimeType || "application/octet-stream",
  });
}

export function fingerprint(publicKeyBase64) {
  return sha256(unb64(publicKeyBase64));
}
