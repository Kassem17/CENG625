// Pure security checks used by the controllers. Only node:crypto, so they are unit-testable.
import crypto from 'node:crypto';

// Must match frontend/src/crypto/crypto.js canonicalJSON for RSA-PSS signatures.
export function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJSON(value[key])}`).join(',')}}`;
}

export const sha256Hex = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

// Accept only the key profile the client generates: RSA-3072 with e = 65537, DER SPKI in Base64.
export function isRsa3072PublicKey(base64) {
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(base64, 'base64'), format: 'der', type: 'spki' });
    return key.asymmetricKeyType === 'rsa' &&
      key.asymmetricKeyDetails.modulusLength === 3072 &&
      key.asymmetricKeyDetails.publicExponent === 65537n;
  } catch {
    return false;
  }
}

export function manifestMatchesUpload(data, userId) {
  const m = data.manifest;
  return m.version === 4 &&
    m.senderId === String(userId) &&
    m.originalName === data.originalName &&
    m.mimeType === (data.mimeType || 'application/octet-stream') &&
    m.size === data.size &&
    m.iv === data.iv &&
    m.ciphertextSha256 === data.ciphertextSha256;
}

export function wrappedKeysMatchManifest(wrappedKeys, signedDigests) {
  const expected = wrappedKeys.map(item => ({
    recipientId: item.recipientId,
    wrappedKeySha256: sha256Hex(Buffer.from(item.wrappedKey, 'base64'))
  })).sort((a, b) => a.recipientId.localeCompare(b.recipientId));
  return canonicalJSON(signedDigests) === canonicalJSON(expected);
}

export function verifyManifestSignature(manifest, signature, signingPublicKey) {
  const key = crypto.createPublicKey({ key: Buffer.from(signingPublicKey, 'base64'), format: 'der', type: 'spki' });
  return crypto.verify('sha256', Buffer.from(canonicalJSON(manifest)),
    { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 },
    Buffer.from(signature, 'base64'));
}

// Returns 'owner', 'recipient' or null (no access). Deleted files are inaccessible to everyone.
export function accessRole(file, userId) {
  if (file.deletedAt) return null;
  const id = String(userId);
  if (String(file.owner?._id ?? file.owner) === id) return 'owner';
  if (file.revokedRecipients.some(x => String(x) === id)) return null;
  return file.wrappedKeys.some(x => String(x.recipient?._id ?? x.recipient) === id) ? 'recipient' : null;
}
