import { fingerprint } from './crypto.js';

const STORAGE_KEY = 'secureshare.public-key-trust.v1';
const CONTACTS_KEY = 'secureshare.verified-contacts.v1';
// Pins belong to the signed-in account, not to everyone who uses this browser.
let scope = '';
export function setTrustScope(userId) { scope = userId ? `:${userId}` : ''; }
const normalize = value => String(value || '').replace(/[^a-f0-9]/gi, '').toLowerCase();
export const formatFingerprint = value => String(value || '').toUpperCase().match(/.{1,4}/g)?.join(' ') || '';

export async function getRecipientFingerprints(user) {
  const [encryption, signing] = await Promise.all([
    fingerprint(user.encryptionPublicKey),
    fingerprint(user.signingPublicKey)
  ]);
  return { encryption, signing };
}

function readPins() {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY + scope) || '{}'); }
  catch { return {}; }
}

export function isKeyPairTrusted(userId, fingerprints) {
  const pin = readPins()[String(userId)];
  return Boolean(pin && pin.encryption === fingerprints.encryption && pin.signing === fingerprints.signing);
}

export function saveTrustedKeyPair(userId, actual, suppliedEncryption, suppliedSigning, userProfile = null) {
  if (normalize(suppliedEncryption) !== actual.encryption || normalize(suppliedSigning) !== actual.signing) {
    return false;
  }
  const pins = readPins();
  pins[String(userId)] = { ...actual, verifiedAt: new Date().toISOString() };
  localStorage.setItem(STORAGE_KEY + scope, JSON.stringify(pins));
  if (userProfile) {
    const contacts = readContacts();
    contacts[String(userId)] = { id: String(userId), name: userProfile.name || userProfile.email || 'Verified user', email: userProfile.email || '', encryptionPublicKey: userProfile.encryptionPublicKey, signingPublicKey: userProfile.signingPublicKey, encryptionFingerprint: actual.encryption, signingFingerprint: actual.signing, verifiedAt: new Date().toISOString() };
    localStorage.setItem(CONTACTS_KEY + scope, JSON.stringify(contacts));
  }
  return true;
}

function readContacts() {
  try { return JSON.parse(localStorage.getItem(CONTACTS_KEY + scope) || '{}'); } catch { return {}; }
}
export function getVerifiedContacts() { return Object.values(readContacts()); }
export function removeVerifiedContact(userId) {
  const contacts = readContacts(); delete contacts[String(userId)];
  localStorage.setItem(CONTACTS_KEY + scope, JSON.stringify(contacts));
  const pins = readPins(); delete pins[String(userId)];
  localStorage.setItem(STORAGE_KEY + scope, JSON.stringify(pins));
}

// Pin a sender's signing key independently from the recipient's two-key identity.
export function isSigningKeyTrusted(userId, fingerprintValue) {
  const pin = readPins()[String(userId)];
  return Boolean(pin && pin.signing === fingerprintValue);
}

export function saveTrustedSigningKey(userId, actualFingerprint, suppliedFingerprint) {
  if (normalize(suppliedFingerprint) !== actualFingerprint) return false;
  const pins = readPins();
  const previous = pins[String(userId)] || {};
  pins[String(userId)] = { ...previous, signing: actualFingerprint, signingVerifiedAt: new Date().toISOString() };
  localStorage.setItem(STORAGE_KEY + scope, JSON.stringify(pins));
  return true;
}

// Returns the signing key to verify with, only if the key in THIS server response is the
// pinned one. Always verify with the returned key, never with one fetched separately.
export async function requireTrustedSender(owner, expectedSenderId) {
  const actual = await fingerprint(owner.signingPublicKey);
  if (String(owner.id) !== String(expectedSenderId) || !isSigningKeyTrusted(owner.id, actual)) {
    throw new Error('The sender signing key changed or is not trusted. Do not open this file.');
  }
  return owner.signingPublicKey;
}
