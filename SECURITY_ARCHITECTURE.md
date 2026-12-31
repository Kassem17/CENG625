# SecureShare Security Architecture and Assurance Baseline

## Status and assurance statement

SecureShare is a standards-based educational implementation. It is **not certified**, has not undergone an independent penetration test or formal cryptographic validation, and must not be represented as an officially certified cryptographic product. The controls below are engineering requirements and testable implementation claims, not a guarantee that all attacks are prevented.

## Standards baseline

- AES-256-GCM: NIST SP 800-38D; 96-bit nonce generated with the Web Crypto CSPRNG and never reused with the same AES key.
- RSA-OAEP with SHA-256 and RSA-3072: RFC 8017; used only to wrap a fresh per-file AES key, never to encrypt file contents.
- RSA-PSS with SHA-256 and a 32-byte salt: RFC 8017; separate signing key pair from the RSA-OAEP key pair.
- SHA-256: FIPS 180-4; used for ciphertext and public-key fingerprints.
- Password-derived private-key backup: PBKDF2-HMAC-SHA-256 with a per-backup random 128-bit salt, 600,000 iterations, and AES-256-GCM authenticated encryption. This is a compatibility baseline, not a substitute for a modern memory-hard password KDF where platform support and policy permit.

## Trust model

1. A user publishes DER-encoded SubjectPublicKeyInfo public keys.
2. A contact obtains the complete SHA-256 fingerprint through an independent authenticated channel (in-person, known phone number, or another previously authenticated channel).
3. A sender verifies both the recipient's RSA-OAEP and RSA-PSS fingerprints before wrapping a file key.
4. A recipient independently verifies the sender's RSA-PSS fingerprint before treating a signature as attributable to that sender.
5. Trust pins are browser-local convenience records. They are not a certificate authority, not synchronized, and not protected against XSS, malicious browser extensions, compromised endpoints, or local profile tampering. Any key change requires out-of-band re-verification.

## Signed package profile

The sender signs a deterministic JSON representation of the manifest. Object keys are recursively sorted; array order is preserved. The manifest binds version, sender ID, unique package ID, original filename, MIME type, plaintext size, AES-GCM nonce, ciphertext SHA-256 digest, creation time, and the sorted recipient IDs plus SHA-256 digests of each RSA-OAEP-wrapped AES key. The ciphertext digest and recipient wrapper digest list therefore cannot be silently substituted without invalidating the signature. The recipient checks the ciphertext digest, verifies the sender's RSA-PSS signature, checks the selected wrapped-key digest and metadata equality, then unwraps the AES key and performs AES-GCM authenticated decryption.

The backend independently verifies the upload signature against the signing public key currently registered for the authenticated sender and checks the ciphertext digest. That server-side check proves consistency with the key registered in the account; it does **not** establish that the key belongs to the claimed human. Human identity assurance comes from the out-of-band fingerprint comparison performed by contacts.

## Key and file lifecycle

- Generate independent RSA-OAEP and RSA-PSS key pairs in the browser using Web Crypto and a cryptographically secure random generator.
- Keep private key material in the browser; send only public keys and the password-encrypted private-key backup to the server.
- Unlock the private-key backup only in the browser after the user supplies the password.
- Generate a fresh random AES-256 key and 96-bit GCM nonce for each file encryption operation. Never reuse a nonce with a given AES key.
- For multiple recipients, wrap the same per-file AES key separately to each recipient's verified RSA-OAEP public key.
- Revocation prevents future server downloads but cannot recall plaintext or keys already downloaded by a recipient.
- Key rotation/replacement must be treated as a new identity key event: contacts must verify new fingerprints out of band. Historical signatures need historical public-key retention to remain verifiable.

## Security boundaries and known limitations

- Browser-side cryptography does not protect against a compromised sender or recipient endpoint, malicious injected JavaScript, browser extensions, or a compromised frontend delivery pipeline.
- The current localStorage trust store is modifiable by same-origin script and is not a hardware-backed trust anchor.
- One password protects both login and the private-key backup (through separately derived values). A password compromise can expose the backup. Changing the password re-encrypts the backup but keeps the same key pairs, and there is no password reset.
- The implementation reads the entire selected file into memory; large-file streaming encryption is not implemented.
- No forward secrecy: compromise of a recipient's long-term RSA private key and access to archived wrapped keys may expose historical files.
- Server-side revocation cannot revoke already downloaded/decrypted copies.
- Digital signatures provide evidence that a key signed data; they do not automatically provide legal non-repudiation or prove a human identity.
- Production use requires HTTPS, secure deployment and dependency management, CSP and XSS defenses, backups, monitoring, independent code review, penetration testing, and an appropriate key lifecycle/recovery policy.

## Server controls
- Sessions are HS256 tokens that expire after two hours and end when the password changes.
- Failed logins, registrations and general API use are rate limited.
- Only RSA-3072 public keys and derived login values are accepted at registration.
- File reads check owner, recipient, revocation and deletion. Deletion removes the ciphertext but keeps the record so its package ID cannot be replayed.
- User search requires the exact email address. Each user has a storage quota.
- Optional TLS, or deployment behind an HTTPS reverse proxy.

## Validation
See the README for the unit, API and attack tests. Tests establish only the assertions they execute; an independent penetration test has not been done.
