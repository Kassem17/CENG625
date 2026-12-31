# SecureShare: keys, encryption, decryption and attacks

## 1. Two key pairs per user
Generated in the browser at registration (`createKeyMaterial`, Web Crypto), RSA-3072, e = 65537.

| Pair | Public key is used to | Private key is used to |
|---|---|---|
| RSA-OAEP (encryption) | wrap a file's AES key **for** this user | unwrap that AES key |
| RSA-PSS (signing) | verify this user's signatures | sign this user's manifests |

Math (Chapter 7): pick primes p, q; n = p·q; e = 65537; d = e⁻¹ mod Φ(n). Public (n, e), private d.

## 2. How to get each key
- **Public keys:** `GET /api/users/search?q=email` returns both (Base64 SPKI). A file's details include the sender's signing key. Fingerprints (SHA-256) are on the Keys page.
- **Your private keys:** the server stores only an encrypted backup (salt, iv, ciphertext, iterations). `unlockPrivateKeys(backup, password)` runs PBKDF2-SHA-256 (600,000 iterations), then AES-256-GCM decrypts it in the browser. They are imported as non-extractable.
- **Someone else's private key:** there is no way to get it. That is the point.

## 3. Password use
- Login value = PBKDF2(password, "secureshare-auth-v1:"+email). Only this goes to the server, which hashes it again with Argon2id.
- Backup key = PBKDF2(password, random salt). Never leaves the browser.
A stolen database still allows offline password guessing, so use a strong password.

## 4. Sending (Alice to Bob)
1. Random AES-256 key K and 12-byte IV.
2. C = AES-256-GCM(K, IV, file), including a 16-byte tag. (Symmetric.)
3. W = RSA-OAEP(**Bob's public key**, K). (One W per recipient.)
4. Manifest: senderId, packageId, name, type, size, IV, SHA-256(C), SHA-256(W) per recipient, time.
5. S = RSA-PSS-Sign(**Alice's private key**, manifest), using SHA-256.
6. Upload C, W, manifest, S. The server checks digest, signature, sender and replay.

## 5. Receiving (Bob)
1. Compare Alice's signing fingerprint through a separate channel.
2. Check SHA-256(C), then verify S with **Alice's public key**.
3. Check W and the metadata against the manifest.
4. K = RSA-OAEP-Decrypt(**Bob's private key**, W).
5. file = AES-256-GCM-Decrypt(K, IV, C). A wrong tag means no output.

**Encrypt with the recipient's public key, decrypt with their private key. Sign with the sender's private key, verify with their public key.** RSA never encrypts the file itself, only K.

## 6. Running the attacks
Start MongoDB and the backend (`cd backend && npm run dev`, with `MONGODB_URI` pointing to a test database), then:

    cd frontend
    npm run attacks

Each run creates users and files. The separate `npm run test:api` script covers invalid input and access control.

| Attack | Defence | How you know |
|---|---|---|
| Eavesdropping | AES-GCM | secret text absent from the traffic |
| Modify file (upload or download) | SHA-256, signature, GCM tag | HTTP 400 / fingerprint mismatch |
| Rename file | RSA-PSS | signature verification failed |
| Swap wrapped key | signed key digest | wrapped key tampering detected |
| Forge file as Alice | pinned fingerprint | sender key not trusted |
| Fake recipient key | pinned fingerprint | nothing is sent |
| Swap sender key after the check | pin re-checked on the key actually used | sender key changed |
| Replay upload | unique signed packageId | HTTP 409 |
| Sniffed password | separate login value | backup will not decrypt |

The two "NO fingerprint check" cases deliberately model a careless client and succeed, to show the damage.

### Live demo in the browser
1. `cd frontend && node attacks/proxy.mjs flip-ciphertext` (or `watch`, `rename-file`, `fake-sender-key`)
2. Set `VITE_API_URL=http://localhost:5050/api` in `frontend/.env`, restart `npm run dev`.
3. As Bob, open a received file and press **Signature details**: failed checks show FAIL, and decryption is refused.
4. Restore port 5000 afterwards.

## 7. Non-repudiation
Only Alice holds her signing private key, so a valid RSA-PSS signature is evidence she signed that manifest. An HMAC could not show this, since Bob shares the key. Limits: it depends on the fingerprint check and on Alice's key not being stolen, the timestamp is Alice's own claim, and there is no certificate authority.

## 8. Remaining limitations
- No HTTPS in local development: an attacker on the path can read filenames and tokens and can reuse the sniffed login value.
- A malicious server or XSS could serve altered JavaScript that steals the password.
- No forward secrecy, key rotation or certificate authority. Revocation cannot recall downloaded files.
- Replay is blocked at upload by the server. A malicious server could still show a recipient an older, genuinely signed package.
