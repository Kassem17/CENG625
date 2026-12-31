# SecureShare

End-to-end encrypted file sharing (CENG625 project). Files are encrypted and signed in the
sender's browser; the server stores only ciphertext and sharing metadata.

- **File encryption:** AES-256-GCM, new key and IV for every file
- **Key wrapping:** RSA-OAEP-3072 (SHA-256), one wrapped key per recipient
- **Signatures:** RSA-PSS-3072 (SHA-256, 32-byte salt) over a key-sorted JSON manifest
- **Private keys:** encrypted in the browser (PBKDF2-SHA-256, 600,000 iterations, AES-256-GCM)
- **Login:** a separate derived value, hashed on the server with Argon2id

Features: share with verified recipients, verify and decrypt, revoke a recipient, delete a
file, change password, per-user storage quota.

## Requirements

- Node.js 20 or newer (with npm)
- MongoDB 6 or newer (local or hosted)
- A current Chrome, Edge or Firefox

Main libraries: Express, Mongoose, Multer, Helmet, express-rate-limit, cors, dotenv,
jsonwebtoken, argon2, Zod; React, React Router, Axios, lucide-react, Tailwind CSS, Vite.

## Install and run

Backend (first terminal):

```bash
cd backend
cp .env.example .env        # PowerShell: Copy-Item .env.example .env
npm install
npm run dev
```

In `backend/.env` set `MONGODB_URI` and a new `JWT_SECRET`:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Frontend (second terminal):

```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

Open http://localhost:5173. The API health check is http://localhost:5000/api/health.

## Using it

1. Register two users in separate browser profiles.
2. Each user opens **Key management** and gives the other their two fingerprints through a
   separate channel (in person or by phone).
3. The sender opens **Upload & share**, enters the recipient's full email, compares both
   fingerprints, chooses a file and enters the account password.
4. The recipient opens **Received files**, compares the sender's signing fingerprint and
   selects **Verify signature & decrypt**.
5. Under **Sent files** the sender can revoke a recipient or delete the file.

A forgotten password cannot be recovered: it protects the private keys.

## Tests

```bash
cd backend && npm test             # backend security checks
cd frontend && npm run test:crypto # client cryptography and trust pins
```

With MongoDB and the backend running (use a test database, and restart the backend between
runs because of rate limits):

```bash
cd frontend
npm run test:api    # invalid input, access control, deletion, password change
npm run attacks     # attack scenarios
```

See [CRYPTO_AND_ATTACKS.md](CRYPTO_AND_ATTACKS.md) for the live attack demonstration and
[SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) for the trust model and limitations.

## Deployment over HTTPS

1. In `frontend`: remove `VITE_API_URL` from `.env`, then `npm run build`.
2. In `backend/.env`: set `SERVE_FRONTEND=true` and `CLIENT_URL` to your HTTPS address.
3. Either set `TLS_KEY_FILE` and `TLS_CERT_FILE`, or put the server behind an HTTPS reverse
   proxy and set `TRUST_PROXY=1`.
4. `npm start`.

Browsers only allow the Web Crypto API on HTTPS or `localhost`.

## API

| Method and path | Purpose |
| --- | --- |
| `POST /api/auth/register`, `/login`, `/password`; `GET /api/auth/me` | Accounts and sessions |
| `GET /api/users/search?q=email` | Find a user by exact email |
| `POST /api/files`, `GET /api/files` | Upload ciphertext; list sent and received |
| `GET /api/files/:id`, `/:id/ciphertext` | Package details and encrypted bytes |
| `POST /api/files/:id/revoke`, `DELETE /api/files/:id` | Sender controls |

## Scope

This is an educational project. It has not been independently audited or certified, so do not
use it for real confidential data without that review.
