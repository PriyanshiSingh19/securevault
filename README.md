# SecureVault — Zero-Knowledge Password Manager

[![CI](https://github.com/PriyanshiSingh19/securevault/actions/workflows/ci.yml/badge.svg)](https://github.com/PriyanshiSingh19/securevault/actions/workflows/ci.yml)
![Crypto](https://img.shields.io/badge/crypto-AES--256--GCM%20%C2%B7%20PBKDF2%20%C2%B7%20HKDF%20%C2%B7%20Argon2id-1d3b2f)
![2FA](https://img.shields.io/badge/2FA-TOTP%20RFC%206238-1d3b2f)
![Tests](https://img.shields.io/badge/tests-85%20passing-brightgreen)
![CSP](https://img.shields.io/badge/CSP-strict%2C%20no%20inline-informational)

A password manager where **the server cannot read your vault**. Everything is encrypted in the browser with the WebCrypto API before it is uploaded; the server stores only ciphertext and an Argon2id hash. The design follows the same principles as Bitwarden and 1Password: a split-key derivation, a key hierarchy, and authenticated encryption bound to each item.

![Sign-up](docs/auth.png)

## Security design

```mermaid
flowchart TB
    subgraph Browser["Browser (trusted)"]
        MP[Master password] -->|PBKDF2-SHA256<br/>600,000 iterations<br/>random 16-byte salt| MK[Master key · 256 bit]
        MK -->|HKDF info=enc| EK[Encryption key<br/>non-extractable]
        MK -->|HKDF info=auth| AK[Auth key]
        VK[Vault key<br/>32 random bytes] -->|AES-256-GCM| PVK[Protected vault key]
        EK -.wraps.-> PVK
        ITEM[Item JSON] -->|AES-256-GCM<br/>random 96-bit IV<br/>AAD = item id| CT[Ciphertext]
        VK -.encrypts.-> CT
    end
    subgraph Server["Server (untrusted with data)"]
        AK -->|Argon2id| H[(auth hash)]
        PVK --> DB[(SQLite)]
        CT --> DB
    end
```

| Decision | Why |
|---|---|
| **PBKDF2-SHA256, 600,000 iterations** (OWASP 2023), random per-user salt | Makes every master-password guess expensive. Available natively in WebCrypto, so no WASM needed. |
| **HKDF split into encryption key + auth key** | The value sent to log in is cryptographically independent of the key that decrypts data. The server can authenticate you without being able to decrypt. |
| **Argon2id on the server** over the auth key | A stolen database can't be replayed to log in, and each guess costs PBKDF2 *plus* memory-hard Argon2id. |
| **Key hierarchy** (random vault key wrapped by the encryption key) | Changing the master password re-wraps one 32-byte key instead of re-encrypting every item. |
| **AES-256-GCM with AAD = item id** | Integrity as well as confidentiality: tampering is detected, and a malicious server can't swap ciphertexts between items. |
| **Non-extractable CryptoKeys**, memory only | Page scripts can use keys but never read their bytes; nothing sensitive in `localStorage`; auto-lock wipes state. |
| **Opaque bearer tokens, stored as SHA-256** | A DB leak doesn't yield usable sessions; no cookies means no CSRF surface. Idle (15 min) and absolute (8 h) expiry. |
| **Anti-enumeration** | `/prelogin` returns a stable HMAC-derived fake salt for unknown emails; failed logins for unknown and known accounts are byte-identical and take the same time (dummy Argon2 verify). |
| **Brute-force controls** | Exponential per-account lockout after 5 failures + per-IP token bucket on auth endpoints. |
| **Strict CSP**: `script-src 'self'`, no inline scripts *or* styles, `frame-ancestors 'none'` | Shrinks XSS impact (the main threat to any browser-based vault); all user data is rendered via `textContent`. |
| **Optimistic concurrency** (revision numbers) | Two devices editing the same item can't silently overwrite each other (`409 Conflict`). |
| **TOTP two-factor (RFC 6238), written from the spec** | Verified against all RFC 6238/4226 test vectors. Codes are single-use (atomic check-and-set on the last used time step), the seed is AES-GCM-encrypted at rest with a key outside the database, wrong codes count toward lockout, and recovery codes are single-use and stored hashed. |
| **Breach check via k-anonymity** | Only the first 5 hex chars of SHA-1(password) go to Have I Been Pwned; matching happens locally. |

## Features

- Create vault / unlock, with master-password strength gating (no weak master passwords).
- Logins with name, URL, username, password, notes, favourites; client-side search.
- **Password health**: weak, reused, breached (HIBP), and passwords older than a year.
- **Generator**: CSPRNG with rejection sampling (no modulo bias) and a Fisher–Yates shuffle; guarantees each selected character class; entropy and crack-time shown.
- **Strength estimator** (zxcvbn-style cost model): dictionary words, leet-speak, years, sequences, keyboard runs and your own name or email are priced as an attacker would guess them.
- **Two-factor authentication**: QR enrolment for any authenticator app, 10 single-use recovery codes, a two-step unlock that doesn't re-run the KDF, and regenerate/disable flows.
- **Import & export, client-side only**: an encrypted backup file (useless without the master password), restore into any account (items re-encrypted under fresh ids), and CSV import from Chrome/Edge, Firefox, Safari, Bitwarden, 1Password and LastPass (RFC 4180 parser), uploaded through an all-or-nothing batch endpoint.
- Copy with 30-second clipboard clearing, auto-lock on inactivity, master-password change (other devices signed out), session list with "sign out other sessions", security activity log, account deletion.

![Vault](docs/vault.png)
![Health and generator](docs/health-generator.png)
![Two-factor](docs/two-factor.png)

## Quick start

```bash
git clone https://github.com/PriyanshiSingh19/securevault && cd securevault
python -m venv .venv && source .venv/bin/activate
make install
make dev            # http://localhost:8000   (API docs at /docs)
```

WebCrypto requires a secure context: `localhost` works for development; deploy behind HTTPS and set `SECUREVAULT_HSTS=1`. With Docker: `docker compose up --build`.

### Deploy a free live demo

**Hugging Face Spaces** (free CPU Space, HTTPS, deploys on every push):
1. Create a [Hugging Face](https://huggingface.co) account, then an access token with **write** permission (Settings → Access Tokens).
2. In this GitHub repo open **Settings → Secrets and variables → Actions** and add the secret `HF_TOKEN` (the token) and the variable `HF_SPACE` = `<your-hf-username>/securevault`.
3. Push to `main`, or run the **Deploy to Hugging Face Spaces** workflow from the Actions tab. The Space is created and the Docker image is built automatically (first build takes several minutes).

On Spaces the app detects it is embedded by huggingface.co and allows exactly that origin in `frame-ancestors`; everywhere else framing is denied.

**Render** (alternative): [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/PriyanshiSingh19/securevault). `render.yaml` configures the service; the free plan sleeps when idle, so the first visit can take about a minute.

> A free demo instance has an ephemeral disk: accounts reset on redeploy. Use it to show the app, not to store real passwords.


## Testing

`make test` runs **85 tests** (64 Python + 21 Node, ~5 s), plus a browser end-to-end script (`scripts/e2e_browser.py`) that drives the real UI through sign-up, items, master-password change, 2FA enrolment, TOTP and recovery-code unlock, CSV import and backup restore:

- **Zero-knowledge proof:** registers, stores a secret, then scans the raw SQLite files (including WAL) and asserts the secret, item name, master password, vault key and encryption key never appear.
- **Cross-language interop:** the browser JS and an independent Python implementation (`cryptography` library) derive identical auth keys (including Unicode/NFKC passwords) and decrypt each other's ciphertext.
- **Integrity:** flipped ciphertext bits, ciphertext moved to another item (simulated malicious server), wrong master password: all rejected.
- **Auth:** Argon2id storage, lockout, per-IP rate limit, enumeration resistance, idle-session expiry, logout, hashed session tokens, weak-KDF refusal.
- **Account:** password change re-keys without touching items and revokes other sessions; cross-user isolation; optimistic concurrency; size limits; cascade delete; security headers.
- **Two-factor:** RFC 6238 (SHA-1/256/512) and RFC 4226 vectors, replay rejection, clock-drift window, lockout on wrong codes, single-use recovery codes, the seed absent from the raw database file, disable/regenerate flows, and the schema migration from v1 databases.
- **Import/export:** CSV edge cases (quotes, embedded commas and newlines, CRLF, BOM), header mapping for each password manager, backup round-trip into a different account, tampered backup items rejected, all-or-nothing batch import.
- **Generator & estimator:** chi-square uniformity test, a rejection-sampling edge case, option handling, and strength cases (`P@ssw0rd`, `India@123`, keyboard walks, names).

## API

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/v1/auth/prelogin` | KDF salt + iterations (fake but stable for unknown emails) |
| `POST` | `/api/v1/auth/register` | `auth_hash`, `kdf_salt`, `kdf_iterations ≥ 600k`, `protected_vault_key` |
| `POST` | `/api/v1/auth/login` | Returns bearer token + protected vault key; `401 totp_required` asks for the second factor |
| `POST` | `/api/v1/auth/logout` | |
| `GET/POST` | `/api/v1/items` | Ciphertext only (`v1.<iv>.<data>`), validated format |
| `PUT/DELETE` | `/api/v1/items/{id}` | `PUT` requires the current `revision` |
| `GET` | `/api/v1/account`, `/api/v1/audit` | Sessions and security events |
| `POST` | `/api/v1/account/password` | Re-key (new salt, auth hash, wrapped vault key) |
| `DELETE` | `/api/v1/account/sessions` | Sign out other sessions |
| `POST` | `/api/v1/account/delete` | Requires the master password (as auth key) |
| `POST` | `/api/v1/account/2fa/setup`, `/enable`, `/disable`, `/recovery-codes` | TOTP enrolment and management |
| `POST` | `/api/v1/items/batch` | Up to 500 encrypted items, all-or-nothing |

## Threat model and limitations

- **Protects against:** server or database compromise, a curious operator, network observers (with HTTPS), online guessing, account enumeration, ciphertext tampering or swapping.
- **Does not protect against:** malware on your device, a malicious *server-delivered* JavaScript bundle (the inherent weakness of web-based E2EE; browser extensions or native apps with signed code mitigate this), or a weak master password chosen despite the meter.
- Per-account lockout can be abused to lock someone out temporarily (a classic trade-off; CAPTCHA or proof-of-work would soften it).
- Registration reveals whether an email is taken (409). An email-verification flow would close this.
- No recovery by design. Optional recovery codes or emergency access would be future work.

MIT licensed. Educational project, not audited. Don't store real secrets without an independent security review.
