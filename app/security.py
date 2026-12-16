"""Server-side security primitives."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$")
B64_32 = re.compile(r"^[A-Za-z0-9+/]{43}=$")  # 32 bytes, standard base64
B64_16 = re.compile(r"^[A-Za-z0-9+/]{22}==$")  # 16 bytes
BLOB_RE = re.compile(r"^v1\.[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]+={0,2}$")  # v1.<12-byte iv>.<ciphertext>


class AuthHasher:
    """Argon2id over the client-derived auth key.

    Why hash something that is already a 600k-iteration PBKDF2 output? If the
    database leaks, the stored value must not be usable to log in, and an
    attacker guessing master passwords must pay PBKDF2 *and* Argon2id
    (memory-hard, so GPUs gain little) for every guess.
    """

    def __init__(self, time_cost: int, memory_kib: int, parallelism: int):
        self._ph = PasswordHasher(
            time_cost=time_cost, memory_cost=memory_kib, parallelism=parallelism, hash_len=32, salt_len=16
        )
        # Used to burn the same CPU time for unknown accounts (no timing side channel).
        self._dummy = self._ph.hash(secrets.token_urlsafe(32))

    def hash(self, auth_key: str) -> str:
        return self._ph.hash(auth_key)

    def verify(self, stored: str | None, auth_key: str) -> bool:
        try:
            return self._ph.verify(stored or self._dummy, auth_key) and stored is not None
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, stored: str) -> bool:
        return self._ph.check_needs_rehash(stored)


def new_token() -> tuple[str, str]:
    """Return (bearer token for the client, SHA-256 digest to store)."""
    token = secrets.token_urlsafe(32)
    return token, token_digest(token)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def fake_salt(server_secret: bytes, email: str) -> str:
    """Deterministic, unguessable salt for emails that have no account.

    /prelogin must answer identically for registered and unregistered emails,
    otherwise it becomes an oracle for "does this person use SecureVault?".
    """
    digest = hmac.new(server_secret, b"prelogin:" + email.encode(), hashlib.sha256).digest()
    return base64.b64encode(digest[:16]).decode()


def normalise_email(email: str) -> str:
    return email.strip().lower()


class SecretBox:
    """AES-256-GCM for server-side secrets at rest (TOTP seeds).

    The server must be able to read TOTP secrets to verify codes, so they
    can't be end-to-end encrypted. Encrypting them with a key derived from the
    server secret (kept outside the database) means a stolen database alone
    doesn't let an attacker generate valid 2FA codes. AAD = user id, so a
    sealed secret can't be copied onto another account.
    """

    def __init__(self, server_secret: bytes):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        key = HKDF(hashes.SHA256(), 32, salt=None, info=b"securevault/totp-at-rest/v1").derive(server_secret)
        self._aead = AESGCM(key)

    def seal(self, plaintext: str, aad: str) -> str:
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, plaintext.encode(), aad.encode())
        return base64.b64encode(nonce + ct).decode()

    def open(self, sealed: str, aad: str) -> str:
        raw = base64.b64decode(sealed)
        return self._aead.decrypt(raw[:12], raw[12:], aad.encode()).decode()
