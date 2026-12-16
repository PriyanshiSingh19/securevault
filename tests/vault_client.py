"""Independent Python implementation of the SecureVault client protocol (see frontend/js/crypto.js).

Used by the tests to (1) drive the API end to end exactly like the browser
does, and (2) prove the JS and Python implementations are interoperable.
"""

from __future__ import annotations

import base64
import json
import os
import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
unb64 = base64.b64decode


def derive_keys(password: str, salt_b64: str, iterations: int) -> tuple[bytes, str]:
    """Return (encryption key bytes, auth key base64)."""
    master = PBKDF2HMAC(hashes.SHA256(), 32, unb64(salt_b64), iterations).derive(
        unicodedata.normalize("NFKC", password).encode()
    )

    def hkdf(info: bytes) -> bytes:
        return HKDF(hashes.SHA256(), 32, salt=None, info=info).derive(master)

    return hkdf(b"securevault/enc/v1"), b64(hkdf(b"securevault/auth/v1"))


def seal(key: bytes, plaintext: bytes, aad: str) -> str:
    iv = os.urandom(12)
    return f"v1.{b64(iv)}.{b64(AESGCM(key).encrypt(iv, plaintext, aad.encode()))}"


def open_(key: bytes, blob: str, aad: str) -> bytes:
    version, iv, ct = blob.split(".")
    assert version == "v1"
    return AESGCM(key).decrypt(unb64(iv), unb64(ct), aad.encode())


item_aad = lambda item_id: f"securevault/item/v1:{item_id}"  # noqa: E731
vault_key_aad = lambda email: f"securevault/vaultkey/v1:{email.strip().lower()}"  # noqa: E731


class VaultClient:
    """Talks to the API like the browser: all crypto happens here, never on the server."""

    def __init__(self, http, email: str, password: str, iterations: int):
        self.http, self.email, self.password, self.iterations = http, email.strip().lower(), password, iterations
        self.token: str | None = None
        self.vault_key: bytes | None = None
        self.enc_key: bytes | None = None

    @property
    def headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    def register(self):
        salt = b64(os.urandom(16))
        enc_key, auth = derive_keys(self.password, salt, self.iterations)
        self.vault_key = os.urandom(32)
        r = self.http.post(
            "/api/v1/auth/register",
            json={
                "email": self.email,
                "auth_hash": auth,
                "kdf_salt": salt,
                "kdf_iterations": self.iterations,
                "protected_vault_key": seal(enc_key, self.vault_key, vault_key_aad(self.email)),
            },
        )
        return r

    def login(self, password: str | None = None, **second_factor):
        pre = self.http.post("/api/v1/auth/prelogin", json={"email": self.email}).json()
        enc_key, auth = derive_keys(password or self.password, pre["kdf_salt"], pre["kdf_iterations"])
        r = self.http.post("/api/v1/auth/login", json={"email": self.email, "auth_hash": auth, **second_factor})
        if r.status_code == 200:
            body = r.json()
            self.token = body["token"]
            self.enc_key = enc_key
            self.vault_key = open_(enc_key, body["protected_vault_key"], vault_key_aad(self.email))
        return r

    def auth_hash(self, password: str | None = None) -> str:
        pre = self.http.post("/api/v1/auth/prelogin", json={"email": self.email}).json()
        return derive_keys(password or self.password, pre["kdf_salt"], pre["kdf_iterations"])[1]

    def add(self, item_id: str, item: dict):
        blob = seal(self.vault_key, json.dumps(item).encode(), item_aad(item_id))
        return self.http.post("/api/v1/items", json={"id": item_id, "data": blob}, headers=self.headers)

    def decrypt(self, item: dict) -> dict:
        return json.loads(open_(self.vault_key, item["data"], item_aad(item["id"])))

    def items(self) -> list[dict]:
        r = self.http.get("/api/v1/items", headers=self.headers)
        r.raise_for_status()
        return [{**it, "plain": self.decrypt(it)} for it in r.json()["items"]]

    def update(self, item_id: str, item: dict, revision: int):
        blob = seal(self.vault_key, json.dumps(item).encode(), item_aad(item_id))
        return self.http.put(
            f"/api/v1/items/{item_id}", json={"data": blob, "revision": revision}, headers=self.headers
        )

    def change_password(self, new_password: str):
        new_salt = b64(os.urandom(16))
        new_enc, new_auth = derive_keys(new_password, new_salt, self.iterations)
        r = self.http.post(
            "/api/v1/account/password",
            headers=self.headers,
            json={
                "current_auth_hash": self.auth_hash(),
                "new_auth_hash": new_auth,
                "new_kdf_salt": new_salt,
                "new_kdf_iterations": self.iterations,
                "new_protected_vault_key": seal(new_enc, self.vault_key, vault_key_aad(self.email)),
            },
        )
        if r.status_code == 200:
            self.token, self.password, self.enc_key = r.json()["token"], new_password, new_enc
        return r
