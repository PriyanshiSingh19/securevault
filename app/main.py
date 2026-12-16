"""SecureVault API — a zero-knowledge password vault server.

The server never receives the master password, the encryption key, or any
plaintext vault data. It stores: Argon2id(auth key), the client's KDF salt,
the *encrypted* vault key, and *encrypted* items. Everything sensitive is
encrypted and decrypted in the browser (see frontend/js/crypto.js).

    uvicorn app.main:app --reload
"""

import logging
import threading
import time
import uuid
from typing import Annotated

from fastapi import Depends, FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import AfterValidator, BaseModel, Field

from . import totp
from .config import Settings
from .config import settings as default_settings
from .db import Database
from .security import (
    B64_16,
    B64_32,
    BLOB_RE,
    EMAIL_RE,
    AuthHasher,
    SecretBox,
    fake_salt,
    new_token,
    normalise_email,
    token_digest,
)

log = logging.getLogger("securevault")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

KDF_NAME = "PBKDF2-SHA256"


# ------------------------------------------------------------------ errors
class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str, headers: dict | None = None):
        self.status, self.code, self.detail, self.headers = status, code, detail, headers or {}


# ------------------------------------------------------------------ request models
def _matching(pattern, what: str):
    def check(value: str) -> str:
        if not pattern.match(value):
            raise ValueError(f"invalid {what}")
        return value

    return AfterValidator(check)


AuthKey = Annotated[str, _matching(B64_32, "auth key (32 bytes, base64)")]
Salt = Annotated[str, _matching(B64_16, "salt (16 bytes, base64)")]
Blob = Annotated[str, Field(max_length=200_000), _matching(BLOB_RE, "ciphertext (v1.<iv>.<data>)")]
KeyBlob = Annotated[str, Field(max_length=200), _matching(BLOB_RE, "protected vault key")]
Email = Annotated[str, Field(max_length=320), AfterValidator(normalise_email), _matching(EMAIL_RE, "email")]
Iterations = Annotated[int, Field(ge=1, le=10_000_000)]


class EmailIn(BaseModel):
    email: Email


class RegisterIn(BaseModel):
    email: Email
    auth_hash: AuthKey
    kdf_salt: Salt
    kdf_iterations: Iterations
    protected_vault_key: KeyBlob


OtpCode = Annotated[str, Field(pattern=r"^\d{6}$")]
RecoveryCode = Annotated[str, Field(min_length=12, max_length=20)]


class LoginIn(BaseModel):
    email: Email
    auth_hash: AuthKey
    totp: OtpCode | None = None
    recovery_code: RecoveryCode | None = None


class CodeIn(BaseModel):
    code: OtpCode


class DisableTwoFactorIn(BaseModel):
    auth_hash: AuthKey
    code: OtpCode | None = None
    recovery_code: RecoveryCode | None = None


class PasswordChangeIn(BaseModel):
    current_auth_hash: AuthKey
    new_auth_hash: AuthKey
    new_kdf_salt: Salt
    new_kdf_iterations: Iterations
    new_protected_vault_key: KeyBlob


class ItemIn(BaseModel):
    id: uuid.UUID
    data: Blob


class ItemUpdateIn(BaseModel):
    data: Blob
    revision: int = Field(..., ge=1)


class BatchIn(BaseModel):
    items: list[ItemIn] = Field(..., min_length=1, max_length=500)


class ConfirmIn(BaseModel):
    auth_hash: AuthKey


# ------------------------------------------------------------------ rate limiting
class TokenBucket:
    """Per-IP token bucket for auth endpoints (lazy refill, O(1))."""

    def __init__(self, capacity: float, rate: float):
        self.capacity, self.rate = capacity, rate
        self._b: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def take(self, key: str) -> float:
        """Return 0 if allowed, else seconds to wait."""
        now = time.monotonic()
        with self._lock:
            tokens, last = self._b.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= 1:
                self._b[key] = (tokens - 1, now)
                return 0.0
            self._b[key] = (tokens, now)
            return (1 - tokens) / self.rate


SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self' https://api.pwnedpasswords.com; "
        "frame-ancestors {frame_ancestors}; base-uri 'none'; form-action 'self'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), clipboard-write=(self)",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def create_app(cfg: Settings = default_settings) -> FastAPI:
    db = Database(cfg.db_path)
    hasher = AuthHasher(cfg.argon2_time_cost, cfg.argon2_memory_kib, cfg.argon2_parallelism)
    secret = cfg.server_secret
    box = SecretBox(secret)
    auth_bucket = TokenBucket(capacity=20, rate=0.2)

    app = FastAPI(
        title="SecureVault",
        version="2.0.0",
        description="Zero-knowledge password vault API. The server only ever sees ciphertext.",
    )
    app.state.db = db
    app.state.auth_bucket = auth_bucket

    # ------------------------------------------------------------- middleware & errors
    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(
                k, v.format(frame_ancestors=cfg.frame_ancestors) if k == "Content-Security-Policy" else v
            )
        if cfg.frame_ancestors == "'none'":
            response.headers.setdefault("X-Frame-Options", "DENY")  # legacy browsers without CSP frame-ancestors
        if cfg.hsts:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError):
        return JSONResponse({"error": exc.code, "detail": exc.detail}, status_code=exc.status, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        fields = sorted({".".join(str(p) for p in e["loc"][1:]) for e in exc.errors()})
        return JSONResponse(
            {"error": "invalid_request", "detail": f"Invalid field(s): {', '.join(fields)}"}, status_code=422
        )

    # ------------------------------------------------------------- helpers
    def ip_of(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def audit(conn, user_id: str, event: str, request: Request, detail: str | None = None) -> None:
        conn.execute(
            "INSERT INTO audit_log (user_id, event, ip, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, event, ip_of(request), detail, time.time()),
        )

    def throttle_auth(request: Request) -> None:
        wait = auth_bucket.take(ip_of(request))
        if wait:
            raise ApiError(
                429,
                "rate_limited",
                "Too many attempts from this address; slow down.",
                {"Retry-After": str(max(1, round(wait)))},
            )

    def start_session(conn, user_id: str, request: Request) -> str:
        token, digest = new_token()
        now = time.time()
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, last_seen, ip, user_agent) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (digest, user_id, now, now, ip_of(request), (request.headers.get("user-agent") or "")[:200]),
        )
        return token

    class Session(BaseModel):
        user_id: str
        email: str
        token_hash: str

    def current(request: Request, authorization: Annotated[str | None, Header()] = None) -> Session:
        if not authorization or not authorization.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "Missing bearer token")
        digest = token_digest(authorization.removeprefix("Bearer ").strip())
        row = db.one(
            "SELECT s.*, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE token_hash = ?", (digest,)
        )
        now = time.time()
        if row is None:
            raise ApiError(401, "unauthenticated", "Session expired or invalid")
        if now - row["last_seen"] > cfg.session_idle_seconds or now - row["created_at"] > cfg.session_absolute_seconds:
            with db.tx() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (digest,))
            raise ApiError(401, "session_expired", "Session expired; unlock your vault again")
        with db.tx() as conn:
            conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, digest))
        return Session(user_id=row["user_id"], email=row["email"], token_hash=digest)

    Auth = Annotated[Session, Depends(current)]

    # ------------------------------------------------------------- auth
    @app.post("/api/v1/auth/prelogin", tags=["auth"])
    def prelogin(body: EmailIn):
        """KDF parameters for an email. Unknown emails get a stable fake salt (no account enumeration)."""
        row = db.one("SELECT kdf_salt, kdf_iterations FROM users WHERE email = ?", (body.email,))
        if row:
            return {"kdf": KDF_NAME, "kdf_salt": row["kdf_salt"], "kdf_iterations": row["kdf_iterations"]}
        return {
            "kdf": KDF_NAME,
            "kdf_salt": fake_salt(secret, body.email),
            "kdf_iterations": cfg.default_kdf_iterations,
        }

    @app.post("/api/v1/auth/register", status_code=201, tags=["auth"])
    def register(body: RegisterIn, request: Request):
        throttle_auth(request)
        if body.kdf_iterations < cfg.min_kdf_iterations:
            raise ApiError(422, "weak_kdf", f"kdf_iterations must be at least {cfg.min_kdf_iterations}")
        user_id = str(uuid.uuid4())
        now = time.time()
        stored = hasher.hash(body.auth_hash)
        with db.tx() as conn:
            if conn.execute("SELECT 1 FROM users WHERE email = ?", (body.email,)).fetchone():
                raise ApiError(409, "email_taken", "An account with this email already exists")
            conn.execute(
                "INSERT INTO users (id, email, auth_hash, kdf_salt, kdf_iterations, protected_vault_key, "
                "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user_id, body.email, stored, body.kdf_salt, body.kdf_iterations, body.protected_vault_key, now, now),
            )
            audit(conn, user_id, "account_created", request)
        return {"user_id": user_id}

    @app.post("/api/v1/auth/login", tags=["auth"])
    def login(body: LoginIn, request: Request):
        throttle_auth(request)
        now = time.time()
        lock = db.one("SELECT failures, locked_until FROM login_failures WHERE email = ?", (body.email,))
        if lock and lock["locked_until"] > now:
            wait = round(lock["locked_until"] - now)
            raise ApiError(
                429, "locked", f"Too many failed attempts. Try again in {wait} s.", {"Retry-After": str(max(1, wait))}
            )

        user = db.one("SELECT * FROM users WHERE email = ?", (body.email,))
        # verify() always runs Argon2 (against a dummy hash for unknown users): equal timing either way.
        ok = hasher.verify(user["auth_hash"] if user else None, body.auth_hash)

        def fail(code: str, detail: str, event: str = "login_failed"):
            failures = (lock["failures"] if lock else 0) + 1
            locked_until = 0.0
            if failures >= cfg.lockout_threshold:
                delay = min(cfg.lockout_max_seconds, cfg.lockout_base_seconds * 2 ** (failures - cfg.lockout_threshold))
                locked_until = now + delay
            with db.tx() as conn:
                conn.execute(
                    "INSERT INTO login_failures (email, failures, locked_until) VALUES (?, ?, ?) "
                    "ON CONFLICT(email) DO UPDATE SET failures = excluded.failures, "
                    "locked_until = excluded.locked_until",
                    (body.email, failures, locked_until),
                )
                if user:
                    audit(conn, user["id"], event, request)
            raise ApiError(401, code, detail)

        if not ok:
            fail("invalid_credentials", "Invalid email or master password")

        used_recovery = False
        if user["totp_secret"]:
            if body.recovery_code:
                with db.tx() as conn:
                    used_recovery = (
                        conn.execute(
                            "DELETE FROM recovery_codes WHERE code_hash = ? AND user_id = ?",
                            (totp.hash_recovery_code(body.recovery_code), user["id"]),
                        ).rowcount
                        == 1
                    )
                if not used_recovery:
                    fail("invalid_second_factor", "Invalid recovery code", "second_factor_failed")
            elif body.totp:
                step = totp.verify(box.open(user["totp_secret"], user["id"]), body.totp, user["totp_last_step"])
                with db.tx() as conn:
                    # Conditional update = atomic check-and-set: two concurrent logins can't both use one code.
                    accepted = (
                        step is not None
                        and conn.execute(
                            "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                            (step, user["id"], step),
                        ).rowcount
                        == 1
                    )
                if not accepted:
                    fail("invalid_second_factor", "Invalid or already-used authentication code", "second_factor_failed")
            else:
                # Password was right; ask for the second factor. Not counted as a failure.
                raise ApiError(401, "totp_required", "Enter the 6-digit code from your authenticator app")

        with db.tx() as conn:
            conn.execute("DELETE FROM login_failures WHERE email = ?", (body.email,))
            if used_recovery:
                left = conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?", (user["id"],)).fetchone()[
                    0
                ]
                audit(conn, user["id"], "recovery_code_used", request, f"{left} left")
            if hasher.needs_rehash(user["auth_hash"]):  # transparent upgrade when Argon2 params are raised
                conn.execute("UPDATE users SET auth_hash = ? WHERE id = ?", (hasher.hash(body.auth_hash), user["id"]))
            token = start_session(conn, user["id"], request)
            audit(conn, user["id"], "login", request)
        return {
            "token": token,
            "token_type": "bearer",
            "expires_in": cfg.session_idle_seconds,
            "protected_vault_key": user["protected_vault_key"],
            "kdf_salt": user["kdf_salt"],
            "kdf_iterations": user["kdf_iterations"],
        }

    @app.post("/api/v1/auth/logout", status_code=204, tags=["auth"])
    def logout(s: Auth, request: Request):
        with db.tx() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (s.token_hash,))
            audit(conn, s.user_id, "logout", request)
        return Response(status_code=204)

    # ------------------------------------------------------------- account
    @app.get("/api/v1/account", tags=["account"])
    def account(s: Auth):
        u = db.one("SELECT email, created_at, kdf_iterations, totp_secret FROM users WHERE id = ?", (s.user_id,))
        codes_left = db.one("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ?", (s.user_id,))["n"]
        n = db.one("SELECT COUNT(*) AS n FROM items WHERE user_id = ?", (s.user_id,))["n"]
        sessions = db.all(
            "SELECT token_hash, created_at, last_seen, ip, user_agent FROM sessions WHERE user_id = ? "
            "ORDER BY last_seen DESC",
            (s.user_id,),
        )
        return {
            "email": u["email"],
            "created_at": u["created_at"],
            "kdf_iterations": u["kdf_iterations"],
            "items": n,
            "two_factor": u["totp_secret"] is not None,
            "recovery_codes_left": codes_left,
            "sessions": [
                {
                    "current": r["token_hash"] == s.token_hash,
                    "created_at": r["created_at"],
                    "last_seen": r["last_seen"],
                    "ip": r["ip"],
                    "user_agent": r["user_agent"],
                }
                for r in sessions
            ],
        }

    @app.post("/api/v1/account/password", tags=["account"])
    def change_password(body: PasswordChangeIn, s: Auth, request: Request):
        """Re-key the account. Items are untouched: only the wrapped vault key changes."""
        if body.new_kdf_iterations < cfg.min_kdf_iterations:
            raise ApiError(422, "weak_kdf", f"kdf_iterations must be at least {cfg.min_kdf_iterations}")
        user = db.one("SELECT auth_hash FROM users WHERE id = ?", (s.user_id,))
        if not hasher.verify(user["auth_hash"], body.current_auth_hash):
            raise ApiError(403, "invalid_credentials", "Current master password is incorrect")
        with db.tx() as conn:
            conn.execute(
                "UPDATE users SET auth_hash = ?, kdf_salt = ?, kdf_iterations = ?, protected_vault_key = ?, "
                "updated_at = ? WHERE id = ?",
                (
                    hasher.hash(body.new_auth_hash),
                    body.new_kdf_salt,
                    body.new_kdf_iterations,
                    body.new_protected_vault_key,
                    time.time(),
                    s.user_id,
                ),
            )
            # Every other device must re-authenticate with the new password.
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (s.user_id,))
            token = start_session(conn, s.user_id, request)
            audit(conn, s.user_id, "password_changed", request)
        return {"token": token, "token_type": "bearer", "expires_in": cfg.session_idle_seconds}

    @app.delete("/api/v1/account/sessions", tags=["account"])
    def revoke_other_sessions(s: Auth, request: Request):
        with db.tx() as conn:
            n = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (s.user_id, s.token_hash)
            ).rowcount
            audit(conn, s.user_id, "sessions_revoked", request, f"{n} session(s)")
        return {"revoked": n}

    @app.post("/api/v1/account/delete", status_code=204, tags=["account"])
    def delete_account(body: ConfirmIn, s: Auth):
        user = db.one("SELECT auth_hash FROM users WHERE id = ?", (s.user_id,))
        if not hasher.verify(user["auth_hash"], body.auth_hash):
            raise ApiError(403, "invalid_credentials", "Master password is incorrect")
        with db.tx() as conn:
            conn.execute("DELETE FROM users WHERE id = ?", (s.user_id,))  # cascades to items, sessions, audit
        return Response(status_code=204)

    @app.get("/api/v1/audit", tags=["account"])
    def audit_log(s: Auth, limit: int = 50):
        rows = db.all(
            "SELECT event, ip, detail, created_at FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (s.user_id, max(1, min(limit, 200))),
        )
        return [dict(r) for r in rows]

    # ------------------------------------------------------------- two-factor authentication
    def issue_recovery_codes(conn, user_id: str) -> list[str]:
        codes = totp.new_recovery_codes()
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
        conn.executemany(
            "INSERT INTO recovery_codes (code_hash, user_id) VALUES (?, ?)",
            [(totp.hash_recovery_code(c), user_id) for c in codes],
        )
        return codes

    def check_second_factor(user, code: str | None, recovery_code: str | None) -> bool:
        if recovery_code:
            with db.tx() as conn:
                return (
                    conn.execute(
                        "DELETE FROM recovery_codes WHERE code_hash = ? AND user_id = ?",
                        (totp.hash_recovery_code(recovery_code), user["id"]),
                    ).rowcount
                    == 1
                )
        if code:
            step = totp.verify(box.open(user["totp_secret"], user["id"]), code, user["totp_last_step"])
            if step is None:
                return False
            with db.tx() as conn:
                return (
                    conn.execute(
                        "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                        (step, user["id"], step),
                    ).rowcount
                    == 1
                )
        return False

    @app.post("/api/v1/account/2fa/setup", tags=["two-factor"])
    def two_factor_setup(s: Auth):
        """Start enrolment: a new secret is stored as *pending* until a valid code confirms it."""
        user = db.one("SELECT totp_secret FROM users WHERE id = ?", (s.user_id,))
        if user["totp_secret"]:
            raise ApiError(409, "already_enabled", "Two-factor authentication is already on")
        secret_b32 = totp.new_secret()
        with db.tx() as conn:
            conn.execute("UPDATE users SET totp_pending = ? WHERE id = ?", (box.seal(secret_b32, s.user_id), s.user_id))
        return {"secret": secret_b32, "otpauth_uri": totp.provisioning_uri(secret_b32, s.email)}

    @app.post("/api/v1/account/2fa/enable", tags=["two-factor"])
    def two_factor_enable(body: CodeIn, s: Auth, request: Request):
        user = db.one("SELECT totp_pending FROM users WHERE id = ?", (s.user_id,))
        if not user["totp_pending"]:
            raise ApiError(409, "no_pending_setup", "Start setup first")
        step = totp.verify(box.open(user["totp_pending"], s.user_id), body.code)
        if step is None:
            raise ApiError(400, "invalid_code", "That code didn't match; check your phone's clock and try again")
        with db.tx() as conn:
            conn.execute(
                "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = ?",
                (step, s.user_id),
            )
            codes = issue_recovery_codes(conn, s.user_id)
            audit(conn, s.user_id, "two_factor_enabled", request)
        return {"recovery_codes": codes}

    @app.post("/api/v1/account/2fa/disable", tags=["two-factor"])
    def two_factor_disable(body: DisableTwoFactorIn, s: Auth, request: Request):
        user = db.one("SELECT id, auth_hash, totp_secret, totp_last_step FROM users WHERE id = ?", (s.user_id,))
        if not user["totp_secret"]:
            raise ApiError(409, "not_enabled", "Two-factor authentication is off")
        if not hasher.verify(user["auth_hash"], body.auth_hash):
            raise ApiError(403, "invalid_credentials", "Master password is incorrect")
        if not check_second_factor(user, body.code, body.recovery_code):
            raise ApiError(403, "invalid_second_factor", "Invalid or already-used code")
        with db.tx() as conn:
            conn.execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?", (s.user_id,))
            conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (s.user_id,))
            audit(conn, s.user_id, "two_factor_disabled", request)
        return {"two_factor": False}

    @app.post("/api/v1/account/2fa/recovery-codes", tags=["two-factor"])
    def regenerate_recovery_codes(body: CodeIn, s: Auth, request: Request):
        user = db.one("SELECT id, totp_secret, totp_last_step FROM users WHERE id = ?", (s.user_id,))
        if not user["totp_secret"]:
            raise ApiError(409, "not_enabled", "Two-factor authentication is off")
        if not check_second_factor(user, body.code, None):
            raise ApiError(403, "invalid_second_factor", "Invalid or already-used code")
        with db.tx() as conn:
            codes = issue_recovery_codes(conn, s.user_id)
            audit(conn, s.user_id, "recovery_codes_regenerated", request)
        return {"recovery_codes": codes}

    # ------------------------------------------------------------- items

    def item_out(r) -> dict:
        return {
            "id": r["id"],
            "data": r["data"],
            "revision": r["revision"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def check_size(data: str) -> None:
        if len(data) > cfg.max_item_bytes:
            raise ApiError(413, "item_too_large", f"Encrypted item exceeds {cfg.max_item_bytes} bytes")

    @app.get("/api/v1/items", tags=["vault"])
    def list_items(s: Auth):
        rows = db.all("SELECT * FROM items WHERE user_id = ? ORDER BY created_at", (s.user_id,))
        return {"items": [item_out(r) for r in rows]}

    @app.post("/api/v1/items", status_code=201, tags=["vault"])
    def create_item(body: ItemIn, s: Auth, request: Request):
        check_size(body.data)
        now = time.time()
        with db.tx() as conn:
            if (
                conn.execute("SELECT COUNT(*) FROM items WHERE user_id = ?", (s.user_id,)).fetchone()[0]
                >= cfg.max_items_per_user
            ):
                raise ApiError(422, "vault_full", "Item limit reached")
            if conn.execute("SELECT 1 FROM items WHERE id = ?", (str(body.id),)).fetchone():
                raise ApiError(409, "duplicate_id", "Item id already exists")
            conn.execute(
                "INSERT INTO items (id, user_id, data, revision, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)",
                (str(body.id), s.user_id, body.data, now, now),
            )
            audit(conn, s.user_id, "item_created", request, str(body.id))
            row = conn.execute("SELECT * FROM items WHERE id = ?", (str(body.id),)).fetchone()
        return item_out(row)

    @app.post("/api/v1/items/batch", status_code=201, tags=["vault"])
    def create_items_batch(body: BatchIn, s: Auth, request: Request):
        """Bulk import (CSV / backup restore): all items are stored, or none are."""
        ids = [str(i.id) for i in body.items]
        if len(set(ids)) != len(ids):
            raise ApiError(422, "duplicate_id", "Duplicate ids in batch")
        for it in body.items:
            check_size(it.data)
        now = time.time()
        with db.tx() as conn:
            count = conn.execute("SELECT COUNT(*) FROM items WHERE user_id = ?", (s.user_id,)).fetchone()[0]
            if count + len(ids) > cfg.max_items_per_user:
                raise ApiError(422, "vault_full", "Item limit reached")
            marks = ",".join("?" * len(ids))
            if conn.execute(f"SELECT 1 FROM items WHERE id IN ({marks}) LIMIT 1", ids).fetchone():
                raise ApiError(409, "duplicate_id", "An item id already exists")
            conn.executemany(
                "INSERT INTO items (id, user_id, data, revision, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)",
                [(str(i.id), s.user_id, i.data, now, now) for i in body.items],
            )
            audit(conn, s.user_id, "items_imported", request, f"{len(ids)} item(s)")
            rows = conn.execute(f"SELECT * FROM items WHERE id IN ({marks}) ORDER BY created_at", ids).fetchall()
        return {"items": [item_out(r) for r in rows]}

    @app.put("/api/v1/items/{item_id}", tags=["vault"])
    def update_item(item_id: uuid.UUID, body: ItemUpdateIn, s: Auth, request: Request):
        check_size(body.data)
        with db.tx() as conn:
            row = conn.execute("SELECT * FROM items WHERE id = ? AND user_id = ?", (str(item_id), s.user_id)).fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Item not found")
            if row["revision"] != body.revision:
                # Another device saved first: refuse instead of silently overwriting (lost update).
                raise ApiError(409, "conflict", f"Item changed on another device (server revision {row['revision']})")
            conn.execute(
                "UPDATE items SET data = ?, revision = revision + 1, updated_at = ? WHERE id = ?",
                (body.data, time.time(), str(item_id)),
            )
            audit(conn, s.user_id, "item_updated", request, str(item_id))
            row = conn.execute("SELECT * FROM items WHERE id = ?", (str(item_id),)).fetchone()
        return item_out(row)

    @app.delete("/api/v1/items/{item_id}", status_code=204, tags=["vault"])
    def delete_item(item_id: uuid.UUID, s: Auth, request: Request):
        with db.tx() as conn:
            n = conn.execute("DELETE FROM items WHERE id = ? AND user_id = ?", (str(item_id), s.user_id)).rowcount
            if not n:
                raise ApiError(404, "not_found", "Item not found")
            audit(conn, s.user_id, "item_deleted", request, str(item_id))
        return Response(status_code=204)

    # ------------------------------------------------------------- meta & frontend
    @app.get("/api/v1/health", tags=["meta"])
    def health():
        return {
            "status": "ok",
            "kdf": KDF_NAME,
            "min_kdf_iterations": cfg.min_kdf_iterations,
            "server_hash": "argon2id",
        }

    app.mount("/static", StaticFiles(directory=cfg.frontend_dir), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(cfg.frontend_dir / "index.html")

    return app


app = create_app()
