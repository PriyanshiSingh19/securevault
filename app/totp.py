"""Time-based one-time passwords (RFC 6238 on top of HOTP, RFC 4226), implemented from the specs.

Compatible with Google Authenticator, Microsoft Authenticator, Authy, 1Password, etc.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

STEP = 30  # seconds per code
DIGITS = 6
WINDOW = 1  # accept the previous / next step too (clock drift, slow typing)

_DIGEST = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def new_secret() -> str:
    """160-bit secret, base32 without padding (RFC 4226 recommends >= 128 bits; 160 matches SHA-1's block)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _b32decode(secret: str) -> bytes:
    s = secret.replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS, algorithm: str = "SHA1") -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), _DIGEST[algorithm]).digest()
    offset = mac[-1] & 0x0F  # dynamic truncation (RFC 4226 §5.3)
    code = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)


def totp(secret: str, at: float | None = None, digits: int = DIGITS, algorithm: str = "SHA1") -> str:
    return hotp(_b32decode(secret), int((time.time() if at is None else at) // STEP), digits, algorithm)


def verify(secret: str, code: str, last_step: int = 0, at: float | None = None) -> int | None:
    """Return the matched time step if `code` is valid and newer than `last_step`, else None.

    Storing the returned step and passing it back as `last_step` makes every
    code single-use: an attacker who shoulder-surfs or phishes a code can't
    replay it, even inside its 30-second window.
    """
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == DIGITS):
        return None
    key = _b32decode(secret)
    now = int((time.time() if at is None else at) // STEP)
    for step in range(now - WINDOW, now + WINDOW + 1):
        if step > last_step and hmac.compare_digest(hotp(key, step), code):
            return step
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "SecureVault") -> str:
    """otpauth:// URI encoded in the QR code (Google Authenticator Key URI format)."""
    label = quote(f"{issuer}:{account}")
    query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": DIGITS, "period": STEP})
    return f"otpauth://totp/{label}?{query}"


# ------------------------------------------------------------------ recovery codes
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I to avoid transcription errors


def new_recovery_codes(n: int = 10) -> list[str]:
    """Each code: 12 symbols from a 32-symbol alphabet = 60 bits of entropy."""
    return ["-".join("".join(secrets.choice(_ALPHABET) for _ in range(4)) for _ in range(3)) for _ in range(n)]


def hash_recovery_code(code: str) -> str:
    # High-entropy random codes don't need a slow hash: brute-forcing 2^60 SHA-256 preimages is infeasible.
    return hashlib.sha256(code.strip().upper().replace(" ", "").encode()).hexdigest()
