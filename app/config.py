"""Server configuration (environment variables prefixed SECUREVAULT_)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(f"SECUREVAULT_{name}", default)


def _load_or_create_secret(path: Path) -> bytes:
    """Server-side secret used only to derive *fake* KDF salts for unknown emails."""
    env = _env("SERVER_SECRET", "")
    if env:
        return env.encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_bytes(secrets.token_bytes(32))
        path.chmod(0o600)
    return path.read_bytes()


@dataclass(frozen=True)
class Settings:
    db_path: Path = field(default_factory=lambda: Path(_env("DB_PATH", str(ROOT / "data" / "vault.db"))))
    secret_path: Path = field(default_factory=lambda: Path(_env("SECRET_PATH", str(ROOT / "data" / "server.key"))))
    frontend_dir: Path = ROOT / "frontend"

    # Client KDF policy: the server refuses accounts weaker than this.
    min_kdf_iterations: int = field(default_factory=lambda: int(_env("MIN_KDF_ITERATIONS", "600000")))
    default_kdf_iterations: int = 600_000

    # Argon2id parameters for hashing the client's auth key (RFC 9106 / OWASP guidance).
    argon2_time_cost: int = field(default_factory=lambda: int(_env("ARGON2_TIME_COST", "3")))
    argon2_memory_kib: int = field(default_factory=lambda: int(_env("ARGON2_MEMORY_KIB", "65536")))
    argon2_parallelism: int = 4

    # Sessions
    session_idle_seconds: int = field(default_factory=lambda: int(_env("SESSION_IDLE_SECONDS", "900")))
    session_absolute_seconds: int = field(default_factory=lambda: int(_env("SESSION_ABSOLUTE_SECONDS", "28800")))

    # Brute-force protection: exponential lockout after N consecutive failures per account.
    lockout_threshold: int = 5
    lockout_base_seconds: int = 30
    lockout_max_seconds: int = 900

    # Limits
    max_item_bytes: int = 64 * 1024
    max_items_per_user: int = 5000
    hsts: bool = field(default_factory=lambda: _env("HSTS", "0") == "1")
    # Who may embed the app in an iframe. Hugging Face shows Spaces inside an iframe on huggingface.co,
    # so allow exactly that origin when running there (HF sets SPACE_ID); otherwise nobody may frame it.
    frame_ancestors: str = field(
        default_factory=lambda: _env(
            "FRAME_ANCESTORS", "https://huggingface.co" if os.environ.get("SPACE_ID") else "'none'"
        )
    )

    @property
    def server_secret(self) -> bytes:
        return _load_or_create_secret(self.secret_path)


settings = Settings()
