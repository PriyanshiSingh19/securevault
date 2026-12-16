import time
import uuid

import pytest

from app import totp

from .vault_client import item_aad, seal


@pytest.fixture
def clock(monkeypatch):
    """Controllable time for TOTP (codes change every 30 s)."""
    state = {"t": 1_800_000_000.0}
    monkeypatch.setattr(totp.time, "time", lambda: state["t"])
    return state


def enable_2fa(http, u, clock):
    setup = http.post("/api/v1/account/2fa/setup", headers=u.headers).json()
    r = http.post("/api/v1/account/2fa/enable", headers=u.headers, json={"code": totp.totp(setup["secret"])})
    assert r.status_code == 200
    clock["t"] += 30  # the enrolment code is now used; move to the next step
    return setup["secret"], r.json()["recovery_codes"]


def test_setup_returns_scannable_uri(http, make_user):
    u = make_user()
    setup = http.post("/api/v1/account/2fa/setup", headers=u.headers).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/SecureVault%3A") and setup["secret"] in setup["otpauth_uri"]


def test_enable_requires_valid_code(http, make_user):
    u = make_user()
    http.post("/api/v1/account/2fa/setup", headers=u.headers)
    assert http.post("/api/v1/account/2fa/enable", headers=u.headers, json={"code": "000000"}).status_code == 400
    assert http.get("/api/v1/account", headers=u.headers).json()["two_factor"] is False


def test_login_requires_second_factor(http, make_user, clock):
    u = make_user()
    secret, codes = enable_2fa(http, u, clock)
    assert len(codes) == 10
    r = u.login()
    assert r.status_code == 401 and r.json()["error"] == "totp_required"
    assert u.login(totp="123456").json()["error"] == "invalid_second_factor"
    assert u.login(totp=totp.totp(secret)).status_code == 200
    acct = http.get("/api/v1/account", headers=u.headers).json()
    assert acct["two_factor"] is True and acct["recovery_codes_left"] == 10


def test_codes_cannot_be_replayed(http, make_user, clock):
    u = make_user()
    secret, _ = enable_2fa(http, u, clock)
    code = totp.totp(secret)
    assert u.login(totp=code).status_code == 200
    clock["t"] += 5  # same 30-second window
    r = u.login(totp=code)
    assert r.status_code == 401 and r.json()["error"] == "invalid_second_factor"


def test_wrong_codes_count_towards_lockout(http, make_user, clock):
    u = make_user()
    enable_2fa(http, u, clock)
    codes = [u.login(totp="111111").status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429


def test_recovery_codes_are_single_use(http, make_user, clock):
    u = make_user()
    _, codes = enable_2fa(http, u, clock)
    assert u.login(recovery_code=codes[0].lower()).status_code == 200  # case-insensitive
    assert u.login(recovery_code=codes[0]).json()["error"] == "invalid_second_factor"
    assert http.get("/api/v1/account", headers=u.headers).json()["recovery_codes_left"] == 9
    events = [e["event"] for e in http.get("/api/v1/audit", headers=u.headers).json()]
    assert "recovery_code_used" in events and "second_factor_failed" in events


def test_totp_secret_encrypted_at_rest(http, make_user, clock, settings):
    u = make_user()
    secret, codes = enable_2fa(http, u, clock)
    row = http.app.state.db.one("SELECT totp_secret FROM users WHERE email = ?", (u.email,))
    assert secret not in row["totp_secret"]
    http.app.state.db.close()
    raw = b"".join(p.read_bytes() for p in settings.db_path.parent.glob("vault.db*"))
    assert secret.encode() not in raw and codes[0].encode() not in raw


def test_disable_requires_password_and_code(http, make_user, clock):
    u = make_user()
    secret, _ = enable_2fa(http, u, clock)
    assert u.login(totp=totp.totp(secret)).status_code == 200
    clock["t"] += 30
    bad_pw = http.post(
        "/api/v1/account/2fa/disable",
        headers=u.headers,
        json={"auth_hash": u.auth_hash("wrong"), "code": totp.totp(secret)},
    )
    assert bad_pw.status_code == 403
    clock["t"] += 30
    ok = http.post(
        "/api/v1/account/2fa/disable", headers=u.headers, json={"auth_hash": u.auth_hash(), "code": totp.totp(secret)}
    )
    assert ok.status_code == 200 and u.login().status_code == 200


def test_regenerate_recovery_codes_invalidates_old(http, make_user, clock):
    u = make_user()
    secret, old = enable_2fa(http, u, clock)
    assert u.login(totp=totp.totp(secret)).status_code == 200
    clock["t"] += 30
    new = http.post("/api/v1/account/2fa/recovery-codes", headers=u.headers, json={"code": totp.totp(secret)}).json()
    assert set(new["recovery_codes"]).isdisjoint(old)
    assert u.login(recovery_code=old[1]).status_code == 401
    assert u.login(recovery_code=new["recovery_codes"][0]).status_code == 200


# ------------------------------------------------------------------ batch import
def blobs(u, n):
    ids = [str(uuid.uuid4()) for _ in range(n)]
    return [{"id": i, "data": seal(u.vault_key, b'{"name": "x"}', item_aad(i))} for i in ids]


def test_batch_import(http, make_user):
    u = make_user()
    r = http.post("/api/v1/items/batch", headers=u.headers, json={"items": blobs(u, 50)})
    assert r.status_code == 201 and len(r.json()["items"]) == 50
    assert len(u.items()) == 50


def test_batch_is_all_or_nothing(http, make_user):
    u = make_user()
    existing = blobs(u, 1)
    http.post("/api/v1/items", headers=u.headers, json=existing[0])
    r = http.post("/api/v1/items/batch", headers=u.headers, json={"items": blobs(u, 5) + existing})
    assert r.status_code == 409 and len(u.items()) == 1  # none of the 5 new items were stored


def test_batch_limits(http, make_user):
    u = make_user()
    assert http.post("/api/v1/items/batch", headers=u.headers, json={"items": blobs(u, 501)}).status_code == 422
    dup = blobs(u, 1) * 2
    assert http.post("/api/v1/items/batch", headers=u.headers, json={"items": dup}).status_code == 422


def test_migration_adds_columns_to_old_database(tmp_path):
    import sqlite3

    from app.db import Database

    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, auth_hash TEXT NOT NULL, "
        "kdf_salt TEXT NOT NULL, kdf_iterations INTEGER NOT NULL, protected_vault_key TEXT NOT NULL, "
        "created_at REAL NOT NULL, updated_at REAL NOT NULL)"
    )
    con.execute("INSERT INTO users VALUES ('u', 'a@b.co', 'h', 's', 1, 'k', ?, ?)", (time.time(), time.time()))
    con.commit()
    con.close()
    db = Database(path)
    row = db.one("SELECT totp_secret, totp_last_step FROM users WHERE id = 'u'")
    assert row["totp_secret"] is None and row["totp_last_step"] == 0
