import base64
import os
import time
import uuid

import pytest

from .conftest import ITER
from .vault_client import VaultClient, derive_keys, seal, vault_key_aad

SECRET = "Sup3r-S3cret-B4nk-P@ss"


# ------------------------------------------------------------------ zero knowledge
def test_server_never_stores_plaintext_or_keys(http, make_user, settings):
    u = make_user(password="my master password 123")
    item_id = str(uuid.uuid4())
    assert u.add(item_id, {"name": "HDFC NetBanking", "username": "priyanshi", "password": SECRET}).status_code == 201
    http.app.state.db.close()  # flush WAL so the main file holds everything
    raw = b"".join(p.read_bytes() for p in settings.db_path.parent.glob("vault.db*"))
    for needle in [
        SECRET,
        "HDFC NetBanking",
        "my master password 123",
        base64.b64encode(u.vault_key).decode(),
        base64.b64encode(u.enc_key).decode(),
    ]:
        assert needle.encode() not in raw, f"{needle!r} leaked into the database"


def test_stored_auth_hash_is_argon2id_not_the_auth_key(http, make_user):
    u = make_user()
    row = http.app.state.db.one("SELECT auth_hash FROM users WHERE email = ?", (u.email,))
    assert row["auth_hash"].startswith("$argon2id$")
    assert u.auth_hash() not in row["auth_hash"]


def test_full_round_trip(make_user):
    u = make_user()
    ids = [str(uuid.uuid4()) for _ in range(3)]
    for i, item_id in enumerate(ids):
        u.add(item_id, {"name": f"site {i}", "password": f"pw{i}"})
    got = {it["id"]: it["plain"] for it in u.items()}
    assert got == {item_id: {"name": f"site {i}", "password": f"pw{i}"} for i, item_id in enumerate(ids)}


# ------------------------------------------------------------------ auth
def test_wrong_password_rejected(http, make_user):
    u = make_user(login=False)
    r = u.login("wrong password")
    assert r.status_code == 401 and r.json()["error"] == "invalid_credentials"


def test_prelogin_does_not_reveal_account_existence(http, make_user):
    make_user(email="exists@example.com")
    known = http.post("/api/v1/auth/prelogin", json={"email": "exists@example.com"}).json()
    unknown1 = http.post("/api/v1/auth/prelogin", json={"email": "ghost@example.com"}).json()
    unknown2 = http.post("/api/v1/auth/prelogin", json={"email": "ghost@example.com"}).json()
    assert set(known) == set(unknown1) and unknown1 == unknown2  # stable fake salt, same shape
    assert len(base64.b64decode(unknown1["kdf_salt"])) == 16


def test_unknown_user_and_wrong_password_look_identical(http, make_user):
    make_user(email="real@example.com", login=False)
    _, auth = derive_keys("x", base64.b64encode(os.urandom(16)).decode(), ITER)
    a = http.post("/api/v1/auth/login", json={"email": "real@example.com", "auth_hash": auth})
    b = http.post("/api/v1/auth/login", json={"email": "nobody@example.com", "auth_hash": auth})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_lockout_after_repeated_failures(http, make_user):
    u = make_user(login=False)
    codes = [u.login("nope").status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    r = u.login()  # even the right password is refused while locked
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_weak_kdf_rejected(http, settings):
    weak = VaultClient(http, "weak@example.com", "pw", iterations=ITER - 1)
    r = weak.register()
    assert r.status_code == 422 and r.json()["error"] == "weak_kdf"


def test_duplicate_email(http, make_user):
    make_user(email="dup@example.com", login=False)
    assert VaultClient(http, "DUP@example.com", "x", ITER).register().status_code == 409


@pytest.mark.parametrize(
    "payload",
    [
        {"email": "not-an-email", "auth_hash": "A" * 43 + "="},
        {"email": "a@b.co", "auth_hash": "short"},
        {"email": "a@b.co"},
    ],
)
def test_login_validation(http, payload):
    assert http.post("/api/v1/auth/login", json=payload).status_code == 422


def test_requires_bearer_token(http):
    assert http.get("/api/v1/items").status_code == 401
    assert http.get("/api/v1/items", headers={"Authorization": "Bearer forged"}).status_code == 401


def test_session_token_is_stored_hashed(http, make_user):
    u = make_user()
    stored = [r["token_hash"] for r in http.app.state.db.all("SELECT token_hash FROM sessions")]
    assert u.token not in stored and len(stored[0]) == 64


def test_idle_session_expires(http, make_user, settings):
    u = make_user()
    with http.app.state.db.tx() as conn:
        conn.execute("UPDATE sessions SET last_seen = ?", (time.time() - settings.session_idle_seconds - 1,))
    r = http.get("/api/v1/items", headers=u.headers)
    assert r.status_code == 401 and r.json()["error"] == "session_expired"


def test_logout_invalidates_token(http, make_user):
    u = make_user()
    assert http.post("/api/v1/auth/logout", headers=u.headers).status_code == 204
    assert http.get("/api/v1/items", headers=u.headers).status_code == 401


# ------------------------------------------------------------------ isolation & integrity
def test_users_cannot_touch_each_others_items(http, make_user):
    alice = make_user(email="alice@example.com")
    bob = make_user(email="bob@example.com")
    item_id = str(uuid.uuid4())
    alice.add(item_id, {"password": "alice-secret"})
    assert bob.items() == []
    blob = seal(bob.vault_key, b"{}", f"securevault/item/v1:{item_id}")
    assert (
        http.put(f"/api/v1/items/{item_id}", json={"data": blob, "revision": 1}, headers=bob.headers).status_code == 404
    )
    assert http.delete(f"/api/v1/items/{item_id}", headers=bob.headers).status_code == 404
    assert alice.items()[0]["plain"] == {"password": "alice-secret"}


def test_server_swapping_ciphertexts_is_detected(http, make_user):
    """A malicious server moves item A's ciphertext into item B: the client must refuse it."""
    from cryptography.exceptions import InvalidTag

    u = make_user()
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    u.add(a, {"name": "bank", "password": "real"})
    u.add(b, {"name": "forum", "password": "junk"})
    with http.app.state.db.tx() as conn:
        data_a = conn.execute("SELECT data FROM items WHERE id = ?", (a,)).fetchone()[0]
        conn.execute("UPDATE items SET data = ? WHERE id = ?", (data_a, b))
    with pytest.raises(InvalidTag):
        u.items()


def test_optimistic_concurrency(make_user):
    u = make_user()
    item_id = str(uuid.uuid4())
    u.add(item_id, {"v": 0})
    assert u.update(item_id, {"v": 1}, revision=1).json()["revision"] == 2
    stale = u.update(item_id, {"v": "from an old tab"}, revision=1)
    assert stale.status_code == 409 and stale.json()["error"] == "conflict"
    assert u.items()[0]["plain"] == {"v": 1}


def test_rejects_non_ciphertext_payloads(http, make_user):
    u = make_user()
    r = http.post(
        "/api/v1/items", json={"id": str(uuid.uuid4()), "data": '{"password": "plaintext!"}'}, headers=u.headers
    )
    assert r.status_code == 422


def test_item_size_limit(http, make_user, settings):
    u = make_user()
    big = u.add(str(uuid.uuid4()), {"notes": "x" * (settings.max_item_bytes)})
    assert big.status_code == 413


def test_duplicate_item_id(make_user):
    u = make_user()
    item_id = str(uuid.uuid4())
    u.add(item_id, {})
    assert u.add(item_id, {}).status_code == 409


# ------------------------------------------------------------------ account management
def test_password_change_rekeys_without_touching_items(http, make_user):
    u = make_user(password="old master password")
    other_device = VaultClient(http, u.email, "old master password", ITER)
    other_device.login()
    item_id = str(uuid.uuid4())
    u.add(item_id, {"password": "kept"})
    before = http.get("/api/v1/items", headers=u.headers).json()["items"][0]["data"]

    assert u.change_password("brand new master password").status_code == 200
    after = http.get("/api/v1/items", headers=u.headers).json()["items"][0]["data"]
    assert before == after  # items were not re-encrypted: only the vault key was re-wrapped

    assert http.get("/api/v1/items", headers=other_device.headers).status_code == 401  # other sessions revoked
    assert VaultClient(http, u.email, "old master password", ITER).login().status_code == 401
    fresh = VaultClient(http, u.email, "brand new master password", ITER)
    assert fresh.login().status_code == 200 and fresh.items()[0]["plain"] == {"password": "kept"}


def test_password_change_requires_current_password(http, make_user):
    u = make_user()
    salt = base64.b64encode(os.urandom(16)).decode()
    enc, auth = derive_keys("new", salt, ITER)
    r = http.post(
        "/api/v1/account/password",
        headers=u.headers,
        json={
            "current_auth_hash": derive_keys("wrong", salt, ITER)[1],
            "new_auth_hash": auth,
            "new_kdf_salt": salt,
            "new_kdf_iterations": ITER,
            "new_protected_vault_key": seal(enc, u.vault_key, vault_key_aad(u.email)),
        },
    )
    assert r.status_code == 403


def test_revoke_other_sessions(http, make_user):
    u = make_user()
    laptop = VaultClient(http, u.email, u.password, ITER)
    laptop.login()
    assert http.delete("/api/v1/account/sessions", headers=u.headers).json() == {"revoked": 1}
    assert http.get("/api/v1/items", headers=laptop.headers).status_code == 401
    assert http.get("/api/v1/items", headers=u.headers).status_code == 200


def test_account_and_audit(http, make_user):
    u = make_user()
    u.add(str(uuid.uuid4()), {})
    u.login("wrong")
    acct = http.get("/api/v1/account", headers=u.headers).json()
    assert acct["items"] == 1 and any(s["current"] for s in acct["sessions"])
    events = [e["event"] for e in http.get("/api/v1/audit", headers=u.headers).json()]
    assert events[:3] == ["login_failed", "item_created", "login"] and "account_created" in events


def test_delete_account_cascades(http, make_user):
    u = make_user()
    u.add(str(uuid.uuid4()), {})
    assert http.post("/api/v1/account/delete", headers=u.headers, json={"auth_hash": u.auth_hash()}).status_code == 204
    db = http.app.state.db
    assert db.one("SELECT COUNT(*) n FROM items")["n"] == 0 and db.one("SELECT COUNT(*) n FROM sessions")["n"] == 0
    assert u.login().status_code == 401


# ------------------------------------------------------------------ transport hardening
def test_security_headers(http):
    r = http.get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "no-referrer"
    assert http.get("/api/v1/health").headers["cache-control"] == "no-store"


def test_frame_ancestors_on_hugging_face(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.main import create_app

    monkeypatch.setenv("SPACE_ID", "someone/securevault")
    cfg = Settings(db_path=tmp_path / "v.db", secret_path=tmp_path / "k", argon2_time_cost=1, argon2_memory_kib=8192)
    r = TestClient(create_app(cfg)).get("/")
    assert "frame-ancestors https://huggingface.co;" in r.headers["content-security-policy"]
    assert "x-frame-options" not in r.headers


def test_auth_rate_limit_per_ip(http):
    http.app.state.auth_bucket.capacity = 3
    _, auth = derive_keys("x", base64.b64encode(os.urandom(16)).decode(), ITER)
    codes = [
        http.post("/api/v1/auth/login", json={"email": f"u{i}@example.com", "auth_hash": auth}).status_code
        for i in range(5)
    ]
    assert codes[:3] == [401] * 3 and codes[4] == 429
