import base64

import pytest

from app import totp

# RFC 6238 Appendix B: shared secrets are the ASCII strings below; 8-digit codes.
RFC_SECRETS = {
    "SHA1": b"12345678901234567890",
    "SHA256": b"12345678901234567890123456789012",
    "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234",
}
RFC_VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


@pytest.mark.parametrize("t,sha1,sha256,sha512", RFC_VECTORS)
def test_rfc6238_vectors(t, sha1, sha256, sha512):
    for algo, expected in (("SHA1", sha1), ("SHA256", sha256), ("SHA512", sha512)):
        secret = base64.b32encode(RFC_SECRETS[algo]).decode()
        assert totp.totp(secret, at=t, digits=8, algorithm=algo) == expected


def test_rfc4226_hotp_vectors():
    expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
    assert [totp.hotp(b"12345678901234567890", i) for i in range(10)] == expected


def test_verify_accepts_adjacent_steps_only():
    s = totp.new_secret()
    t = 1_700_000_000
    assert totp.verify(s, totp.totp(s, at=t), at=t) == t // 30
    assert totp.verify(s, totp.totp(s, at=t - 30), at=t) is not None  # previous step (clock drift)
    assert totp.verify(s, totp.totp(s, at=t + 30), at=t) is not None  # next step
    assert totp.verify(s, totp.totp(s, at=t - 90), at=t) is None  # too old


def test_verify_rejects_replay():
    s = totp.new_secret()
    t = 1_700_000_000
    code = totp.totp(s, at=t)
    step = totp.verify(s, code, at=t)
    assert totp.verify(s, code, last_step=step, at=t + 5) is None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", None])
def test_verify_rejects_malformed(bad):
    assert totp.verify(totp.new_secret(), bad) is None


def test_secret_and_uri():
    s = totp.new_secret()
    assert len(base64.b32decode(s + "=" * (-len(s) % 8))) == 20
    uri = totp.provisioning_uri(s, "a@b.com")
    assert uri.startswith("otpauth://totp/SecureVault%3Aa%40b.com?") and f"secret={s}" in uri


def test_recovery_codes():
    codes = totp.new_recovery_codes()
    assert len(set(codes)) == 10 and all(len(c) == 14 and c.count("-") == 2 for c in codes)
    assert totp.hash_recovery_code(codes[0].lower()) == totp.hash_recovery_code(codes[0])
