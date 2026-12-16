// Run with: node --test tests/js/
import assert from "node:assert/strict";
import test from "node:test";

import * as c from "../../frontend/js/crypto.js";
import * as pw from "../../frontend/js/passwords.js";

const ITER = 1000; // fast for tests; production default is 600k
const SALT = c.b64(new Uint8Array(16).fill(7));

test("key derivation is deterministic and password-sensitive", async () => {
  const a = await c.deriveKeys("correct horse battery staple", SALT, ITER);
  const b = await c.deriveKeys("correct horse battery staple", SALT, ITER);
  const d = await c.deriveKeys("correct horse battery stapl3", SALT, ITER);
  assert.equal(a.authHash, b.authHash);
  assert.notEqual(a.authHash, d.authHash);
  assert.equal(c.unb64(a.authHash).length, 32);
});

test("unicode passwords are NFKC-normalised", async () => {
  const composed = await c.deriveKeys("café", SALT, ITER);
  const decomposed = await c.deriveKeys("café", SALT, ITER);
  assert.equal(composed.authHash, decomposed.authHash);
});

test("encryption key is non-extractable", async () => {
  const { encKey } = await c.deriveKeys("pw", SALT, ITER);
  assert.equal(encKey.extractable, false);
  await assert.rejects(globalThis.crypto.subtle.exportKey("raw", encKey));
});

test("item round-trip, fresh IV each time", async () => {
  const { encKey } = await c.deriveKeys("pw", SALT, ITER);
  const { vaultKey } = await c.createVaultKey(encKey, "a@b.com");
  const item = { name: "GitHub", username: "priyanshi", password: "s3cr3t!", notes: "मेरा नोट" };
  const x = await c.encryptItem(vaultKey, "id-1", item);
  const y = await c.encryptItem(vaultKey, "id-1", item);
  assert.notEqual(x, y); // random nonce
  assert.deepEqual(await c.decryptItem(vaultKey, "id-1", x), item);
  assert.ok(!x.includes("s3cr3t"));
});

test("tampering is detected (GCM tag)", async () => {
  const { encKey } = await c.deriveKeys("pw", SALT, ITER);
  const { vaultKey } = await c.createVaultKey(encKey, "a@b.com");
  const blob = await c.encryptItem(vaultKey, "id-1", { p: "x" });
  const [v, iv, ct] = blob.split(".");
  const bytes = c.unb64(ct); bytes[0] ^= 1;
  await assert.rejects(c.decryptItem(vaultKey, "id-1", `${v}.${iv}.${c.b64(bytes)}`), /tampered/);
});

test("ciphertext cannot be moved to another item (AAD binding)", async () => {
  const { encKey } = await c.deriveKeys("pw", SALT, ITER);
  const { vaultKey } = await c.createVaultKey(encKey, "a@b.com");
  const blob = await c.encryptItem(vaultKey, "bank", { p: "x" });
  await assert.rejects(c.decryptItem(vaultKey, "email", blob));
});

test("wrong master password cannot unlock the vault key", async () => {
  const reg = await c.buildRegistration("A@B.com", "right password", ITER);
  assert.equal(reg.payload.email, "a@b.com");
  const wrong = await c.deriveKeys("wrong password", reg.payload.kdf_salt, ITER);
  await assert.rejects(c.unlockVaultKey(wrong.encKey, "a@b.com", reg.payload.protected_vault_key));
  const right = await c.deriveKeys("right password", reg.payload.kdf_salt, ITER);
  const vk = await c.unlockVaultKey(right.encKey, "a@b.com", reg.payload.protected_vault_key);
  const blob = await c.encryptItem(reg.vaultKey, "i", { ok: 1 });
  assert.deepEqual(await c.decryptItem(vk, "i", blob), { ok: 1 });
});

test("master password change re-wraps the same vault key", async () => {
  const reg = await c.buildRegistration("a@b.com", "old", ITER);
  const blob = await c.encryptItem(reg.vaultKey, "i", { secret: 42 });
  const next = await c.deriveKeys("new", c.b64(c.randomBytes(16)), ITER);
  const rewrapped = await c.rewrapVaultKey(reg.encKey, next.encKey, "a@b.com", reg.payload.protected_vault_key);
  const vk = await c.unlockVaultKey(next.encKey, "a@b.com", rewrapped);
  assert.deepEqual(await c.decryptItem(vk, "i", blob), { secret: 42 }); // old items still readable
});

test("rejects malformed blobs", async () => {
  const { encKey } = await c.deriveKeys("pw", SALT, ITER);
  for (const bad of ["", "v2.a.b", "v1.onlytwo", null]) await assert.rejects(c.decryptItem(encKey, "i", bad));
});

test("HIBP check sends only a 5-char prefix and matches locally", async () => {
  const hash = await c.sha1Hex("password");
  assert.equal(hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
  let requested;
  const fake = async (url) => {
    requested = url;
    return { ok: true, text: async () => "003D68EB55068C33ACE09247EE4C639306B:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nFFFF:0" };
  };
  assert.equal(await c.pwnedCount("password", fake), 9545824);
  assert.ok(requested.endsWith("/range/5BAA6"));
  assert.ok(!requested.includes("1E4C9B93"));
  assert.equal(await c.pwnedCount("not-in-list", async () => ({ ok: true, text: async () => "ABC:1" })), 0);
});

// ------------------------------------------------------------------ passwords
test("randomInt is unbiased (chi-square)", () => {
  const n = 6, trials = 60000, counts = new Array(n).fill(0);
  for (let i = 0; i < trials; i++) counts[pw.randomInt(n)]++;
  const expected = trials / n;
  const chi2 = counts.reduce((s, o) => s + (o - expected) ** 2 / expected, 0);
  assert.ok(chi2 < 20.5, `chi2=${chi2}`); // p ≈ 0.001 critical value for 5 degrees of freedom
});

test("randomInt rejection sampling discards the biased tail", () => {
  // max = 3: limit = floor(2^32/3)*3 = 4294967295; the value 4294967295 must be rejected.
  const seq = [4294967295, 4];
  const rng = (buf) => { buf[0] = seq.shift(); };
  assert.equal(pw.randomInt(3, rng), 1);
  assert.equal(seq.length, 0);
});

test("generated passwords honour options", () => {
  for (let i = 0; i < 200; i++) {
    const p = pw.generatePassword({ length: 16 });
    assert.equal(p.length, 16);
    assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /[0-9]/); assert.match(p, /[^a-zA-Z0-9]/);
  }
  assert.match(pw.generatePassword({ length: 30, upper: false, symbols: false }), /^[a-z0-9]{30}$/);
  assert.doesNotMatch(pw.generatePassword({ length: 128, avoidAmbiguous: true }), /[Il1O0o]/);
  assert.throws(() => pw.generatePassword({ lower: false, upper: false, digits: false, symbols: false }));
  assert.throws(() => pw.generatePassword({ length: 2 }));
  assert.equal(pw.generatorEntropyBits({ length: 20 }), Math.round(20 * Math.log2(26 + 26 + 10 + 25)));
});

test("strength estimator", () => {
  assert.equal(pw.estimateStrength("password").score, 0);
  assert.equal(pw.estimateStrength("P@ssw0rd").score, 0); // leet-speak of a common password
  assert.equal(pw.estimateStrength("India@123").score <= 1, true);
  assert.ok(pw.estimateStrength("qwertyuiop1234").score <= 1);
  assert.ok(pw.estimateStrength("priyanshi2004!", ["priyanshi"]).feedback.some((f) => /name/.test(f)));
  assert.equal(pw.estimateStrength("v7#Qm!2zLp@9Rk$wX4tB").score, 4);
  assert.ok(pw.estimateStrength("correct horse battery staple").score >= 3);
  assert.equal(pw.estimateStrength("").score, 0);
});
