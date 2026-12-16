import assert from "node:assert/strict";
import test from "node:test";

import * as C from "../../frontend/js/crypto.js";
import * as T from "../../frontend/js/transfer.js";

test("RFC 4180 CSV parsing", () => {
  const csv = '﻿name,url,username,password,note\r\n"Bank, Ltd","https://b.in","a","p""q","line1\nline2"\r\nPlain,https://x.com,u,pw,\n';
  assert.deepEqual(T.parseCSV(csv), [
    ["name", "url", "username", "password", "note"],
    ["Bank, Ltd", "https://b.in", "a", 'p"q', "line1\nline2"],
    ["Plain", "https://x.com", "u", "pw", ""],
  ]);
  assert.throws(() => T.parseCSV('a,"unterminated'), /quoted/);
});

test("Chrome export", () => {
  const items = T.csvToItems("name,url,username,password,note\nGitHub,https://github.com/login,priyanshi,gh-pass,work\n");
  assert.equal(items.length, 1);
  assert.deepEqual({ ...items[0], pw_updated_at: 0 }, { type: "login", name: "GitHub", url: "https://github.com/login",
    username: "priyanshi", password: "gh-pass", notes: "work", favorite: false, pw_updated_at: 0 });
});

test("Bitwarden export (and skips non-login rows)", () => {
  const csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
    ",1,login,Gmail,,,0,https://mail.google.com,me@gmail.com,g-pass,\n" +
    ",,note,Secret note,text,,0,,,,\n";
  const items = T.csvToItems(csv);
  assert.equal(items.length, 1);
  assert.equal(items[0].name, "Gmail"); assert.equal(items[0].favorite, true); assert.equal(items[0].password, "g-pass");
});

test("Firefox export (no name column -> hostname)", () => {
  const items = T.csvToItems('"url","username","password","httpRealm"\n"https://www.amazon.in","me","az",""\n');
  assert.equal(items[0].name, "amazon.in");
});

test("rejects CSV without a password column", () => {
  assert.throws(() => T.csvToItems("a,b\n1,2\n"), /password column/);
});

test("encrypted backup round-trip into a different vault", async () => {
  const ITER = 1000;
  const reg = await C.buildRegistration("a@b.com", "old master", ITER);
  const plain = [{ name: "One", password: "1" }, { name: "Two", password: "2" }];
  const stored = await T.sealForUpload(reg.vaultKey, plain);
  const backup = T.buildBackup({ email: "a@b.com", kdfSalt: reg.payload.kdf_salt, kdfIterations: ITER,
    protectedKey: reg.payload.protected_vault_key, items: stored });
  const json = JSON.parse(JSON.stringify(backup));
  assert.ok(!JSON.stringify(json).includes('"password":"1"'));

  await assert.rejects(T.openBackup(json, "wrong"), /Wrong password/);
  const { items, corrupted } = await T.openBackup(json, "old master");
  assert.deepEqual(items, plain); assert.equal(corrupted, 0);

  const other = await C.buildRegistration("new@b.com", "another", ITER);
  const resealed = await T.sealForUpload(other.vaultKey, items);
  assert.notEqual(resealed[0].id, stored[0].id); // fresh ids
  assert.deepEqual(await C.decryptItem(other.vaultKey, resealed[1].id, resealed[1].data), plain[1]);
});

test("tampered backup items are reported, not trusted", async () => {
  const reg = await C.buildRegistration("a@b.com", "pw", 1000);
  const stored = await T.sealForUpload(reg.vaultKey, [{ n: 1 }, { n: 2 }]);
  stored[1].id = "swapped-id";
  const b = T.buildBackup({ email: "a@b.com", kdfSalt: reg.payload.kdf_salt, kdfIterations: 1000,
    protectedKey: reg.payload.protected_vault_key, items: stored });
  const { items, corrupted } = await T.openBackup(b, "pw");
  assert.equal(items.length, 1); assert.equal(corrupted, 1);
});
