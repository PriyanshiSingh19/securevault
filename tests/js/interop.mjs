// Helper for tests/test_interop.py: proves the browser crypto and the Python reference client agree.
// usage: node interop.mjs derive <password> <saltB64> <iterations>
//        node interop.mjs encrypt <encKeyPassword> <saltB64> <iterations> <email> <itemId> <json>
//        node interop.mjs decrypt <password> <saltB64> <iterations> <email> <protectedVaultKey> <itemId> <blob>
import * as c from "../../frontend/js/crypto.js";

const [cmd, password, salt, iterStr, ...rest] = process.argv.slice(2);
const iterations = Number(iterStr);
const out = (x) => process.stdout.write(JSON.stringify(x));

if (cmd === "derive") {
  const { authHash } = await c.deriveKeys(password, salt, iterations);
  out({ authHash });
} else if (cmd === "encrypt") {
  const [email, itemId, json] = rest;
  const { encKey } = await c.deriveKeys(password, salt, iterations);
  const { vaultKey, protectedKey } = await c.createVaultKey(encKey, email);
  out({ protectedKey, blob: await c.encryptItem(vaultKey, itemId, JSON.parse(json)) });
} else if (cmd === "decrypt") {
  const [email, protectedKey, itemId, blob] = rest;
  const { encKey } = await c.deriveKeys(password, salt, iterations);
  const vaultKey = await c.unlockVaultKey(encKey, email, protectedKey);
  out(await c.decryptItem(vaultKey, itemId, blob));
}
