// Import / export. Runs entirely in the browser: plaintext never reaches the server.
import * as C from "./crypto.js";

// ------------------------------------------------------------------ CSV (RFC 4180)
// Handles quoted fields, escaped quotes (""), commas and newlines inside quotes, CRLF, and a UTF-8 BOM.
export function parseCSV(text) {
  const rows = [];
  let row = [], field = "", quoted = false, i = 0;
  if (text.charCodeAt(0) === 0xfeff) i = 1;
  for (; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += ch;
    } else if (ch === '"' && field === "") quoted = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = [];
    } else field += ch;
  }
  if (quoted) throw new Error("CSV ends inside a quoted field");
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows;
}

// Header aliases for Chrome/Edge, Firefox, Bitwarden, 1Password, LastPass and Safari exports.
const ALIASES = {
  name: ["name", "title"],
  url: ["url", "login_uri", "website", "web site"],
  username: ["username", "login_username", "user name", "email"],
  password: ["password", "login_password"],
  notes: ["note", "notes", "extra"],
  favorite: ["favorite", "fav"],
};

export function csvToItems(text) {
  const rows = parseCSV(text);
  if (rows.length < 2) throw new Error("CSV has no data rows");
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = Object.fromEntries(Object.entries(ALIASES).map(([k, names]) => [k, header.findIndex((h) => names.includes(h))]));
  if (col.password === -1) throw new Error("No password column found (expected an export from Chrome, Firefox, Bitwarden, 1Password, LastPass or Safari)");
  const get = (r, k) => (col[k] === -1 ? "" : (r[col[k]] ?? "").trim());
  const items = [];
  for (const r of rows.slice(1)) {
    const password = col.password === -1 ? "" : r[col.password] ?? "";
    const url = get(r, "url");
    if (!password && !get(r, "username")) continue; // skip notes/cards/empty rows
    let name = get(r, "name");
    if (!name) { try { name = new URL(url).hostname.replace(/^www\./, ""); } catch { name = url || "Imported login"; } }
    items.push({ type: "login", name, url, username: get(r, "username"), password, notes: get(r, "notes"),
      favorite: ["1", "true", "yes"].includes(get(r, "favorite").toLowerCase()), pw_updated_at: Date.now() });
  }
  return items;
}

// ------------------------------------------------------------------ encrypted backup
// The file holds exactly what the server holds: the KDF salt, the wrapped vault key and the
// encrypted items. It is useless without the master password that was active at export time.
export function buildBackup({ email, kdfSalt, kdfIterations, protectedKey, items }) {
  return {
    format: "securevault-backup", version: 1, exported_at: new Date().toISOString(),
    email, kdf: { name: "PBKDF2-SHA256", salt: kdfSalt, iterations: kdfIterations },
    protected_vault_key: protectedKey,
    items: items.map(({ id, data }) => ({ id, data })),
  };
}

export async function openBackup(backup, password) {
  if (backup?.format !== "securevault-backup" || backup.version !== 1) throw new Error("Not a SecureVault backup file");
  const { encKey } = await C.deriveKeys(password, backup.kdf.salt, backup.kdf.iterations);
  let vaultKey;
  try { vaultKey = await C.unlockVaultKey(encKey, backup.email, backup.protected_vault_key); }
  catch { throw new Error("Wrong password for this backup (use the master password you had when you exported it)"); }
  const items = [];
  let corrupted = 0;
  for (const it of backup.items) {
    try { items.push(await C.decryptItem(vaultKey, it.id, it.data)); } catch { corrupted++; }
  }
  return { items, corrupted };
}

// Re-encrypt plaintext items for upload: every item gets a fresh id (bound into its AAD).
export async function sealForUpload(vaultKey, items, newId = () => globalThis.crypto.randomUUID()) {
  return Promise.all(items.map(async (plain) => {
    const id = newId();
    return { id, data: await C.encryptItem(vaultKey, id, plain), plain };
  }));
}
