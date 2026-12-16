// SecureVault client-side cryptography (WebCrypto). Runs in browsers and in Node >= 20.
//
// Protocol v1
//   masterBits   = PBKDF2-HMAC-SHA256(NFKC(password), salt, iterations, 256 bits)
//   encKey       = HKDF-SHA256(masterBits, info="securevault/enc/v1")   -> AES-256-GCM key, never leaves the device
//   authKey      = HKDF-SHA256(masterBits, info="securevault/auth/v1")  -> sent to the server, which stores Argon2id(authKey)
//   vaultKey     = 32 random bytes, stored on the server only as AES-GCM(encKey, vaultKey, aad="securevault/vaultkey/v1:" + email)
//   item blob    = "v1." + b64(iv) + "." + b64(AES-GCM(vaultKey, json, aad="securevault/item/v1:" + itemId))
//
// Every key is imported as non-extractable: page scripts can *use* it but can never read its bytes.

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const PROTOCOL = "v1";
export const DEFAULT_ITERATIONS = 600_000; // OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
const INFO_ENC = te.encode("securevault/enc/v1");
const INFO_AUTH = te.encode("securevault/auth/v1");

// ------------------------------------------------------------------ encoding
export function b64(bytes) {
  let s = "";
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
export const normaliseEmail = (email) => email.trim().toLowerCase();

// ------------------------------------------------------------------ key derivation
export async function deriveKeys(password, saltB64, iterations = DEFAULT_ITERATIONS) {
  if (!password) throw new Error("Master password is required");
  const base = await subtle.importKey("raw", te.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(saltB64), iterations }, base, 256);
  const master = await subtle.importKey("raw", bits, "HKDF", false, ["deriveKey", "deriveBits"]);
  new Uint8Array(bits).fill(0);
  const hkdf = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info });
  const encKey = await subtle.deriveKey(hkdf(INFO_ENC), master, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const authBits = await subtle.deriveBits(hkdf(INFO_AUTH), master, 256);
  return { encKey, authHash: b64(authBits) };
}

// ------------------------------------------------------------------ AES-256-GCM
async function seal(key, plaintextBytes, aad) {
  const iv = randomBytes(12); // 96-bit random nonce; collision risk negligible below ~2^32 messages per key
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(aad), tagLength: 128 }, key, plaintextBytes);
  return `${PROTOCOL}.${b64(iv)}.${b64(ct)}`;
}

async function open(key, blob, aad) {
  const parts = typeof blob === "string" ? blob.split(".") : [];
  if (parts.length !== 3 || parts[0] !== PROTOCOL) throw new Error("Unsupported ciphertext format");
  try {
    return new Uint8Array(await subtle.decrypt(
      { name: "AES-GCM", iv: unb64(parts[1]), additionalData: te.encode(aad), tagLength: 128 }, key, unb64(parts[2])));
  } catch {
    // GCM authentication failed: wrong key, modified ciphertext, or ciphertext moved to another item.
    throw new Error("Decryption failed: data was tampered with or the key is wrong");
  }
}

export const itemAad = (itemId) => `securevault/item/v1:${itemId}`;
export const vaultKeyAad = (email) => `securevault/vaultkey/v1:${normaliseEmail(email)}`;

export async function encryptItem(vaultKey, itemId, obj) {
  return seal(vaultKey, te.encode(JSON.stringify(obj)), itemAad(itemId));
}
export async function decryptItem(vaultKey, itemId, blob) {
  return JSON.parse(td.decode(await open(vaultKey, blob, itemAad(itemId))));
}

// ------------------------------------------------------------------ vault key (key hierarchy)
export async function createVaultKey(encKey, email) {
  const raw = randomBytes(32);
  const protectedKey = await seal(encKey, raw, vaultKeyAad(email));
  const vaultKey = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  raw.fill(0);
  return { vaultKey, protectedKey };
}

export async function unlockVaultKey(encKey, email, protectedKey) {
  const raw = await open(encKey, protectedKey, vaultKeyAad(email));
  const key = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  raw.fill(0);
  return key;
}

// Changing the master password only re-wraps the vault key; items stay untouched.
export async function rewrapVaultKey(oldEncKey, newEncKey, email, protectedKey) {
  const raw = await open(oldEncKey, protectedKey, vaultKeyAad(email));
  const rewrapped = await seal(newEncKey, raw, vaultKeyAad(email));
  raw.fill(0);
  return rewrapped;
}

// ------------------------------------------------------------------ registration / login payloads
export async function buildRegistration(email, password, iterations = DEFAULT_ITERATIONS) {
  const salt = b64(randomBytes(16));
  const { encKey, authHash } = await deriveKeys(password, salt, iterations);
  const { vaultKey, protectedKey } = await createVaultKey(encKey, email);
  return {
    payload: { email: normaliseEmail(email), auth_hash: authHash, kdf_salt: salt, kdf_iterations: iterations,
      protected_vault_key: protectedKey },
    encKey, vaultKey,
  };
}

// ------------------------------------------------------------------ Have I Been Pwned (k-anonymity)
// Only the first 5 hex chars of SHA-1(password) leave the device; the match happens locally.
export async function sha1Hex(text) {
  const d = new Uint8Array(await subtle.digest("SHA-1", te.encode(text)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export async function pwnedCount(password, fetchImpl = globalThis.fetch) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
  if (!res.ok) throw new Error(`Breach check unavailable (${res.status})`);
  for (const line of (await res.text()).split("\n")) {
    const [s, count] = line.trim().split(":");
    if (s === suffix) return Number(count); // padded entries have count 0
  }
  return 0;
}
