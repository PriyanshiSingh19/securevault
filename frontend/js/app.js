// SecureVault web client. All decryption happens here; the server only ever sees ciphertext.
import * as C from "./crypto.js";
import * as P from "./passwords.js";
import * as T from "./transfer.js";
import qrcode from "../vendor/qrcode.mjs";

const $ = (id) => document.getElementById(id);

// Tiny DOM builder: user data always goes through textContent, never innerHTML (XSS-safe).
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c != null) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

const prefs = {
  get(k, d) { try { return JSON.parse(localStorage.getItem(`sv.${k}`)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(`sv.${k}`, JSON.stringify(v)); } catch { /* storage unavailable */ } },
};

// ------------------------------------------------------------------ in-memory session state
const S = {
  email: null, token: null, encKey: null, vaultKey: null, protectedKey: null, kdfSalt: null, kdfIterations: null,
  items: [],            // [{id, revision, created_at, updated_at, plain}]
  selected: null, view: "items", filter: "", breached: new Map(),
  lockAfter: prefs.get("autolock", 300), lastActivity: Date.now(),
};

function wipe() {
  Object.assign(S, { token: null, encKey: null, vaultKey: null, protectedKey: null, items: [], selected: null, breached: new Map() });
  pending = null;
}

// ------------------------------------------------------------------ API
async function api(path, { method = "GET", body, auth = true } = {}) {
  const headers = { "content-type": "application/json" };
  if (auth && S.token) headers.authorization = `Bearer ${S.token}`;
  const res = await fetch(`/api/v1${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && auth) { lock("Session expired. Unlock again."); throw new Error("Session expired"); }
  if (!res.ok) { const e = new Error(data.detail || `Request failed (${res.status})`); e.status = res.status; e.code = data.error; throw e; }
  return data;
}

function toast(msg, err = false) {
  const t = $("toast");
  t.textContent = msg; t.className = `toast${err ? " err" : ""}`; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), 3500);
}

// ------------------------------------------------------------------ auth screen
let mode = "login";
function setMode(m) {
  mode = m;
  $("tab-login").classList.toggle("on", m === "login");
  $("tab-register").classList.toggle("on", m === "register");
  document.querySelector(".register-only").hidden = m !== "register";
  $("auth-submit").textContent = m === "login" ? "Unlock vault" : "Create encrypted vault";
  $("master").autocomplete = m === "login" ? "current-password" : "new-password";
  setStatus("");
}
$("tab-login").addEventListener("click", () => setMode("login"));
$("tab-register").addEventListener("click", () => setMode("register"));

function setStatus(msg, err = false) { const s = $("auth-status"); s.textContent = msg; s.className = `status${err ? " err" : ""}`; }

function paintMeter(meterEl, textEl, pw, inputs = []) {
  const r = P.estimateStrength(pw, inputs);
  meterEl.className = `s${r.score}`;
  meterEl.style.width = pw ? `${(r.score + 1) * 20}%` : "0"; // CSSOM: allowed by our strict CSP
  if (textEl) textEl.textContent = pw ? `${r.label} · ~${r.bits} bits · cracked in ${r.crackTime} offline. ${r.feedback[0]}` : "";
  return r;
}
$("master").addEventListener("input", () => {
  if ($("auth-status").classList.contains("err")) setStatus("");
  if (mode === "register") paintMeter($("master-meter"), $("master-strength"), $("master").value, [$("email").value]);
});

$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = C.normaliseEmail($("email").value);
  const pw = $("master").value;
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return setStatus("Enter a valid email.", true);
  if (!pw && !pending) return setStatus("Enter your master password.", true);
  const btn = $("auth-submit"); btn.disabled = true;
  try {
    if (mode === "register") {
      const strength = P.estimateStrength(pw, [email]);
      if (strength.score < 3) throw new Error(`Master password is ${strength.label.toLowerCase()}. ${strength.feedback[0]}.`);
      if (pw !== $("master2").value) throw new Error("Passwords don't match.");
      setStatus("Deriving keys and encrypting a new vault key…");
      const t0 = performance.now();
      const reg = await C.buildRegistration(email, pw);
      await api("/auth/register", { method: "POST", body: reg.payload, auth: false });
      setStatus(`Vault created (key derivation took ${Math.round(performance.now() - t0)} ms). Unlocking…`);
    }
    await unlock(email, pw);
  } catch (err) {
    setStatus(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

// Keys derived for a login that is waiting for its second factor (avoids re-running PBKDF2).
let pending = null;
let recoveryMode = false;

function showOtpStep(show) {
  $("otp-step").hidden = !show;
  if (!show) { $("otp").value = ""; $("recovery").value = ""; setRecoveryMode(false); }
  $("auth-submit").textContent = show ? "Verify" : mode === "login" ? "Unlock vault" : "Create encrypted vault";
}
function setRecoveryMode(on) {
  recoveryMode = on;
  $("otp-label").hidden = on; $("recovery-label").hidden = !on;
  $("toggle-recovery").textContent = on ? "Use the authenticator app instead" : "Lost your phone? Use a recovery code";
  (on ? $("recovery") : $("otp")).focus();
}
$("toggle-recovery").addEventListener("click", () => setRecoveryMode(!recoveryMode));
["email", "master"].forEach((id) => $(id).addEventListener("input", () => { if (pending) { pending = null; showOtpStep(false); } }));

async function unlock(email, password) {
  if (!pending || pending.email !== email) {
    setStatus("Deriving keys (PBKDF2, 600,000 iterations)…");
    const pre = await api("/auth/prelogin", { method: "POST", body: { email }, auth: false });
    const t0 = performance.now();
    const { encKey, authHash } = await C.deriveKeys(password, pre.kdf_salt, pre.kdf_iterations);
    pending = { email, encKey, authHash, ms: Math.round(performance.now() - t0) };
  }
  const body = { email, auth_hash: pending.authHash };
  if (!$("otp-step").hidden) {
    if (recoveryMode) body.recovery_code = $("recovery").value.trim();
    else body.totp = $("otp").value.trim();
  }
  let res;
  try {
    res = await api("/auth/login", { method: "POST", body, auth: false });
  } catch (err) {
    if (err.code === "totp_required") { showOtpStep(true); $("otp").focus(); throw new Error("Password accepted. Now enter the code from your authenticator app."); }
    if (err.code === "invalid_credentials") pending = null;
    if (err.code === "invalid_second_factor") { $("otp").value = ""; $("recovery").value = ""; }
    throw err;
  }
  const { encKey, ms } = pending;
  pending = null;
  showOtpStep(false);
  S.token = res.token; S.email = email; S.encKey = encKey;
  S.kdfSalt = res.kdf_salt; S.kdfIterations = res.kdf_iterations;
  S.vaultKey = await C.unlockVaultKey(encKey, email, res.protected_vault_key);
  S.protectedKey = res.protected_vault_key;
  prefs.set("email", email);
  $("master").value = ""; $("master2").value = "";
  setStatus("");
  await loadItems();
  $("auth-view").hidden = true; $("vault-view").hidden = false;
  $("who").textContent = email;
  showView("items");
  toast(`Unlocked. Keys derived locally in ${ms} ms.`);
}

function lock(reason) {
  if (S.token) fetch("/api/v1/auth/logout", { method: "POST", headers: { authorization: `Bearer ${S.token}` } }).catch(() => {});
  wipe();
  $("vault-view").hidden = true; $("auth-view").hidden = false;
  setMode("login");
  showOtpStep(false);
  $("email").value = prefs.get("email", "");
  $("master").focus();
  $("items").replaceChildren(); clearDetail();
  if (reason) setStatus(reason);
}
$("lock-btn").addEventListener("click", () => lock("Vault locked."));

// ------------------------------------------------------------------ auto-lock
["mousemove", "keydown", "click", "scroll", "touchstart"].forEach((ev) =>
  document.addEventListener(ev, () => (S.lastActivity = Date.now()), { passive: true }));
setInterval(() => {
  if (!S.vaultKey) return;
  const left = S.lockAfter - Math.floor((Date.now() - S.lastActivity) / 1000);
  $("lock-timer").textContent = left <= 60 ? `locks in ${Math.max(left, 0)}s` : "";
  if (left <= 0) lock("Locked after inactivity.");
}, 1000);
$("autolock").value = String(S.lockAfter);
$("autolock").addEventListener("change", (e) => { S.lockAfter = Number(e.target.value); prefs.set("autolock", S.lockAfter); });

// ------------------------------------------------------------------ items
async function loadItems() {
  const { items } = await api("/items");
  const out = [];
  let failed = 0;
  for (const it of items) {
    try { out.push({ ...it, plain: await C.decryptItem(S.vaultKey, it.id, it.data) }); }
    catch { failed++; } // tampered / undecryptable: never shown, never trusted
  }
  S.items = out;
  if (failed) toast(`${failed} item(s) failed integrity checks and were hidden.`, true);
  renderAll();
}

const avatarClass = (name) => `avatar c${[...(name || "?")].reduce((a, ch) => (a * 31 + ch.charCodeAt(0)) >>> 0, 7) % 8}`;
const host = (url) => { try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return ""; } };

function visibleItems() {
  const q = S.filter.toLowerCase();
  return S.items
    .filter((it) => S.view !== "favorites" || it.plain.favorite)
    .filter((it) => !q || [it.plain.name, it.plain.username, it.plain.url].some((f) => (f || "").toLowerCase().includes(q)))
    .sort((a, b) => (a.plain.name || "").localeCompare(b.plain.name || ""));
}

function renderList() {
  const list = visibleItems();
  const issues = health();
  $("items").replaceChildren(...list.map((it) => {
    const flagged = issues.byId.get(it.id);
    return h("li", { class: `item${S.selected === it.id ? " on" : ""}`, onclick: () => openItem(it.id), tabindex: 0,
      onkeydown: (e) => e.key === "Enter" && openItem(it.id) },
    h("span", { class: avatarClass(it.plain.name) }, (it.plain.name || "?")[0]),
    h("div", {}, h("div", { class: "t" }, it.plain.name || "Untitled"), h("div", { class: "u" }, it.plain.username || host(it.plain.url) || "—")),
    flagged ? h("span", { class: "flag" }, flagged[0]) : null);
  }));
  $("items-empty").hidden = list.length > 0;
  $("count-all").textContent = S.items.length;
  $("count-fav").textContent = S.items.filter((i) => i.plain.favorite).length;
  $("count-issues").hidden = issues.total === 0;
  $("count-issues").textContent = issues.total;
}

function renderAll() {
  renderList();
  if (S.view === "health") renderHealth();
}

$("search").addEventListener("input", (e) => { S.filter = e.target.value; if (!["items", "favorites"].includes(S.view)) showView("items"); renderList(); });

// ------------------------------------------------------------------ item editor
let draftId = null, favorite = false;
function clearDetail() { $("item-form").hidden = true; $("detail-empty").hidden = false; draftId = null; }

function openItem(id) {
  const it = S.items.find((x) => x.id === id);
  if (!it) return;
  S.selected = id; draftId = id;
  fillForm(it.plain, it);
  renderList();
}

function fillForm(p, meta) {
  $("detail-empty").hidden = true; $("item-form").hidden = false;
  $("f-name").value = p.name || ""; $("f-url").value = p.url || ""; $("f-username").value = p.username || "";
  $("f-password").value = p.password || ""; $("f-password").type = "password"; $("f-notes").value = p.notes || "";
  favorite = !!p.favorite; paintFav();
  $("detail-avatar").className = avatarClass(p.name); $("detail-avatar").textContent = (p.name || "?")[0];
  $("breach-result").hidden = true;
  $("delete-item").hidden = !meta;
  $("item-meta").textContent = meta
    ? `Created ${new Date(meta.created_at * 1000).toLocaleString()} · updated ${new Date(meta.updated_at * 1000).toLocaleString()} · revision ${meta.revision}`
    : "New item: encrypted on this device when you save.";
  paintItemMeter();
}

function paintFav() { $("f-fav").classList.toggle("on", favorite); $("f-fav").textContent = favorite ? "★" : "☆"; }
$("f-fav").addEventListener("click", () => { favorite = !favorite; paintFav(); });
function paintItemMeter() {
  const r = paintMeter($("item-meter"), null, $("f-password").value, [$("f-username").value, $("f-name").value]);
  $("item-strength").textContent = $("f-password").value ? `${r.label} · ~${r.bits} bits` : "";
}
$("f-password").addEventListener("input", paintItemMeter);
$("f-name").addEventListener("input", () => { $("detail-avatar").className = avatarClass($("f-name").value); $("detail-avatar").textContent = ($("f-name").value || "?")[0]; });
$("f-gen").addEventListener("click", () => { $("f-password").value = P.generatePassword(genOptions()); $("f-password").type = "text"; paintItemMeter(); });

$("new-item").addEventListener("click", () => {
  S.selected = null; draftId = null; renderList();
  fillForm({}, null); $("f-name").focus();
});
$("cancel-item").addEventListener("click", () => (draftId ? openItem(draftId) : clearDetail()));

$("item-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const existing = S.items.find((x) => x.id === draftId);
  const plain = {
    type: "login", name: $("f-name").value.trim(), url: $("f-url").value.trim(), username: $("f-username").value,
    password: $("f-password").value, notes: $("f-notes").value, favorite,
    pw_updated_at: existing && existing.plain.password === $("f-password").value ? existing.plain.pw_updated_at : Date.now(),
  };
  if (!plain.name) return toast("Give the item a name.", true);
  const btn = $("save-item"); btn.disabled = true;
  try {
    if (existing) {
      const data = await C.encryptItem(S.vaultKey, existing.id, plain);
      const saved = await api(`/items/${existing.id}`, { method: "PUT", body: { data, revision: existing.revision } });
      Object.assign(existing, saved, { plain });
    } else {
      const id = crypto.randomUUID();
      const data = await C.encryptItem(S.vaultKey, id, plain);
      const saved = await api("/items", { method: "POST", body: { id, data } });
      S.items.push({ ...saved, plain });
      draftId = S.selected = id;
    }
    S.breached.delete(draftId);
    renderAll(); openItem(draftId);
    toast("Encrypted and saved.");
  } catch (err) {
    if (err.code === "conflict") { toast("This item changed on another device. Reloaded the latest version.", true); await loadItems(); openItem(draftId); }
    else toast(err.message, true);
  } finally { btn.disabled = false; }
});

$("delete-item").addEventListener("click", async () => {
  const it = S.items.find((x) => x.id === draftId);
  if (!it || !confirm(`Delete "${it.plain.name}"? This cannot be undone.`)) return;
  await api(`/items/${it.id}`, { method: "DELETE" });
  S.items = S.items.filter((x) => x.id !== it.id);
  S.selected = null; clearDetail(); renderAll();
  toast("Deleted.");
});

// show / copy buttons
document.addEventListener("click", async (e) => {
  const t = e.target.closest("[data-toggle]");
  if (t) { const inp = $(t.dataset.toggle); inp.type = inp.type === "password" ? "text" : "password"; t.textContent = inp.type === "password" ? "Show" : "Hide"; }
  const c = e.target.closest("[data-copy]");
  if (c) copy($(c.dataset.copy).value);
});

async function copy(text) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied. Clipboard clears in 30 s.");
    clearTimeout(copy.t);
    copy.t = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30_000);
  } catch { toast("Clipboard unavailable in this browser.", true); }
}

// breach check (k-anonymity)
async function checkBreach(password) {
  if (S.breached.has(password)) return S.breached.get(password);
  const n = await C.pwnedCount(password);
  S.breached.set(password, n);
  return n;
}
$("f-breach").addEventListener("click", async () => {
  const pw = $("f-password").value; const out = $("breach-result");
  if (!pw) return;
  out.hidden = false; out.className = "breach"; out.textContent = "Checking (only a 5-character hash prefix is sent)…";
  try {
    const n = await checkBreach(pw);
    out.className = `breach ${n ? "bad" : "ok"}`;
    out.textContent = n ? `Found in ${n.toLocaleString()} breaches. Change this password everywhere you use it.` : "Not found in any known breach.";
    renderList();
  } catch (err) { out.textContent = err.message; }
});

// ------------------------------------------------------------------ password health
function health() {
  const byPassword = new Map();
  for (const it of S.items) if (it.plain.password) byPassword.set(it.plain.password, [...(byPassword.get(it.plain.password) || []), it]);
  const byId = new Map();
  const add = (id, tag) => byId.set(id, [...(byId.get(id) || []), tag]);
  let weak = 0, reused = 0, breached = 0, old = 0;
  const yearAgo = Date.now() - 365 * 864e5;
  for (const it of S.items) {
    const pw = it.plain.password;
    if (!pw) continue;
    if (S.breached.get(pw) > 0) { breached++; add(it.id, "Breached"); }
    if (byPassword.get(pw).length > 1) { reused++; add(it.id, "Reused"); }
    if (P.estimateStrength(pw, [it.plain.username, it.plain.name]).score < 3) { weak++; add(it.id, "Weak"); }
    if ((it.plain.pw_updated_at || it.created_at * 1000) < yearAgo) { old++; add(it.id, "Old"); }
  }
  const withPw = S.items.filter((i) => i.plain.password).length;
  const score = withPw ? Math.round(100 * (withPw - byId.size) / withPw) : 100;
  return { weak, reused, breached, old, byId, total: byId.size, score };
}

function renderHealth() {
  const r = health();
  const card = (n, label, cls) => h("div", { class: `card stat ${cls}` }, h("strong", {}, n), h("span", {}, label));
  $("health-cards").replaceChildren(
    card(`${r.score}%`, "healthy passwords", r.score >= 80 ? "good" : r.score >= 50 ? "fair" : "bad"),
    card(r.weak, "weak", r.weak ? "bad" : "good"), card(r.reused, "reused", r.reused ? "bad" : "good"),
    card(S.breached.size ? r.breached : "–", S.breached.size ? "breached" : "breached (not checked yet)",
      !S.breached.size ? "" : r.breached ? "bad" : "good"));
  const rows = S.items.filter((it) => r.byId.has(it.id));
  $("issues").replaceChildren(...(rows.length ? rows.map((it) => h("li", { class: "issue", onclick: () => { showView("items"); openItem(it.id); } },
    h("span", {}, h("b", {}, it.plain.name), " ", h("span", { class: "muted small" }, it.plain.username || "")),
    h("span", { class: "tags" }, r.byId.get(it.id).map((t) => h("span", { class: `tag ${t === "Old" ? "fair" : "bad"}` }, t))))) :
    [h("li", { class: "muted" }, S.items.length ? "No issues found. Nice." : "Add items to see their health.")]));
}

$("breach-all").addEventListener("click", async () => {
  const unique = [...new Set(S.items.map((i) => i.plain.password).filter(Boolean))];
  const btn = $("breach-all"); btn.disabled = true;
  try {
    for (const [i, pw] of unique.entries()) {
      $("breach-progress").textContent = `Checking ${i + 1} of ${unique.length}…`;
      await checkBreach(pw);
    }
    $("breach-progress").textContent = `Checked ${unique.length} unique password(s).`;
  } catch (err) { $("breach-progress").textContent = err.message; }
  finally { btn.disabled = false; renderAll(); }
});

// ------------------------------------------------------------------ generator
const genOptions = () => ({ length: Number($("gen-len").value), lower: $("gen-lower").checked, upper: $("gen-upper").checked,
  digits: $("gen-digits").checked, symbols: $("gen-symbols").checked, avoidAmbiguous: $("gen-ambig").checked });
function regenerate() {
  const o = genOptions();
  $("gen-len-label").textContent = o.length;
  try {
    const pw = P.generatePassword(o);
    $("gen-out").replaceChildren(...[...pw].map((ch) => /\d/.test(ch) ? h("span", { class: "d" }, ch) : /[^a-zA-Z]/.test(ch) ? h("span", { class: "s" }, ch) : ch));
    $("gen-out").dataset.value = pw;
    const bits = P.generatorEntropyBits(o);
    $("gen-meta").textContent = `${bits} bits of entropy · ${P.crackTime(bits)} to crack offline at 10 billion guesses/s`;
  } catch (err) { $("gen-out").textContent = err.message; $("gen-out").dataset.value = ""; }
}
["gen-len", "gen-lower", "gen-upper", "gen-digits", "gen-symbols", "gen-ambig"].forEach((id) => $(id).addEventListener("input", regenerate));
$("gen-again").addEventListener("click", regenerate);
$("gen-copy").addEventListener("click", () => copy($("gen-out").dataset.value));

// ------------------------------------------------------------------ activity
const EVENT_LABELS = { account_created: "Vault created", login: "Unlocked", login_failed: "Failed unlock attempt", logout: "Locked",
  item_created: "Item added", item_updated: "Item updated", item_deleted: "Item deleted", password_changed: "Master password changed",
  sessions_revoked: "Signed out other sessions" };
async function renderActivity() {
  const [acct, log] = await Promise.all([api("/account"), api("/audit?limit=60")]);
  $("sessions").replaceChildren(...acct.sessions.map((s) => h("li", {},
    h("div", {}, h("div", {}, `${s.ip || "unknown IP"} · last active ${new Date(s.last_seen * 1000).toLocaleString()}`), h("div", { class: "ua" }, s.user_agent || "")),
    s.current ? h("span", { class: "badge" }, "This device") : null)));
  $("audit").replaceChildren(...log.map((e) => h("tr", {},
    h("td", {}, new Date(e.created_at * 1000).toLocaleString()),
    h("td", { class: e.event === "login_failed" ? "ev-bad" : "" }, EVENT_LABELS[e.event] || e.event),
    h("td", { class: "mono" }, e.ip || ""))));
  renderTwoFactor(acct);
  $("acct-info").textContent = `${acct.email} · ${acct.items} items · created ${new Date(acct.created_at * 1000).toLocaleDateString()} · PBKDF2 ${acct.kdf_iterations.toLocaleString()} iterations`;
}
$("revoke-others").addEventListener("click", async () => { const r = await api("/account/sessions", { method: "DELETE" }); toast(`Signed out ${r.revoked} other session(s).`); renderActivity(); });

// ------------------------------------------------------------------ settings
$("pc-new").addEventListener("input", () => paintMeter($("pc-meter"), null, $("pc-new").value, [S.email]));
$("pw-change").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = $("pc-status");
  const cur = $("pc-current").value, next = $("pc-new").value;
  status.className = "status";
  try {
    if (next !== $("pc-new2").value) throw new Error("New passwords don't match.");
    const r = P.estimateStrength(next, [S.email]);
    if (r.score < 3) throw new Error(`New password is ${r.label.toLowerCase()}. ${r.feedback[0]}.`);
    status.textContent = "Re-deriving keys…";
    const pre = await api("/auth/prelogin", { method: "POST", body: { email: S.email }, auth: false });
    const current = await C.deriveKeys(cur, pre.kdf_salt, pre.kdf_iterations);
    const salt = C.b64(C.randomBytes(16));
    const fresh = await C.deriveKeys(next, salt, C.DEFAULT_ITERATIONS);
    // Re-wrapping with the key derived from the *typed* current password also proves it is correct.
    const pvk = await C.rewrapVaultKey(current.encKey, fresh.encKey, S.email, S.protectedKey)
      .catch(() => { throw new Error("Current master password is incorrect."); });
    const res = await api("/account/password", { method: "POST", body: { current_auth_hash: current.authHash, new_auth_hash: fresh.authHash,
      new_kdf_salt: salt, new_kdf_iterations: C.DEFAULT_ITERATIONS, new_protected_vault_key: pvk } });
    S.token = res.token; S.encKey = fresh.encKey; S.protectedKey = pvk;
    S.kdfSalt = salt; S.kdfIterations = C.DEFAULT_ITERATIONS;
    e.target.reset(); paintMeter($("pc-meter"), null, "");
    status.textContent = "Master password changed. Other devices were signed out.";
  } catch (err) { status.textContent = err.message; status.className = "status err"; }
});

$("delete-account").addEventListener("click", async () => {
  const pw = prompt("This permanently deletes your account and every item. Type your master password to confirm:");
  if (!pw) return;
  try {
    const pre = await api("/auth/prelogin", { method: "POST", body: { email: S.email }, auth: false });
    const { authHash } = await C.deriveKeys(pw, pre.kdf_salt, pre.kdf_iterations);
    await api("/account/delete", { method: "POST", body: { auth_hash: authHash } });
    prefs.set("email", ""); S.token = null; lock("Account deleted.");
  } catch (err) { toast(err.message, true); }
});

// ------------------------------------------------------------------ two-factor authentication
const EVENT_EXTRA = { two_factor_enabled: "Two-factor turned on", two_factor_disabled: "Two-factor turned off",
  second_factor_failed: "Wrong 2FA code", recovery_code_used: "Recovery code used",
  recovery_codes_regenerated: "New recovery codes", items_imported: "Items imported" };
Object.assign(EVENT_LABELS, EVENT_EXTRA);

function twofaMsg(msg, err = false) { const el = $("twofa-msg"); el.textContent = msg; el.className = `status${err ? " err" : ""}`; }

function renderTwoFactor(acct) {
  const on = acct.two_factor;
  $("twofa-badge").textContent = on ? "On" : "Off";
  $("twofa-badge").className = `pill-status${on ? " on" : ""}`;
  $("twofa-status").textContent = on ? `${acct.recovery_codes_left} recovery code(s) left.` : "";
  $("twofa-enable").hidden = on; $("twofa-disable").hidden = !on; $("twofa-regen").hidden = !on;
}

function showRecoveryCodes(codes) {
  $("twofa-codes-list").replaceChildren(...codes.map((c) => h("li", {}, c)));
  $("twofa-codes").hidden = false;
  $("twofa-download").onclick = () => download(`securevault-recovery-codes.txt`,
    `SecureVault recovery codes for ${S.email}\nEach code works once.\n\n${codes.join("\n")}\n`, "text/plain");
}

$("twofa-enable").addEventListener("click", async () => {
  try {
    const setup = await api("/account/2fa/setup", { method: "POST" });
    const qr = qrcode(0, "M");
    qr.addData(setup.otpauth_uri);
    qr.make();
    $("twofa-qr").src = qr.createDataURL(5, 2);
    $("twofa-secret").textContent = setup.secret.match(/.{1,4}/g).join(" ");
    $("twofa-setup").hidden = false; $("twofa-codes").hidden = true; twofaMsg("");
    $("twofa-code").focus();
  } catch (err) { twofaMsg(err.message, true); }
});

$("twofa-confirm-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const r = await api("/account/2fa/enable", { method: "POST", body: { code: $("twofa-code").value.trim() } });
    $("twofa-setup").hidden = true; $("twofa-code").value = "";
    showRecoveryCodes(r.recovery_codes);
    twofaMsg("Two-factor authentication is on. You'll need a code the next time you unlock.");
    renderActivity();
  } catch (err) { twofaMsg(err.message, true); }
});

$("twofa-disable").addEventListener("click", () => { $("twofa-disable-form").hidden = !$("twofa-disable-form").hidden; $("dis-pw").focus(); });
$("twofa-disable-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const { authHash } = await C.deriveKeys($("dis-pw").value, S.kdfSalt, S.kdfIterations);
    const code = $("dis-code").value.trim();
    await api("/account/2fa/disable", { method: "POST", body: { auth_hash: authHash, ...(/^\d{6}$/.test(code) ? { code } : { recovery_code: code }) } });
    e.target.reset(); e.target.hidden = true; $("twofa-codes").hidden = true;
    twofaMsg("Two-factor authentication is off.");
    renderActivity();
  } catch (err) { twofaMsg(err.message, true); }
});

$("twofa-regen").addEventListener("click", async () => {
  const code = prompt("Enter the current 6-digit code from your authenticator app:");
  if (!code) return;
  try {
    const r = await api("/account/2fa/recovery-codes", { method: "POST", body: { code: code.trim() } });
    showRecoveryCodes(r.recovery_codes);
    twofaMsg("New recovery codes generated. The old ones no longer work.");
    renderActivity();
  } catch (err) { twofaMsg(err.message, true); }
});

// ------------------------------------------------------------------ import & export
function download(filename, text, type = "application/json") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function transferMsg(msg, err = false) { const el = $("transfer-msg"); el.textContent = msg; el.className = `status${err ? " err" : ""}`; }

async function uploadPlainItems(plainItems) {
  const sealed = await T.sealForUpload(S.vaultKey, plainItems);
  for (let i = 0; i < sealed.length; i += 500) {
    const chunk = sealed.slice(i, i + 500);
    const res = await api("/items/batch", { method: "POST", body: { items: chunk.map(({ id, data }) => ({ id, data })) } });
    const byId = new Map(chunk.map((c) => [c.id, c.plain]));
    for (const it of res.items) S.items.push({ ...it, plain: byId.get(it.id) });
    transferMsg(`Encrypted and uploaded ${Math.min(i + 500, sealed.length)} of ${sealed.length}…`);
  }
  renderAll();
  return sealed.length;
}

$("export-backup").addEventListener("click", () => {
  const backup = T.buildBackup({ email: S.email, kdfSalt: S.kdfSalt, kdfIterations: S.kdfIterations,
    protectedKey: S.protectedKey, items: S.items.map(({ id, data }) => ({ id, data })) });
  download(`securevault-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(backup, null, 2));
  transferMsg(`Exported ${S.items.length} encrypted item(s). The file can only be opened with your current master password.`);
});

let backupFile = null;
$("restore-file").addEventListener("change", async (e) => {
  const file = e.target.files[0]; e.target.value = "";
  if (!file) return;
  try { backupFile = JSON.parse(await file.text()); }
  catch { return transferMsg("That file isn't valid JSON.", true); }
  $("restore-form").hidden = false; $("restore-pw").focus();
  transferMsg(`Backup with ${backupFile.items?.length ?? 0} item(s). Enter the master password that was active when it was exported.`);
});
$("restore-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    transferMsg("Deriving keys and decrypting backup…");
    const { items, corrupted } = await T.openBackup(backupFile, $("restore-pw").value);
    const n = await uploadPlainItems(items);
    e.target.reset(); e.target.hidden = true; backupFile = null;
    transferMsg(`Restored ${n} item(s)${corrupted ? `; ${corrupted} failed integrity checks and were skipped` : ""}.`);
  } catch (err) { transferMsg(err.message, true); }
});

$("csv-file").addEventListener("change", async (e) => {
  const file = e.target.files[0]; e.target.value = "";
  if (!file) return;
  try {
    const items = T.csvToItems(await file.text());
    if (!confirm(`Import ${items.length} login(s)? They will be encrypted in this tab before upload.`)) return;
    const n = await uploadPlainItems(items);
    transferMsg(`Imported ${n} login(s). Now delete ${file.name}: it holds your passwords in plain text.`);
  } catch (err) { transferMsg(err.message, true); }
});

// ------------------------------------------------------------------ navigation
function showView(view) {
  S.view = view;
  document.querySelectorAll("#nav button").forEach((b) => b.classList.toggle("on", b.dataset.view === view));
  const listView = view === "items" || view === "favorites";
  $("view-items").hidden = !listView; $("detail").hidden = !listView;
  for (const v of ["health", "generator", "activity", "settings"]) $(`view-${v}`).hidden = v !== view;
  $("list-title").textContent = view === "favorites" ? "Favourites" : "All items";
  if (listView) renderList();
  if (view === "health") renderHealth();
  if (view === "generator") regenerate();
  if (view === "activity" || view === "settings") renderActivity().catch((e) => toast(e.message, true));
}
$("nav").addEventListener("click", (e) => { const b = e.target.closest("button[data-view]"); if (b) showView(b.dataset.view); });

// ------------------------------------------------------------------ boot
$("email").value = prefs.get("email", "");
setMode(prefs.get("email", "") ? "login" : "register");
($("email").value ? $("master") : $("email")).focus();
