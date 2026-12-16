// Password generation and strength estimation (no dependencies, browser + Node).

const SETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?/~",
};
const AMBIGUOUS = /[Il1O0o]/g;

// Uniform integer in [0, max) with rejection sampling.
// `r % max` alone is biased whenever 2^32 is not a multiple of max.
export function randomInt(max, rng = (buf) => globalThis.crypto.getRandomValues(buf)) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError("max out of range");
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    rng(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

export function generatePassword({ length = 20, lower = true, upper = true, digits = true, symbols = true, avoidAmbiguous = false } = {}, rng) {
  const chosen = Object.entries({ lower, upper, digits, symbols }).filter(([, on]) => on)
    .map(([k]) => (avoidAmbiguous ? SETS[k].replace(AMBIGUOUS, "") : SETS[k]));
  if (!chosen.length) throw new Error("Select at least one character set");
  if (length < chosen.length || length > 128) throw new Error(`Length must be between ${chosen.length} and 128`);
  const all = chosen.join("");
  // One character from every selected set, the rest from the union...
  const chars = chosen.map((set) => set[randomInt(set.length, rng)]);
  while (chars.length < length) chars.push(all[randomInt(all.length, rng)]);
  // ...then an unbiased Fisher–Yates shuffle so the guaranteed characters aren't always first.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1, rng);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function generatorEntropyBits(opts) {
  const pool = Object.entries(SETS).filter(([k]) => opts[k] ?? true)
    .reduce((n, [, s]) => n + (opts.avoidAmbiguous ? s.replace(AMBIGUOUS, "") : s).length, 0);
  return Math.round((opts.length ?? 20) * Math.log2(pool));
}

// --------------------------------------------------------------- strength estimation
// Heuristic estimator inspired by zxcvbn: start from brute-force entropy, then
// cap or subtract for patterns attackers try first.
const COMMON = new Set(("123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball " +
  "abc123 football monkey letmein 696969 shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 " +
  "superman 1qaz2wsx 7777777 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter " +
  "buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel " +
  "starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom " +
  "777777 pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love ashley nicole chelsea biteme " +
  "matthew access yankees 987654321 dallas austin thunder taylor matrix admin welcome india password1 password123 " +
  "qwerty123 iloveyou1 india123 welcome123 admin123 abcd1234 india bharat hindustan krishna ganesh sai ram shiva " +
  "hello secret login user test guest qwerty dragon monkey love cricket").split(" "));
const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];
const LEET = { "@": "a", 4: "a", 3: "e", 1: "i", "!": "i", 0: "o", $: "s", 5: "s", 7: "t" };

function poolSize(pw) {
  let n = 0;
  if (/[a-z]/.test(pw)) n += 26;
  if (/[A-Z]/.test(pw)) n += 26;
  if (/[0-9]/.test(pw)) n += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) n += 33;
  return n;
}

const isRunTriple = (a, b, c) => {
  const x = a.charCodeAt(0), y = b.charCodeAt(0), z = c.charCodeAt(0);
  if (a === b && b === c) return true;                                   // aaa
  if ((y - x === 1 && z - y === 1) || (x - y === 1 && y - z === 1)) return true;  // abc, 321
  const tri = a + b + c;
  return KEYBOARD_ROWS.some((row) => row.includes(tri) || [...row].reverse().join("").includes(tri));  // qwe, poi
};

// Cost model: every character starts at log2(pool) bits (random guessing), then
// recognisable parts are re-priced at what an attacker's guessing order costs:
//   dictionary word -> ~8 bits for the whole word, years -> ~7 bits,
//   continuation of a sequence / keyboard run / repeat -> 1 bit per character.
export function estimateStrength(pw, userInputs = []) {
  if (!pw) return { score: 0, label: "Empty", bits: 0, crackTime: "instantly", feedback: ["Enter a password"] };
  const feedback = new Set();
  const lower = pw.toLowerCase();
  const unleet = [...lower].map((c) => LEET[c] ?? c).join("");
  const perChar = Math.log2(poolSize(pw) || 1);
  const cost = new Array(pw.length).fill(perChar);
  const covered = new Array(pw.length).fill(false);

  // 1. Dictionary words (common passwords + the user's own name/email), longest first.
  const personal = userInputs.flatMap((x) => (x || "").toLowerCase().split(/[^a-z0-9]+/)).filter((w) => w.length >= 3);
  const words = [...new Set([...COMMON, ...personal])].filter((w) => w.length >= 3).sort((a, b) => b.length - a.length);
  for (const w of words) {
    for (let at = unleet.indexOf(w); at !== -1; at = unleet.indexOf(w, at + 1)) {
      if (covered.slice(at, at + w.length).some(Boolean)) continue;
      const seg = pw.slice(at, at + w.length);
      const segCost = (personal.includes(w) ? 4 : 8) + (/[A-Z]/.test(seg) ? 1 : 0) + (seg.toLowerCase() !== w ? 1 : 0);
      for (let i = at; i < at + w.length; i++) { cost[i] = 0; covered[i] = true; }
      cost[at] = segCost;
      feedback.add(personal.includes(w) ? "Don't include your name or email" : "Contains a common password or word");
    }
  }

  // 2. Years 1900-2099.
  for (const m of lower.matchAll(/(19|20)\d{2}/g)) {
    if (covered.slice(m.index, m.index + 4).some(Boolean)) continue;
    for (let i = m.index; i < m.index + 4; i++) { cost[i] = 0; covered[i] = true; }
    cost[m.index] = 7;
    feedback.add("Years are easy to guess");
  }

  // 3. Sequences, keyboard runs and repeats: after two characters the rest is predictable.
  for (let i = 2; i < lower.length; i++) {
    if (!covered[i] && isRunTriple(lower[i - 2], lower[i - 1], lower[i])) {
      cost[i] = 1;
      feedback.add(lower[i] === lower[i - 1] ? "Avoid repeated characters (aaa, 111)" : "Avoid sequences and keyboard patterns (abc, 123, qwerty)");
    }
  }

  if (pw.length < 12) feedback.add("Use at least 12 characters (16+ is better)");
  if (/^[a-z]+$/i.test(pw) && pw.length < 20) feedback.add("Mix in digits and symbols, or use a long passphrase");

  const bits = Math.round(cost.reduce((a, b) => a + b, 0));
  const score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const label = ["Very weak", "Weak", "Fair", "Strong", "Very strong"][score];
  return { score, label, bits, crackTime: crackTime(bits), feedback: feedback.size ? [...feedback] : ["Looks good"] };
}

// Offline attack against a fast hash at 10^10 guesses/s (a GPU rig); average case = half the space.
export function crackTime(bits) {
  const seconds = 2 ** bits / 2 / 1e10;
  const units = [["centuries", 3.15e9], ["years", 3.15e7], ["days", 86400], ["hours", 3600], ["minutes", 60], ["seconds", 1]];
  if (seconds < 1) return "instantly";
  if (seconds > 3.15e9 * 1000) return "over 1,000 centuries";
  for (const [name, size] of units) if (seconds >= size) return `${Math.round(seconds / size).toLocaleString()} ${name}`;
  return "instantly";
}
