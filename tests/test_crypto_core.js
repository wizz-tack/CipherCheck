"use strict";

/**
 * CipherCheck v2.1.1 — Comprehensive automated test suite.
 * Tests production API isolation, exact conditional rejection sampling,
 * BigInt combinatorial counts vs rounded entropy, dictionary phrase detection,
 * input length caps / ReDoS defense, stale generator output clearing,
 * dynamic Random 16 sample, EN/LO translation completeness, and mock-DOM UI.
 *
 * Runs in Node.js (`node tests/test_crypto_core.js`) or
 * macOS JavaScriptCore (`jsc tests/test_crypto_core.js`).
 */

const isNode = typeof require === "function" && typeof module !== "undefined";

function log(msg) {
  if (typeof print === "function") {
    print(msg);
  } else {
    process.stdout.write(msg + "\n");
  }
}

let coreModule = null;

if (isNode) {
  const path = require("path");
  const rootDir = path.resolve(__dirname, "..");
  globalThis.CipherCheckI18n = require(path.join(rootDir, "i18n.js"));
  coreModule = require(path.join(rootDir, "crypto-core.js"));
  globalThis.CipherCheckCore = coreModule;
} else {
  // Load crypto-core.js via a temporary CommonJS wrapper so we can test
  // __internals__ while confirming globalThis.CipherCheckCore stays clean.
  try {
    load("i18n.js");
  } catch {
    load("../i18n.js");
  }
  const fakeModule = { exports: {} };
  const savedModule = globalThis.module;
  try {
    globalThis.module = fakeModule;
    try {
      load("crypto-core.js");
    } catch {
      load("../crypto-core.js");
    }
    coreModule = fakeModule.exports;
  } finally {
    globalThis.module = savedModule;
  }
}

const browserCore = globalThis.CipherCheckCore;
const i18n = globalThis.CipherCheckI18n;
const internals = coreModule.__internals__;

// Deterministic xorshift32 PRNG strictly for reproducible unit tests.
function makeTestRng(seed = 0x12345678) {
  let state = seed >>> 0;
  return (typedArray) => {
    for (let i = 0; i < typedArray.length; i += 1) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      typedArray[i] = state >>> 0;
    }
  };
}

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed += 1;
    log("PASS: " + name);
  } catch (err) {
    failed += 1;
    log("FAIL: " + name + " -> " + (err && err.message ? err.message : String(err)));
  }
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(msg || "Assertion failed");
  }
}

function assertEqual(actual, expected, msg) {
  if (actual !== expected) {
    throw new Error(
      (msg ? msg + ": " : "") + `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`
    );
  }
}

function assertClose(actual, expected, eps, msg) {
  if (Math.abs(actual - expected) > eps) {
    throw new Error(
      (msg ? msg + ": " : "") + `expected ${expected} ± ${eps}, got ${actual}`
    );
  }
}

// ============================================================
// 1. Production API Isolation
// ============================================================

test("browser public CipherCheckCore exposes no test hooks or override parameters", () => {
  assertEqual(browserCore.__internals__, undefined, "__internals__ must not leak to browser global");
  assertEqual(browserCore.generatePassword.length, 0, "generatePassword takes only optional options arg");
  assertEqual(browserCore.randomIndex.length, 1, "randomIndex takes only max (no overrideRng param)");

  // Even if someone passes _unsafeLength / _customSets / extra arg, production API ignores them.
  const savedCrypto = globalThis.crypto;
  try {
    globalThis.crypto = { getRandomValues: makeTestRng(1234) };
    const res = browserCore.generatePassword(
      { length: 2, _unsafeLength: true, _customSets: ["x"], lower: true, upper: false, digits: false, symbols: false },
      () => { throw new Error("overrideRng must be ignored!"); }
    );
    assertEqual(res.length, 8, "Production API must enforce MIN_GEN_LENGTH=8");
    assert(/^[a-z]{8}$/.test(res.password), "Production API must ignore _customSets");
  } finally {
    globalThis.crypto = savedCrypto;
  }
});

// ============================================================
// 2. Exact Inclusion-Exclusion & Unbiased Conditional Rejection Sampling
// ============================================================

test("exactValidPasswordCount matches brute-force enumeration and returns exact count strings", () => {
  const sets = ["ab", "0"];
  const L = 4;
  const pool = sets.join("");
  let bruteForce = 0;
  for (let i = 0; i < 3 ** L; i += 1) {
    let x = i;
    let s = "";
    for (let j = 0; j < L; j += 1) {
      s += pool[x % 3];
      x = Math.floor(x / 3);
    }
    if ((s.includes("a") || s.includes("b")) && s.includes("0")) {
      bruteForce += 1;
    }
  }
  assertEqual(bruteForce, 64);
  assertEqual(browserCore.exactValidPasswordCount([2, 1], 4), 64n);

  const m = internals.computeMetricsForSets(sets, L);
  assertEqual(m.exactValidCount, "64");
  assertEqual(m.exactTotalCount, "81");
  assertEqual(m.exactValidCountCompact, "64");
  assertEqual(m.exactValidCountDigits, 2);
  assertEqual(m.constrainedEntropyBits, 6);
  assertClose(m.unconstrainedEntropyBits, 6.34, 0.01);
});

test("exactValidPasswordCount handles L=64 with exact BigInt digits separated from rounded bits", () => {
  const m = browserCore.calculateGeneratorMetrics({
    length: 64, lower: true, upper: true, digits: true, symbols: true, spaces: false,
  });
  assertEqual(m.exactValidCount.length, m.exactValidCountDigits);
  assert(m.exactValidCountDigits > 120, "94^64 should have >120 decimal digits");
  assert(m.exactValidCountCompact.startsWith("~"), "Large counts should format compactly");
  assertClose(m.constrainedEntropyBits, 419.49, 0.01);
});

test("conditional rejection sampling removes v2.0 insertion+shuffle bias (chi-sq over all 64 strings)", () => {
  const rng = makeTestRng(0x2026c1f3);
  const counts = new Map();
  const trials = 64000;
  for (let i = 0; i < trials; i += 1) {
    const res = internals.generateWithSetsAndRng(["ab", "0"], 4, rng);
    counts.set(res.password, (counts.get(res.password) || 0) + 1);
  }
  assertEqual(counts.size, 64, "All 64 valid passwords must be reachable");

  const expected = trials / 64;
  let chiSq = 0;
  for (const c of counts.values()) {
    chiSq += ((c - expected) ** 2) / expected;
  }
  const cAb00 = counts.get("ab00");
  const cA000 = counts.get("a000");
  assert(Math.abs(cAb00 - 1000) < 120, `ab00 count out of range: ${cAb00}`);
  assert(Math.abs(cA000 - 1000) < 120, `a000 count out of range: ${cA000}`);
  assert(chiSq < 100, `Uniformity chi-sq too high: ${chiSq.toFixed(2)}`);
});

test("generateWithSetsAndRng rejects incomplete candidates and records attempts deterministically", () => {
  const draws = [0, 0, 0, 0, 0, 1, 0, 2];
  let idx = 0;
  const detRng = (arr) => { arr[0] = draws[idx++]; };
  const res = internals.generateWithSetsAndRng(["ab", "0"], 4, detRng);
  assertEqual(res.password, "aba0");
  assertEqual(res.attempts, 2);
  assertEqual(res.exactValidCount, "64");
  assertEqual(res.constrainedEntropyBits, 6);
});

test("generateWithSetsAndRng fails closed with REJECTION_LIMIT_EXCEEDED", () => {
  const stuckRng = (arr) => { arr[0] = 0; };
  let errMsg = "";
  try {
    internals.generateWithSetsAndRng(["ab", "0"], 4, stuckRng, 25);
  } catch (e) {
    errMsg = e.message;
  }
  assertEqual(errMsg, "REJECTION_LIMIT_EXCEEDED");
});

test("sampleIndexWithRng rejects biased tail values (>= floor(2^32 / max) * max)", () => {
  const sequence = [4294967295, 4294967295, 2];
  let idx = 0;
  const mockRng = (arr) => { arr[0] = sequence[idx++]; };
  assertEqual(internals.sampleIndexWithRng(3, mockRng), 2);
  assertEqual(idx, 3);
});

test("production generatePassword fails closed when CSPRNG is unavailable", () => {
  const orig = globalThis.crypto;
  try {
    globalThis.crypto = undefined;
    let errMsg = "";
    try {
      browserCore.generatePassword({ length: 16 });
    } catch (e) {
      errMsg = e.message;
    }
    assertEqual(errMsg, "CSPRNG_UNAVAILABLE");
  } finally {
    globalThis.crypto = orig;
  }
});

test("production generatePassword validates empty charset and excludes ambiguous chars", () => {
  const orig = globalThis.crypto;
  try {
    globalThis.crypto = { getRandomValues: makeTestRng(2026) };
    let err1 = "";
    try {
      browserCore.generatePassword({
        length: 16, lower: false, upper: false, digits: false, symbols: false, spaces: false,
      });
    } catch (e) {
      err1 = e.message;
    }
    assertEqual(err1, "NO_CHARSET_SELECTED");

    for (let i = 0; i < 60; i += 1) {
      const res = browserCore.generatePassword({
        length: 24, lower: true, upper: true, digits: true, symbols: true, spaces: true, excludeAmbiguous: true,
      });
      const cats = browserCore.detectCategories(res.password);
      assert(cats.hasLower && cats.hasUpper && cats.hasDigit && cats.hasSymbol && cats.hasSpace);
      for (const ch of res.password) {
        assert(!browserCore.AMBIGUOUS_CHARS.has(ch), `Ambiguous char leaked: ${ch}`);
      }
    }
  } finally {
    globalThis.crypto = orig;
  }
});

test("calculateGeneratorMetrics reports exact worst-case acceptance rate for L=8 with spaces", () => {
  const m = browserCore.calculateGeneratorMetrics({
    length: 8, lower: true, upper: true, digits: true, symbols: true, spaces: true,
  });
  assertEqual(m.poolSize, 95);
  assertClose(m.acceptanceProbability * 100, 2.99, 0.05);
  assertClose(m.constrainedEntropyBits, 47.5, 0.05);
  assertClose(m.unconstrainedEntropyBits, 52.56, 0.05);
});

// ============================================================
// 3. Pattern Detection, Dictionary Phrases & Length Limit Tests
// ============================================================

test("analyzePassword enforces MAX_ANALYSIS_LENGTH=256 and resists huge input stalls", () => {
  const huge = "ab".repeat(50000);
  const start = Date.now();
  const res = browserCore.analyzePassword(huge);
  const elapsed = Date.now() - start;
  assertEqual(res.wasTruncated, true);
  assertEqual(res.originalLength, 100000);
  assertEqual(res.length, 256);
  assert(res.hasChunks);
  assert(res.feedbackKeys.some((f) => f.key === "fbTruncated"));
  assert(elapsed < 250, `Too slow: ${elapsed}ms`);
});

test("analyzePassword detects famous passphrases and predictable dictionary phrases", () => {
  for (const phrase of [
    "correct horse battery staple",
    "Correct-Horse-Battery-Staple!",
    "i love you forever",
    "May the Force be with you",
    "Summer-Coffee-2025",
    "blue_sky_love_cat",
    "MySecretAdminPassword",
    "bluedragondog",
    "hello world",
  ]) {
    const r = browserCore.analyzePassword(phrase);
    assert(r.hasPhrase, `Expected hasPhrase=true for: ${phrase}`);
    assert(r.score <= 2, `Score should be <= 2 for ${phrase}`);
  }
});

test("analyzePassword flags common/leet, repeats, chunks, sequences, dates and Unicode accurately", () => {
  for (const pw of ["123456", "Password123!", "P@ssw0rd!", "L3tm31n!", "Qw3rty!", "Adm1n2026!"]) {
    const r = browserCore.analyzePassword(pw);
    assert(r.isCommon && r.score === 0);
  }
  assert(browserCore.analyzePassword("aaaaaaaaaaaa").hasRepeats);
  assert(browserCore.analyzePassword("abcabcabc").hasChunks);
  assert(browserCore.analyzePassword("horse horse horse horse").hasChunks);
  assert(browserCore.analyzePassword("Abcdef123456!").hasSeq);
  assert(browserCore.analyzePassword("my_dcba_pass").hasSeq);
  assert(browserCore.analyzePassword("1qaz2wsx!").hasSeq);
  assert(browserCore.analyzePassword("Summer2025!").hasDates);
  assert(browserCore.analyzePassword("19991231").hasDates);
  assert(browserCore.analyzePassword("05/14/1998").hasDates);

  const lao = browserCore.analyzePassword("ສະບາຍດີ2026!A");
  assert(lao.categories.hasNonAscii && lao.hasDates);
  assert(lao.heuristicIndex >= 0 && lao.heuristicIndex <= lao.rawEntropyBits);
});

// ============================================================
// 4. Internationalization (EN & LO) Completeness Tests
// ============================================================

test("i18n EN and LO have exact key parity, non-empty strings, and cover all runtime keys", () => {
  const enKeys = Object.keys(i18n.TRANSLATIONS.en).sort();
  const loKeys = Object.keys(i18n.TRANSLATIONS.lo).sort();
  assertEqual(enKeys.filter((k) => !loKeys.includes(k)).length, 0);
  assertEqual(loKeys.filter((k) => !enKeys.includes(k)).length, 0);
  for (const k of enKeys) {
    assert(String(i18n.TRANSLATIONS.en[k]).trim().length > 0, `Empty EN: ${k}`);
    assert(String(i18n.TRANSLATIONS.lo[k]).trim().length > 0, `Empty LO: ${k}`);
  }

  for (const s of ["", "abc", "abcdefgh", "abcdefghijkl", "abcdef123456", "P@ssw0rd!", "correct horse battery staple", "aaaaaaaaaaaa", "abcabcabc", "Summer2025!", "x".repeat(300)]) {
    const r = browserCore.analyzePassword(s);
    if (r.ratingKey) {
      assert(Object.prototype.hasOwnProperty.call(i18n.TRANSLATIONS.en, r.ratingKey));
      assert(Object.prototype.hasOwnProperty.call(i18n.TRANSLATIONS.lo, r.ratingKey));
    }
    for (const fb of r.feedbackKeys) {
      assert(Object.prototype.hasOwnProperty.call(i18n.TRANSLATIONS.en, fb.key));
      assert(Object.prototype.hasOwnProperty.call(i18n.TRANSLATIONS.lo, fb.key));
    }
  }
});

// ============================================================
// 5. app.js v2.1.1 Integration & Stale Output Regression Tests
// ============================================================

test("app.js integration: stale generator clearing, preview vs active metrics, dynamic Random 16, EN/LO, pagehide", () => {
  const makeEl = (id, tagName = "div") => ({
    id,
    tagName,
    value: "",
    type: id === "password-input" ? "password" : "text",
    checked: id !== "opt-spaces" && id !== "opt-ambiguous",
    disabled: false,
    hidden: false,
    textContent: "",
    dataset: {},
    style: {},
    attrs: {},
    listeners: {},
    children: [],
    classList: {
      set: new Set(),
      add(...xs) { xs.forEach((x) => this.set.add(x)); },
      remove(...xs) { xs.forEach((x) => this.set.delete(x)); },
      toggle(x, force) {
        if (force === true) this.set.add(x);
        else if (force === false) this.set.delete(x);
        else if (this.set.has(x)) this.set.delete(x);
        else this.set.add(x);
      },
      contains(x) { return this.set.has(x); },
    },
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
    addEventListener(evt, fn) { this.listeners[evt] = fn; },
    appendChild(child) { this.children.push(child); },
    replaceChildren(...nodes) { this.children = [...nodes]; },
    focus() {},
  });

  const els = {};
  const getEl = (id) => {
    if (!els[id]) {
      els[id] = makeEl(id);
      if (id === "gen-length-number" || id === "gen-length-range") {
        els[id].value = "20";
      }
    }
    return els[id];
  };

  const checkEls = [
    "length12", "length16", "lower", "upper", "digit", "symbol", "space",
    "notCommon", "noPhrase", "noRepeats", "noChunks", "noSequences", "noDates",
  ].map((k) => {
    const e = makeEl("check-" + k);
    e.dataset.check = k;
    return e;
  });

  const mockDocument = {
    documentElement: { lang: "en" },
    title: "",
    getElementById: getEl,
    createElement: (tag) => makeEl(tag, tag),
    createElementNS: (_ns, tag) => makeEl(tag, tag),
    querySelectorAll: (sel) => (sel === "[data-check]" ? checkEls : []),
  };

  const windowListeners = {};
  const mockWindow = { addEventListener(evt, fn) { windowListeners[evt] = fn; } };

  let lastClipboard = null;
  const mockNavigator = {
    clipboard: {
      writeText(txt) {
        lastClipboard = txt;
        return Promise.resolve();
      },
    },
  };

  const savedDoc = globalThis.document;
  const savedWin = globalThis.window;
  const savedCrypto = globalThis.crypto;
  const savedNav = globalThis.navigator;

  try {
    globalThis.document = mockDocument;
    globalThis.window = mockWindow;
    globalThis.crypto = { getRandomValues: makeTestRng(0xabc12345) };
    globalThis.navigator = mockNavigator;

    if (isNode) {
      const path = require("path");
      const fs = require("fs");
      new Function(fs.readFileSync(path.resolve(__dirname, "..", "app.js"), "utf8"))();
    } else {
      try {
        load("app.js");
      } catch {
        load("../app.js");
      }
    }

    const genBtn = getEl("gen-btn");
    const genOutput = getEl("gen-output");
    const genCopyBtn = getEl("gen-copy-btn");
    const genUseBtn = getEl("gen-use-btn");
    const genActiveEmpty = getEl("gen-active-empty");
    const genActivePills = getEl("gen-active-pills");
    const genStatus = getEl("gen-status");
    const genLengthRange = getEl("gen-length-range");
    const genLengthNumber = getEl("gen-length-number");

    // 1. Initial state: no active password, buttons disabled, preview populated with exact BigInt string.
    assertEqual(genOutput.value, "", "initial genOutput");
    assertEqual(genCopyBtn.disabled, true, "initial genCopyBtn.disabled");
    assertEqual(genUseBtn.disabled, true, "initial genUseBtn.disabled");
    assertEqual(genActiveEmpty.hidden, false, "initial genActiveEmpty.hidden");
    assertEqual(genActivePills.hidden, true, "initial genActivePills.hidden");
    assert(getEl("gen-exact-count-full").textContent.length > 35, "Full exact BigInt count must be populated");

    // 2. Generate populates active output & enables buttons.
    genBtn.listeners.click();
    const generated = genOutput.value;
    assertEqual(generated.length, 20);
    assertEqual(genCopyBtn.disabled, false);
    assertEqual(genUseBtn.disabled, false);
    assertEqual(genActiveEmpty.hidden, true);
    assertEqual(genActivePills.hidden, false);
    assertEqual(getEl("gen-active-length").textContent, "20 chars");

    // 3. REGRESSION: Changing length slider clears stale output & disables actions.
    genLengthRange.value = "12";
    genLengthRange.listeners.input();
    assertEqual(genOutput.value, "", "Slider change must clear stale password");
    assertEqual(genCopyBtn.disabled, true, "Copy must be disabled after setting change");
    assertEqual(genUseBtn.disabled, true, "Send to Analyzer must be disabled after setting change");
    assertEqual(genActiveEmpty.hidden, false);
    assertEqual(genActivePills.hidden, true);
    assert(genStatus.textContent.includes("settings changed"), "Must explain stale output was cleared");

    // 4. REGRESSION: Changing checkbox clears stale output.
    genBtn.listeners.click();
    assertEqual(genOutput.value.length, 12);
    getEl("opt-symbols").checked = false;
    getEl("opt-symbols").listeners.change();
    assertEqual(genOutput.value, "", "Charset toggle must clear stale password");
    assertEqual(genCopyBtn.disabled, true);
    assertEqual(genUseBtn.disabled, true);

    // 5. REGRESSION: Changing number input clears stale output.
    genBtn.listeners.click();
    genLengthNumber.value = "16";
    genLengthNumber.listeners.input();
    assertEqual(genOutput.value, "", "Number input change must clear stale password");
    assertEqual(genCopyBtn.disabled, true);

    // 6. REGRESSION: Ambiguous toggle clears stale output.
    genBtn.listeners.click();
    getEl("opt-ambiguous").checked = true;
    getEl("opt-ambiguous").listeners.change();
    assertEqual(genOutput.value, "", "Ambiguous toggle must clear stale password");

    // 7. Dynamic Random 16 sample produces distinct CSPRNG strings.
    const input = getEl("password-input");
    getEl("sample-random-btn").listeners.click();
    const s1 = input.value;
    getEl("sample-random-btn").listeners.click();
    const s2 = input.value;
    assertEqual(s1.length, 16);
    assert(s1 !== s2);

    // 8. Copy + Clear Clipboard + EN/LO switch + pagehide wipe.
    genBtn.listeners.click();
    const active = genOutput.value;
    genCopyBtn.listeners.click();
    assertEqual(lastClipboard, active);
    getEl("gen-clear-clip-btn").listeners.click();
    assertEqual(lastClipboard, "");

    getEl("lang-lo").listeners.click();
    assertEqual(mockDocument.documentElement.lang, "lo");
    getEl("lang-en").listeners.click();
    assertEqual(mockDocument.documentElement.lang, "en");

    windowListeners.pagehide();
    assertEqual(input.value, "");
    assertEqual(genOutput.value, "");
    assertEqual(genActiveEmpty.hidden, false);
    assertEqual(genActivePills.hidden, true);
  } finally {
    globalThis.document = savedDoc;
    globalThis.window = savedWin;
    globalThis.crypto = savedCrypto;
    globalThis.navigator = savedNav;
  }
});

log(`\nSummary: ${passed} passed, ${failed} failed.`);
if (failed > 0) {
  if (typeof process !== "undefined" && process.exit) {
    process.exit(1);
  }
  throw new Error(`${failed} test(s) failed`);
}
