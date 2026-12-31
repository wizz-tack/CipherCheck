"use strict";

/**
 * CipherCheck v2.1.1 — Core password analysis & CSPRNG generator module.
 *
 * Pure, zero-DOM module with no storage, logging, or network API calls.
 *
 * Key cryptographic properties:
 * - Browser public API strictly uses globalThis.crypto.getRandomValues() and
 *   exposes no RNG overrides, unsafe lengths, or custom character-set hooks.
 * - Password generation uses uniform conditional rejection sampling over
 *   complete candidate passwords with per-index rejection sampling to avoid
 *   modulo bias. Assuming an ideal CSPRNG, every valid password in V has
 *   exact probability 1 / |V|.
 * - Exact combinatorial password space size |V| is computed with BigInt
 *   inclusion-exclusion and returned separately from rounded log2(|V|) bits.
 * - Fails closed if CSPRNG is absent or rejection sampling hits its cap.
 *   Never falls back to Math.random().
 * - Input analysis is capped at MAX_ANALYSIS_LENGTH (256 Unicode code points)
 *   using bounded non-backtracking scans to reduce DoS/ReDoS risk.
 */

((root) => {
  const LOWER_CHARS = "abcdefghijklmnopqrstuvwxyz";
  const UPPER_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const DIGIT_CHARS = "0123456789";
  // Exact ASCII punctuation set matching Python's string.punctuation (32 chars).
  const SYMBOL_CHARS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
  const SPACE_CHARS = " ";

  const ASCII_PUNCTUATION = new Set(SYMBOL_CHARS);
  const AMBIGUOUS_CHARS = new Set(["0", "O", "o", "1", "l", "I", "|"]);

  const MIN_GEN_LENGTH = 8;
  const MAX_GEN_LENGTH = 64;
  const MAX_ANALYSIS_LENGTH = 256;
  const MAX_REJECTION_ATTEMPTS = 5000;

  // Curated educational demo list of notoriously common passwords.
  const COMMON_PASSWORDS = new Set([
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "000000",
    "111111",
    "654321",
    "987654321",
    "password",
    "password1",
    "password123",
    "passw0rd",
    "p@ssw0rd",
    "p@ssword",
    "qwerty",
    "qwerty123",
    "qwertyuiop",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "qazwsx",
    "zaq12wsx",
    "1q2w3e4r",
    "abc123",
    "abcdef",
    "letmein",
    "admin",
    "admin123",
    "administrator",
    "root",
    "welcome",
    "welcome1",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "shadow",
    "master",
    "trustno1",
    "sunshine",
    "princess",
    "starwars",
    "superman",
    "batman",
    "login",
    "changeme",
    "default",
    "guest",
    "test123",
    "charlie",
    "jordan",
    "michael",
    "summer",
    "winter",
  ]);

  // Famous/predictable passphrases commonly included in cracking dictionaries.
  const COMMON_PASSPHRASES = new Set([
    "correct horse battery staple",
    "i love you",
    "i love you forever",
    "i love my dog",
    "i love my cat",
    "let me in",
    "open sesame",
    "password is password",
    "this is a password",
    "this is my password",
    "my secret password",
    "super secret password",
    "enter your password",
    "no password here",
    "may the force be with you",
    "to be or not to be",
    "dont forget this",
    "do not forget this",
    "hello world",
    "change me please",
    "welcome to my world",
    "my dog is cute",
    "god bless you",
    "live laugh love",
    "all you need is love",
    "knowledge is power",
    "time is money",
    "home sweet home",
    "once upon a time",
    "the quick brown fox",
    "good morning everyone",
  ]);

  // Small curated offline English word list for detecting predictable phrases.
  const COMMON_WORDS = new Set([
    "password", "pass", "word", "secret", "secure", "security", "admin", "login",
    "user", "guest", "root", "test", "demo", "default", "change", "reset", "access",
    "private", "public", "master", "super", "power", "magic", "shadow", "knight",
    "cyber", "hacker", "matrix", "ghost", "ninja", "alpha", "beta", "omega", "delta",
    "hello", "world", "welcome", "please", "thank", "thanks", "forever", "always",
    "never", "happy", "smile", "lucky", "sweet", "smart", "strong", "brave", "quiet",
    "light", "dark", "night", "morning", "evening", "today", "tomorrow", "yesterday",
    "love", "heart", "dream", "hope", "peace", "life", "time", "home", "family",
    "friend", "money", "gold", "silver", "diamond", "music", "party", "game", "play",
    "king", "queen", "prince", "princess", "hero", "star", "moon", "sun", "sky",
    "cloud", "rain", "snow", "wind", "fire", "water", "earth", "ocean", "river",
    "forest", "mountain", "tree", "flower", "rose", "apple", "orange", "banana",
    "coffee", "tea", "pizza", "burger", "bread", "sugar", "honey", "milk", "cake",
    "cat", "dog", "bird", "fish", "bear", "wolf", "lion", "tiger", "eagle", "horse",
    "monkey", "dragon", "panda", "rabbit", "snake", "shark", "fox", "deer",
    "blue", "red", "green", "black", "white", "yellow", "purple", "pink", "gray", "brown",
    "spring", "summer", "autumn", "fall", "winter",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "january", "february", "march", "april", "june", "july", "august", "september",
    "october", "november", "december",
    "house", "room", "door", "key", "lock", "car", "bike", "road", "city", "town",
    "book", "page", "code", "data", "info", "mail", "phone", "work", "school", "team",
    "correct", "battery", "staple", "football", "baseball", "soccer", "tennis",
    "first", "second", "third", "best", "good", "great", "cool", "fast", "free",
    "open", "safe", "mine", "your", "this", "that", "with", "from", "have", "make",
    "true", "false", "zero", "one", "two", "three", "four", "five", "six", "seven",
    "eight", "nine", "ten", "number", "letter", "name", "born", "year", "date",
  ]);

  // Linear, numeric, and keyboard walk sequences (checked forward and backward).
  const SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz2wsx3edc4rfv",
    "qazwsxedcrfv",
    "1q2w3e4r5t6y7u8i9o0p",
    "zaq1xsw2cde3vfr4",
  ];

  const KEYBOARD_PATTERNS = [
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "qazw",
    "zaq1",
    "xsw2",
    "cde3",
    "poiu",
    "lkjh",
    "mnbv",
  ];

  const RATINGS = {
    0: { key: "scaleVeryWeak", tierClass: "tier-very-weak" },
    1: { key: "scaleVeryWeak", tierClass: "tier-very-weak" },
    2: { key: "scaleWeak", tierClass: "tier-weak" },
    3: { key: "scaleFair", tierClass: "tier-fair" },
    4: { key: "scaleFair", tierClass: "tier-fair" },
    5: { key: "scaleStrong", tierClass: "tier-strong" },
    6: { key: "scaleVeryStrong", tierClass: "tier-very-strong" },
  };

  function getBrowserCryptoRng() {
    if (
      typeof globalThis !== "undefined" &&
      globalThis.crypto &&
      typeof globalThis.crypto.getRandomValues === "function"
    ) {
      return (typedArray) => globalThis.crypto.getRandomValues(typedArray);
    }
    throw new Error("CSPRNG_UNAVAILABLE");
  }

  /**
   * Internal rejection-sampling primitive accepting an explicit RNG function.
   * Exposed ONLY via CommonJS module.exports.__internals__ for automated tests,
   * never on the browser-facing globalThis.CipherCheckCore API.
   */
  function sampleIndexWithRng(max, rngFn) {
    if (!Number.isInteger(max) || max <= 0 || max > 0x100000000) {
      throw new RangeError("max must be an integer between 1 and 2^32");
    }
    if (typeof rngFn !== "function") {
      throw new Error("CSPRNG_UNAVAILABLE");
    }
    if (max === 1) {
      return 0;
    }
    const range = 0x100000000;
    const limit = Math.floor(range / max) * max;
    const buf = new Uint32Array(1);

    let value;
    do {
      rngFn(buf);
      value = buf[0];
    } while (value >= limit);

    return value % max;
  }

  /**
   * Public production unbiased integer sampler using browser CSPRNG only.
   */
  function randomIndex(max) {
    return sampleIndexWithRng(max, getBrowserCryptoRng());
  }

  /**
   * Compute log2(n) as a floating-point approximation for a positive BigInt n.
   */
  function log2BigInt(n) {
    if (n <= 0n) {
      return 0;
    }
    const bin = n.toString(2);
    const bitLen = bin.length;
    const sampleBits = Math.min(53, bitLen);
    const topValue = parseInt(bin.slice(0, sampleBits), 2);
    return (bitLen - sampleBits) + Math.log2(topValue);
  }

  /**
   * Format an exact BigInt count cleanly for compact UI display while preserving
   * the full exact integer string separately.
   */
  function formatBigIntCompact(n) {
    const str = n.toString();
    if (str.length <= 12) {
      return str.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    }
    const lead = str[0];
    const frac = str.slice(1, 3);
    const exp = str.length - 1;
    return `~${lead}.${frac} × 10^${exp}`;
  }

  /**
   * Compute the EXACT number of length-L strings over disjoint sets of sizes
   * `setSizes` containing at least one character from EVERY set, using
   * BigInt inclusion-exclusion:
   *   |V| = sum_{S subseteq [k]} (-1)^|S| * (N - sum_{i in S} s_i)^L
   */
  function exactValidPasswordCount(setSizes, length) {
    const k = setSizes.length;
    if (k === 0 || length <= 0 || length < k) {
      return 0n;
    }
    const bigLen = BigInt(length);
    const total = setSizes.reduce((acc, s) => acc + s, 0);
    const subsetCount = 1 << k;
    let valid = 0n;

    for (let mask = 0; mask < subsetCount; mask += 1) {
      let excludedSum = 0;
      let excludedCount = 0;
      for (let i = 0; i < k; i += 1) {
        if (mask & (1 << i)) {
          excludedSum += setSizes[i];
          excludedCount += 1;
        }
      }
      const remaining = BigInt(total - excludedSum);
      const term = remaining ** bigLen;
      valid += excludedCount % 2 === 0 ? term : -term;
    }
    return valid;
  }

  function resolveGeneratorSets(options = {}) {
    const excludeAmbiguous = Boolean(options.excludeAmbiguous);
    const filterAmbiguous = (chars) => {
      if (!excludeAmbiguous) return chars;
      return Array.from(chars)
        .filter((ch) => !AMBIGUOUS_CHARS.has(ch))
        .join("");
    };

    const sets = [];
    if (options.lower !== false) sets.push(filterAmbiguous(LOWER_CHARS));
    if (options.upper !== false) sets.push(filterAmbiguous(UPPER_CHARS));
    if (options.digits !== false) sets.push(filterAmbiguous(DIGIT_CHARS));
    if (options.symbols !== false) sets.push(filterAmbiguous(SYMBOL_CHARS));
    if (options.spaces === true) sets.push(SPACE_CHARS);

    return sets.filter((s) => s.length > 0);
  }

  function computeMetricsForSets(activeSets, length) {
    const setSizes = activeSets.map((s) => s.length);
    const poolSize = setSizes.reduce((acc, s) => acc + s, 0);

    if (poolSize === 0 || length <= 0 || length < activeSets.length) {
      return {
        length,
        poolSize,
        activeSets,
        setSizes,
        exactValidCount: "0",
        exactTotalCount: "0",
        exactValidCountCompact: "0",
        exactValidCountDigits: 0,
        unconstrainedEntropyBits: 0,
        constrainedEntropyBits: 0,
        acceptanceProbability: 0,
      };
    }

    const validCount = exactValidPasswordCount(setSizes, length);
    const totalCount = BigInt(poolSize) ** BigInt(length);
    const exactValidCount = validCount.toString();
    const exactTotalCount = totalCount.toString();
    const unconstrainedEntropyBits = Number((length * Math.log2(poolSize)).toFixed(2));
    const constrainedEntropyBits = Number(log2BigInt(validCount).toFixed(2));
    const acceptanceProbability = Math.pow(
      2,
      log2BigInt(validCount) - log2BigInt(totalCount)
    );

    return {
      length,
      poolSize,
      activeSets,
      setSizes,
      exactValidCount,
      exactTotalCount,
      exactValidCountCompact: formatBigIntCompact(validCount),
      exactValidCountDigits: exactValidCount.length,
      unconstrainedEntropyBits,
      constrainedEntropyBits,
      acceptanceProbability,
    };
  }

  /**
   * Calculate exact combinatorial counts and rounded entropy values
   * for the given generator options.
   */
  function calculateGeneratorMetrics(options = {}) {
    const rawLength = Number(options.length);
    const length = Number.isFinite(rawLength)
      ? Math.max(MIN_GEN_LENGTH, Math.min(MAX_GEN_LENGTH, Math.floor(rawLength)))
      : 20;

    return computeMetricsForSets(resolveGeneratorSets(options), length);
  }

  /**
   * Internal conditional rejection sampler with explicit sets & RNG.
   * Exposed ONLY via CommonJS module.exports.__internals__ for automated tests.
   */
  function generateWithSetsAndRng(activeSets, length, rngFn, maxAttempts = MAX_REJECTION_ATTEMPTS) {
    const cleanSets = Array.isArray(activeSets) ? activeSets.filter((s) => s.length > 0) : [];
    const metrics = computeMetricsForSets(cleanSets, length);

    if (cleanSets.length === 0 || metrics.poolSize === 0) {
      throw new Error("NO_CHARSET_SELECTED");
    }
    if (length < cleanSets.length) {
      throw new Error("LENGTH_TOO_SHORT_FOR_SETS");
    }
    if (typeof rngFn !== "function") {
      throw new Error("CSPRNG_UNAVAILABLE");
    }

    const combinedPool = cleanSets.join("");
    const charToSetMask = new Map();
    for (let sIdx = 0; sIdx < cleanSets.length; sIdx += 1) {
      const bit = 1 << sIdx;
      for (const ch of cleanSets[sIdx]) {
        charToSetMask.set(ch, (charToSetMask.get(ch) || 0) | bit);
      }
    }
    const requiredMask = (1 << cleanSets.length) - 1;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const chars = new Array(length);
      let seenMask = 0;
      for (let i = 0; i < length; i += 1) {
        const ch = combinedPool[sampleIndexWithRng(metrics.poolSize, rngFn)];
        chars[i] = ch;
        seenMask |= charToSetMask.get(ch) || 0;
      }

      if (seenMask === requiredMask) {
        return {
          password: chars.join(""),
          length: metrics.length,
          poolSize: metrics.poolSize,
          exactValidCount: metrics.exactValidCount,
          exactTotalCount: metrics.exactTotalCount,
          exactValidCountCompact: metrics.exactValidCountCompact,
          exactValidCountDigits: metrics.exactValidCountDigits,
          unconstrainedEntropyBits: metrics.unconstrainedEntropyBits,
          constrainedEntropyBits: metrics.constrainedEntropyBits,
          acceptanceProbability: metrics.acceptanceProbability,
          activeSetCount: cleanSets.length,
          attempts: attempt,
        };
      }
    }

    throw new Error("REJECTION_LIMIT_EXCEEDED");
  }

  /**
   * Public production password generator.
   * Accepts ONLY standard configuration options (`length`, `lower`, `upper`,
   * `digits`, `symbols`, `spaces`, `excludeAmbiguous`) and strictly uses the
   * browser CSPRNG (`globalThis.crypto.getRandomValues`).
   */
  function generatePassword(options = {}) {
    const rawLength = Number(options.length);
    const length = Number.isFinite(rawLength)
      ? Math.max(MIN_GEN_LENGTH, Math.min(MAX_GEN_LENGTH, Math.floor(rawLength)))
      : 20;

    const activeSets = resolveGeneratorSets(options);
    if (activeSets.length === 0) {
      throw new Error("NO_CHARSET_SELECTED");
    }
    if (length < activeSets.length) {
      throw new Error("LENGTH_TOO_SHORT_FOR_SETS");
    }

    const rngFn = getBrowserCryptoRng();
    return generateWithSetsAndRng(activeSets, length, rngFn, MAX_REJECTION_ATTEMPTS);
  }

  function hasSequence(password, minLength = 4) {
    const lower = password.toLowerCase();
    if (lower.length < minLength) {
      return false;
    }

    for (let i = 0; i <= lower.length - minLength; i += 1) {
      const chunk = lower.slice(i, i + minLength);
      const reversedChunk = chunk.split("").reverse().join("");
      for (const seq of SEQUENCES) {
        if (seq.includes(chunk) || seq.includes(reversedChunk)) {
          return true;
        }
      }
      for (const pat of KEYBOARD_PATTERNS) {
        const revPat = pat.split("").reverse().join("");
        if (chunk === pat || chunk === revPat) {
          return true;
        }
      }
    }
    return false;
  }

  function hasRepeatedRun(password) {
    const chars = Array.from(password);
    let run = 1;
    for (let i = 1; i < chars.length; i += 1) {
      if (chars[i] === chars[i - 1]) {
        run += 1;
        if (run >= 3) {
          return true;
        }
      } else {
        run = 1;
      }
    }
    return false;
  }

  function hasRepeatedChunk(password) {
    const lower = password.toLowerCase();
    const len = lower.length;
    const maxChunk = Math.min(12, Math.floor(len / 2));

    for (let chunkLen = 2; chunkLen <= maxChunk; chunkLen += 1) {
      for (let i = 0; i + 2 * chunkLen <= len; i += 1) {
        if (lower.slice(i, i + chunkLen) === lower.slice(i + chunkLen, i + 2 * chunkLen)) {
          return true;
        }
      }
    }

    const words = lower.trim().split(/\s+/).filter((w) => w.length >= 2);
    for (let i = 1; i < words.length; i += 1) {
      if (words[i] === words[i - 1]) {
        return true;
      }
    }
    return false;
  }

  function hasDatePattern(password) {
    if (/\b(?:19\d{2}|20[0-3]\d)[-/_.](?:0[1-9]|1[0-2])[-/_.](?:0[1-9]|[12]\d|3[01])\b/.test(password)) {
      return true;
    }
    if (/\b(?:0[1-9]|[12]\d|3[01])[-/_.](?:0[1-9]|1[0-2])[-/_.](?:19\d{2}|20[0-3]\d)\b/.test(password)) {
      return true;
    }
    if (/(?:^|\D)(?:19\d{2}|20[0-3]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:\D|$)/.test(password)) {
      return true;
    }
    if (/(?:^|\D)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19\d{2}|20[0-3]\d)(?:\D|$)/.test(password)) {
      return true;
    }
    if (/(?:^|\D)(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19\d{2}|20[0-3]\d)(?:\D|$)/.test(password)) {
      return true;
    }
    return /(?:^|\D)(?:19[5-9]\d|20[0-3]\d)(?:\D|$)/.test(password);
  }

  function normalizeLeetCandidates(lower) {
    const mapBase = {
      "@": "a",
      "4": "a",
      "0": "o",
      "3": "e",
      "5": "s",
      "$": "s",
      "7": "t",
      "+": "t",
      "8": "b",
      "!": "i",
    };

    const replaceBase = (text, oneChar) => {
      let out = "";
      for (const ch of text) {
        if (ch === "1") {
          out += oneChar;
        } else if (Object.prototype.hasOwnProperty.call(mapBase, ch)) {
          out += mapBase[ch];
        } else {
          out += ch;
        }
      }
      return out;
    };

    const stripped = lower.replace(/^[\d\W_]+/, "").replace(/[\d\W_]+$/, "");
    return [
      lower,
      stripped,
      replaceBase(lower, "i"),
      replaceBase(lower, "l"),
      replaceBase(stripped, "i"),
      replaceBase(stripped, "l"),
      replaceBase(lower, "i").replace(/^[\d\W_]+/, "").replace(/[\d\W_]+$/, ""),
      replaceBase(lower, "l").replace(/^[\d\W_]+/, "").replace(/[\d\W_]+$/, ""),
    ];
  }

  function isCommonOrLeetPassword(password) {
    const lower = password.toLowerCase();
    const candidates = normalizeLeetCandidates(lower);
    for (const candidate of candidates) {
      if (candidate.length >= 4 && COMMON_PASSWORDS.has(candidate)) {
        return true;
      }
    }
    return false;
  }

  function isCompoundDictionaryWord(alphaOnly) {
    const n = alphaOnly.length;
    if (n < 7 || n > 64) {
      return false;
    }
    const dp = new Int16Array(n + 1);
    const wc = new Int16Array(n + 1);
    for (let i = 1; i <= n; i += 1) {
      dp[i] = dp[i - 1];
      wc[i] = wc[i - 1];
      const maxLen = Math.min(12, i);
      for (let len = 4; len <= maxLen; len += 1) {
        const sub = alphaOnly.slice(i - len, i);
        if (COMMON_WORDS.has(sub)) {
          const candCov = dp[i - len] + len;
          const candCnt = wc[i - len] + 1;
          if (candCov > dp[i] || (candCov === dp[i] && candCnt > wc[i])) {
            dp[i] = candCov;
            wc[i] = candCnt;
          }
        }
      }
    }
    return wc[n] >= 2 && dp[n] / n >= 0.75;
  }

  function hasDictionaryPhrase(password) {
    const lower = password.toLowerCase();
    const collapsed = lower
      .trim()
      .replace(/^[\d\W_]+/, "")
      .replace(/[\d\W_]+$/, "")
      .replace(/[\s\-_.]+/g, " ");

    if (COMMON_PASSPHRASES.has(collapsed)) {
      return true;
    }

    const leetPhrase = collapsed
      .replace(/@|4/g, "a")
      .replace(/0/g, "o")
      .replace(/3/g, "e")
      .replace(/5|\$/g, "s")
      .replace(/7|\+/g, "t")
      .replace(/1|!/g, "i");
    if (COMMON_PASSPHRASES.has(leetPhrase)) {
      return true;
    }

    const splitCamel = password.replace(/([a-z])([A-Z])/g, "$1 $2");
    const rawTokens = splitCamel
      .toLowerCase()
      .split(/[^a-z0-9@$!+]+/)
      .filter(Boolean);

    const alphaTokens = [];
    for (const tok of rawTokens) {
      const normalized = tok
        .replace(/@|4/g, "a")
        .replace(/0/g, "o")
        .replace(/3/g, "e")
        .replace(/5|\$/g, "s")
        .replace(/7|\+/g, "t")
        .replace(/8/g, "b")
        .replace(/1|!/g, "i")
        .replace(/[^a-z]/g, "");
      if (normalized.length >= 2) {
        alphaTokens.push(normalized);
      }
    }

    if (alphaTokens.length >= 2) {
      let matched = 0;
      for (const t of alphaTokens) {
        if (COMMON_WORDS.has(t) || COMMON_PASSWORDS.has(t)) {
          matched += 1;
        }
      }
      if (matched >= 2 && matched / alphaTokens.length >= 0.6) {
        return true;
      }
    }

    for (const tok of alphaTokens) {
      if (isCompoundDictionaryWord(tok)) {
        return true;
      }
    }

    return false;
  }

  function detectCategories(password) {
    let hasLower = false;
    let hasUpper = false;
    let hasDigit = false;
    let hasSymbol = false;
    let hasSpace = false;
    let hasNonAscii = false;

    for (const ch of password) {
      const code = ch.charCodeAt(0);
      if (code >= 97 && code <= 122) {
        hasLower = true;
      } else if (code >= 65 && code <= 90) {
        hasUpper = true;
      } else if (code >= 48 && code <= 57) {
        hasDigit = true;
      } else if (ASCII_PUNCTUATION.has(ch)) {
        hasSymbol = true;
      } else if (/\s/.test(ch)) {
        hasSpace = true;
      }
      if (ch.codePointAt(0) > 127) {
        hasNonAscii = true;
      }
    }

    return { hasLower, hasUpper, hasDigit, hasSymbol, hasSpace, hasNonAscii };
  }

  function estimateRawEntropy(password, categories) {
    let poolSize = 0;
    if (categories.hasLower) poolSize += 26;
    if (categories.hasUpper) poolSize += 26;
    if (categories.hasDigit) poolSize += 10;
    if (categories.hasSymbol) poolSize += SYMBOL_CHARS.length; // 32
    if (categories.hasSpace) poolSize += 1;
    if (categories.hasNonAscii) poolSize += 50;

    if (poolSize === 0 || password.length === 0) {
      return { poolSize: 0, rawEntropyBits: 0 };
    }

    const charLength = Array.from(password).length;
    return {
      poolSize,
      rawEntropyBits: charLength * Math.log2(poolSize),
    };
  }

  function computeHeuristicPenaltyIndex(rawBits, flags, length, categoriesUsed) {
    if (length === 0 || rawBits === 0) {
      return 0;
    }

    let score = rawBits;
    if (flags.isCommon) {
      score = Math.min(score * 0.25, 22);
    } else if (flags.hasPhrase) {
      score = Math.min(score * 0.35, 36);
    } else {
      if (flags.hasRepeats) score -= 15;
      if (flags.hasChunks) score -= 18;
      if (flags.hasSeq) score -= 16;
      if (flags.hasDates) score -= 12;
      if (categoriesUsed === 1 && length < 16) score *= 0.85;
    }

    return Math.max(0, Math.min(rawBits, score));
  }

  function analyzePassword(rawPassword) {
    const inputString = typeof rawPassword === "string" ? rawPassword : String(rawPassword || "");
    const allChars = Array.from(inputString);
    const originalLength = allChars.length;
    const wasTruncated = originalLength > MAX_ANALYSIS_LENGTH;
    const password = wasTruncated
      ? allChars.slice(0, MAX_ANALYSIS_LENGTH).join("")
      : inputString;

    const length = Math.min(originalLength, MAX_ANALYSIS_LENGTH);
    const categories = detectCategories(password);
    const { poolSize, rawEntropyBits } = estimateRawEntropy(password, categories);

    if (length === 0) {
      return {
        isEmpty: true,
        wasTruncated: false,
        originalLength: 0,
        maxLength: MAX_ANALYSIS_LENGTH,
        score: 0,
        maxScore: 6,
        ratingKey: null,
        tierClass: "tier-idle",
        rawEntropyBits: 0,
        heuristicIndex: 0,
        poolSize: 0,
        length: 0,
        categories,
        isCommon: false,
        hasPhrase: false,
        hasRepeats: false,
        hasChunks: false,
        hasSeq: false,
        hasDates: false,
        feedbackKeys: [{ tone: "info", key: "fbEmpty" }],
      };
    }

    let score = 0;
    const feedbackKeys = [];

    if (wasTruncated) {
      feedbackKeys.push({ tone: "warn", key: "fbTruncated" });
    }

    if (length >= 16) {
      score += 3;
    } else if (length >= 12) {
      score += 2;
    } else if (length >= 8) {
      score += 1;
      feedbackKeys.push({ tone: "info", key: "fbUseLonger" });
    } else {
      feedbackKeys.push({ tone: "critical", key: "fbTooShort" });
    }

    const categoriesUsed = [
      categories.hasLower,
      categories.hasUpper,
      categories.hasDigit,
      categories.hasSymbol,
      categories.hasSpace,
    ].filter(Boolean).length;

    if (categoriesUsed >= 4) {
      score += 3;
    } else if (categoriesUsed === 3) {
      score += 2;
      feedbackKeys.push({ tone: "info", key: "fbThreeCategories" });
    } else if (categoriesUsed === 2) {
      score += 1;
      feedbackKeys.push({ tone: "info", key: "fbTwoCategories" });
    } else {
      feedbackKeys.push({ tone: "info", key: "fbSingleCategory" });
    }

    const isCommon = isCommonOrLeetPassword(password);
    const hasPhrase = hasDictionaryPhrase(password);
    const hasRepeats = hasRepeatedRun(password);
    const hasChunks = hasRepeatedChunk(password);
    const hasSeq = hasSequence(password);
    const hasDates = hasDatePattern(password);

    const trimmedWords = password.trim().split(/\s+/).filter(Boolean);
    const uniqueWords = new Set(trimmedWords.map((w) => w.toLowerCase()));
    if (
      length >= 20 &&
      categories.hasSpace &&
      uniqueWords.size >= 3 &&
      !isCommon &&
      !hasPhrase &&
      !hasChunks &&
      score < 5
    ) {
      score = 5;
    }

    if (isCommon) {
      score = 0;
      feedbackKeys.push({ tone: "critical", key: "fbCommon" });
    }
    if (hasPhrase) {
      score = Math.min(score, 2);
      feedbackKeys.push({ tone: "critical", key: "fbPhrase" });
    }
    if (hasRepeats) {
      score -= 1;
      feedbackKeys.push({ tone: "critical", key: "fbRepeats" });
    }
    if (hasChunks) {
      score -= 1;
      feedbackKeys.push({ tone: "critical", key: "fbChunks" });
    }
    if (hasSeq) {
      score -= 1;
      feedbackKeys.push({ tone: "critical", key: "fbSequences" });
    }
    if (hasDates) {
      score -= 1;
      feedbackKeys.push({ tone: "critical", key: "fbDates" });
    }

    score = Math.max(0, Math.min(6, score));
    const ratingInfo = RATINGS[score];

    if (
      feedbackKeys.filter((f) => f.key !== "fbTruncated").length === 0 &&
      score >= 5
    ) {
      feedbackKeys.push({ tone: "good", key: "fbStrong" });
    }

    const heuristicIndex = computeHeuristicPenaltyIndex(
      rawEntropyBits,
      { isCommon, hasPhrase, hasRepeats, hasChunks, hasSeq, hasDates },
      length,
      categoriesUsed
    );

    return {
      isEmpty: false,
      wasTruncated,
      originalLength,
      maxLength: MAX_ANALYSIS_LENGTH,
      score,
      maxScore: 6,
      ratingKey: ratingInfo.key,
      tierClass: ratingInfo.tierClass,
      rawEntropyBits: Number(rawEntropyBits.toFixed(1)),
      heuristicIndex: Number(heuristicIndex.toFixed(1)),
      poolSize,
      length,
      categories,
      isCommon,
      hasPhrase,
      hasRepeats,
      hasChunks,
      hasSeq,
      hasDates,
      feedbackKeys,
    };
  }

  // Strictly minimal production public API (zero test hooks or RNG overrides).
  const publicApi = {
    LOWER_CHARS,
    UPPER_CHARS,
    DIGIT_CHARS,
    SYMBOL_CHARS,
    SPACE_CHARS,
    AMBIGUOUS_CHARS,
    COMMON_PASSWORDS,
    COMMON_PASSPHRASES,
    COMMON_WORDS,
    MIN_GEN_LENGTH,
    MAX_GEN_LENGTH,
    MAX_ANALYSIS_LENGTH,
    MAX_REJECTION_ATTEMPTS,
    randomIndex,
    log2BigInt,
    formatBigIntCompact,
    exactValidPasswordCount,
    resolveGeneratorSets,
    calculateGeneratorMetrics,
    generatePassword,
    hasSequence,
    hasRepeatedRun,
    hasRepeatedChunk,
    hasDatePattern,
    isCommonOrLeetPassword,
    hasDictionaryPhrase,
    detectCategories,
    estimateRawEntropy,
    analyzePassword,
  };

  // Expose internal test helpers ONLY via CommonJS module.exports (never in browser global).
  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      ...publicApi,
      __internals__: {
        sampleIndexWithRng,
        generateWithSetsAndRng,
        computeMetricsForSets,
      },
    };
  }
  root.CipherCheckCore = publicApi;
})(typeof globalThis !== "undefined" ? globalThis : this);
