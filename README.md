# CipherCheck v2.1.1

A browser-side, offline-ready cybersecurity portfolio application for **analyzing password strength** and **generating unbiased passwords with `crypto.getRandomValues()`** — zero external dependencies, strict meta CSP isolation, and bilingual **English / Lao (ລາວ)** support.

Originally adapted from the educational Python standard-library script [`password_checker.py`](password_checker.py).

> **Educational notice:** Do not enter real production passwords into educational tools. For everyday accounts, use a reputable password manager, unique passwords per site, and multi-factor authentication (MFA).

---

## Key Features

- **Real-Time Password Analyzer** — Rule-based score (`0–6`), animated 6-segment strength meter, character-set breakdown, 13-item live check matrix, input length cap (`256` Unicode code points), and actionable feedback.
- **Unbiased CSPRNG Password Generator** — Uses `crypto.getRandomValues()` with per-index rejection sampling and **uniform conditional rejection sampling over complete candidate passwords** (safety-capped at `5,000` attempts; fails closed instead of falling back to `Math.random()`).
  - Customizable length (`8–64`) via synced slider and numeric input.
  - Toggleable character sets: lowercase (`a–z`), uppercase (`A–Z`), digits (`0–9`), ASCII symbols (32 chars matching Python `string.punctuation`), and spaces.
  - Optional exclusion of ambiguous characters (`0, O, o, 1, l, I, |`).
  - Changing any generator setting clears the previous password and disables **Copy** and **Send to Analyzer** until a new password is generated.
  - Clear separation between **Configuration Preview** metrics and **Current Generated Password** metrics.
  - Manual **Copy**, **Clear Clipboard**, and **Send to Analyzer** controls.
- **Exact Combinatorial Counts vs. Rounded Entropy** — Displays the exact integer count `|V|` computed with `BigInt` inclusion-exclusion (including an expandable full decimal integer) separately from rounded `log2(|V|)` display values.
- **Pattern & Phrase Detection** — Curated demo lists for common passwords (~55), famous passphrases (~30, including `"correct horse battery staple"`), and common English words (~210), plus leetspeak normalization, camelCase/separator tokenization, bounded DP compound-word checks, repeated runs/chunks, keyboard/linear sequences, and dates/years.
- **Dynamic Random Sample** — `"Generate Random 16"` invokes the live CSPRNG generator instead of inserting a hardcoded string.
- **Bilingual UI (English & ລາວ)** — Instant in-memory language switching with Lao script font fallbacks and increased line-height.
- **Accessibility & Responsive Layout** — WCAG AAA contrast on primary dark panels (`>= 7:1`), skip-to-content link, `:focus-visible` outlines, ARIA live regions, `Esc` to clear, `prefers-reduced-motion` support, and single-SVG visibility toggles.

---

## Project Structure

```text
.
├── index.html               # Semantic UI shell, meta CSP, and cache/referrer directives
├── styles.css               # Dark cybersecurity theme, accessible contrast, responsive layout
├── i18n.js                  # English (en) & Lao (lo) translations (in-memory only)
├── crypto-core.js           # Pure zero-DOM conditional rejection sampler & pattern engine
├── app.js                   # DOM controller, stale-output guard, single-SVG toggles, clipboard UI
├── password_checker.py      # Original v1 Python standard-library CLI script
├── tests/
│   ├── test_crypto_core.js  # Exact enumeration, 64k chi-sq uniformity, regression & mock-DOM tests
│   └── test_security_audit.py # Static audit, API isolation, CSP, contrast & CLI tests
├── CHANGELOG.md
├── LICENSE
├── README.md
├── SECURITY.md
└── .gitignore
```

---

## Running Locally

Run commands from the **repository root directory**.

### Option 1 — Local loopback HTTP server (recommended)

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Then open `http://127.0.0.1:8000` in your browser. Press `Ctrl+C` to stop the server.

Binding to `127.0.0.1` limits access to your own machine rather than exposing the directory on your local network. Note that Python's built-in `http.server` does not add HTTP security headers such as `frame-ancestors 'none'` or `Cache-Control: no-store`.

### Option 2 — Open directly in a browser

Open `index.html` directly (for example, `open index.html` on macOS, `xdg-open index.html` on Linux, or `start index.html` on Windows). No build step, package manager, or internet connection is required.

### Option 3 — Original v1 Python CLI

```bash
python3 password_checker.py
```

---

## Running Tests

### Security audit, API isolation, contrast & v1 Python CLI tests

```bash
python3 tests/test_security_audit.py
```

### Core engine, uniformity, stale-output regression & mock-DOM UI tests

With **Node.js**:

```bash
node tests/test_crypto_core.js
```

Or with **macOS JavaScriptCore (`jsc`)**:

```bash
/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc tests/test_crypto_core.js
```

---

## Limitations & Privacy Boundaries

- **Entropy vs. heuristic:** `|V|` is exact for the generator's constrained space; displayed `log2(|V|)` values are rounded approximations valid only under an ideal unbiased CSPRNG. For typed input, `L × log2(pool)` is a theoretical upper bound and the heuristic index is *not* measured entropy.
- **Rule-based scoring (`0–6`) & small wordlists:** Cannot detect personal details, non-English dictionary phrases, obscure words, or password reuse across sites.
- **No crack-time guarantee:** Actual guessing speed depends on server hashing (e.g., Argon2id vs. MD5), salt, hardware, and rate limiting.
- **Browser & OS boundaries:** Application code does not call storage, logging, or network APIs, but cannot defend against compromised OS software, keyloggers, malicious browser extensions, or clipboard history managers.
- **Memory & meta headers:** Clearing input drops DOM references; JavaScript does not guarantee physical zeroization of immutable heap strings. `<meta>` CSP and cache tags are limited compared to real server HTTP response headers.
- **v1 CLI divergence:** `password_checker.py` is preserved unmodified from v1 and does not include v2.1.1's phrase detector or 256-character cap.

---

## License

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Vilakone sxyv.
