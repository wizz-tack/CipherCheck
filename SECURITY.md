# Security Policy & Threat Model — CipherCheck v2.1.1

## Overview

CipherCheck v2.1.1 is an **offline-first, client-side educational web application** for password strength evaluation and unbiased password generation. The design minimizes attack surface while stating its cryptographic assumptions and browser limitations accurately.

---

## Implemented Controls

| Control | Implementation | Verification |
| --- | --- | --- |
| **Browser-Side Processing** | `crypto-core.js` and `app.js` run in local JavaScript memory with zero external dependencies. | Static audit + offline asset check |
| **Restricted Network / Resource Policy** | `<meta http-equiv="Content-Security-Policy">` sets `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';`. | Automated HTML audit |
| **No App Storage or Console Logging** | Production JS does not call `localStorage`, `sessionStorage`, cookies, `IndexedDB`, or `console.*` (language preference stays in memory). | Static JS audit |
| **DOM XSS Hardening** | Dynamic DOM rendering uses `textContent`, `replaceChildren()`, and `document.createElementNS()`—no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`. | Static JS audit |
| **Production API Isolation** | Browser global `CipherCheckCore` exposes no RNG overrides, custom character sets, unsafe lengths, or `__internals__` hooks. Test helpers are exported strictly via CommonJS `module.exports.__internals__`. | API isolation test |
| **Fail-Closed CSPRNG** | `generatePassword()` requires `globalThis.crypto.getRandomValues()` and throws `CSPRNG_UNAVAILABLE` if absent. No `Math.random()` fallback exists. | Deterministic unit test |
| **Conditional Rejection Sampling** | Draws complete length-`L` candidates uniformly from the combined pool using per-index rejection sampling and rejects any candidate missing a required character set. Assuming an ideal CSPRNG, every valid password in `V` has exact probability `1 / \|V\|`. Safety cap: `5,000` attempts. | Exact enumeration + 64,000-draw chi-squared test |
| **Exact Count vs. Rounded Entropy** | Exact combinatorial count `\|V\|` is computed via `BigInt` inclusion-exclusion and returned separately as an exact decimal integer string; `log2(\|V\|)` bit values are explicitly labeled as rounded. | Brute-force comparison test |
| **Stale Output Prevention** | Any generator configuration change clears the previously generated password, clears active-password metrics, and disables **Copy** and **Send to Analyzer**. | Mock-DOM regression test |
| **DoS / ReDoS Mitigation** | Caps analyzer input at `256` Unicode code points (`maxlength="256"` + core slice) and uses bounded non-backtracking loops for repeats and chunks. | 100,000-char regression test |
| **Clipboard Hygiene** | Copies only on explicit click; offers manual **Clear Clipboard** with warning that OS clipboard history may retain prior entries. | Mock-DOM UI test |
| **Single-SVG Reveal Toggle** | Renders one `<svg>` per visibility button and hides native reveal controls (`::-ms-reveal`, `::-ms-clear`). | HTML/CSS audit + mock-DOM test |

---

## Threat Model

### In Scope
- Accidental outbound requests or form submissions from application code (`connect-src 'none'`, `form-action 'none'`).
- Accidental browser storage or console logging by application code.
- DOM-based XSS from pasted strings (`textContent`-only rendering, `script-src 'self'`, `object-src 'none'`).
- Distribution bias or weak PRNG fallback in generated passwords.
- Stale generated passwords displayed under mismatched configuration settings.
- Accidental exposure of test-only RNG overrides on the browser production API.
- Client-side stalls / ReDoS from oversized or adversarial input strings.

### Out of Scope
- Compromised OS, keyloggers, screen recorders, hardware snooping, or malicious browser extensions.
- Local applications or OS clipboard history managers inspecting the clipboard after an explicit **Copy**.
- Heap memory inspection or swap files (JavaScript cannot deterministically zeroize immutable heap strings).
- Server-side authentication, password hashing, salting, rate limiting, or breach database verification.

---

## Known Limitations & Remaining Risks

1. **Meta-tag CSP Limits:** `<meta http-equiv="Content-Security-Policy">` cannot enforce `frame-ancestors 'none'` or reporting directives. Public deployments must configure HTTP response headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`).
2. **Advisory Cache Meta Tags:** `<meta http-equiv="Cache-Control">` is advisory and ignored by many browsers/proxies. Real `Cache-Control: no-store` HTTP headers are required for server deployments. Local `python3 -m http.server --bind 127.0.0.1` does not add security headers.
3. **JS String Immutability:** Clearing DOM inputs removes references, not guaranteed physical copies in heap memory prior to garbage collection.
4. **Browser Autofill Behavior:** `autocomplete="new-password"`, `data-lpignore="true"`, and `data-1p-ignore="true"` are advisory hints and may be ignored by some browsers or password managers.
5. **Clipboard Persistence:** **Clear Clipboard** requests an overwrite with `""` and requires browser permission; it cannot erase OS clipboard history or cloud-synced clipboards.
6. **Worst-Case Rejection Rate:** With `spaces` enabled (1 of 95 chars) and `length = 8`, exact acceptance probability is `2.99%` (~33 expected attempts). The `5,000`-attempt cap fails closed with `REJECTION_LIMIT_EXCEEDED`.
7. **Finite Offline Wordlists:** Curated English lists (~55 passwords, ~30 famous passphrases, ~210 words) cannot catch non-English phrases, obscure words, personal info, or breached passwords outside these lists.
8. **v1 Python CLI Divergence:** `password_checker.py` remains unmodified from v1 and omits v2.1.1's phrase detector and 256-character cap.

---

## Reporting a Vulnerability

Do not post real credentials in issue reports. Open a private advisory or repository issue including the file name, line reference, reproduction steps, and expected vs. actual behavior. After any fix, re-run:

```bash
python3 tests/test_security_audit.py
node tests/test_crypto_core.js
```

*(On macOS without Node.js, substitute `/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc` for `node`.)*
