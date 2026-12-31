# Changelog

All notable changes to CipherCheck are documented in this file.

## [2.1.1] — 2026-12-30

### Fixed
- **Stale generated-password output:** Changing any generator setting (length slider, number input, character set, or ambiguous-character toggle) now immediately clears the previous password, disables **Copy** and **Send to Analyzer**, clears the active generated-password metrics panel, and displays a status notice until a new password is generated.
- **Public API isolation:** Removed `overrideRng`, `maxAttempts`, `_unsafeLength`, and `_customSets` from the browser-facing `CipherCheckCore` API. Deterministic test helpers are now exposed strictly via CommonJS `module.exports.__internals__` (absent in browsers).

### Changed
- **Configuration preview vs. active password metrics:** Split generator metrics into two distinct panels—**Configuration Preview (next generation)** and **Current Generated Password**.
- **Exact combinatorial counts vs. rounded entropy:** Returned exact `BigInt` decimal integer strings (`exactValidCount`, `exactTotalCount`, digit count) separately from rounded `log2(|V|)` display values (`≈ XX.XX bits`), with an expandable full-integer viewer.
- **Loopback local server binding:** Updated local server instructions to `python3 -m http.server 8000 --bind 127.0.0.1` so the demo server is not exposed on the local network.
- **Precise privacy wording:** Replaced absolute privacy guarantees with accurate, verifiable statements describing what application code does and what lies outside browser app control.

### Added
- `CHANGELOG.md` and `.gitignore` for open-source release hygiene.
- Regression tests covering stale generator output clearing, browser API isolation (no test hooks exposed on `globalThis.CipherCheckCore`), and exact `BigInt` count strings.

## [2.1.0] — 2026-12-30

### Changed
- Replaced mandatory-character insertion + Fisher-Yates shuffle with **uniform conditional rejection sampling** over complete candidate passwords.
- Added exact constrained password space calculation via `BigInt` inclusion-exclusion.
- Separated **Exact Generator Entropy**, **Pool Upper Bound**, and **Heuristic Index** terminology.
- Replaced hardcoded `"Random 16"` sample with dynamic CSPRNG generation.
- Updated `README.md` and `SECURITY.md` to use portable relative paths.

### Added
- Predictable passphrase and dictionary phrase detection (famous XKCD phrase, separator/camelCase phrases, leetspeak normalization, bounded DP compound-word matching).
- `MAX_ANALYSIS_LENGTH = 256` cap and non-backtracking repeat/chunk scans.
- `object-src 'none'` CSP directive, advisory cache meta tags, and manual **Clear Clipboard** action.

## [2.0.0] — 2026-12-30

### Added
- Modern dark cybersecurity web UI (`index.html`, `styles.css`, `app.js`, `i18n.js`, `crypto-core.js`).
- CSPRNG password generator (`crypto.getRandomValues()`) with customizable length and character sets.
- Bilingual English and Lao (`ລາວ`) in-memory language switching.
- Expanded pattern detection (leetspeak, repeated chunks, keyboard walks, dates/years).
- Single-SVG password visibility toggle and suppression of browser-native reveal icons (`::-ms-reveal`, `::-ms-clear`).
- Initial `README.md`, `SECURITY.md`, and automated test suites.

## [1.0.0] — 2026-12-30

### Added
- Educational Python standard-library CLI password strength checker (`password_checker.py`).
