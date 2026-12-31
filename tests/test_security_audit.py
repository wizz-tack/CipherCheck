"""CipherCheck v2.1.1 — Static security audit, release hygiene, contrast & CLI tests.

Uses only the Python standard library.
Run from repository root: python3 tests/test_security_audit.py
"""

from html.parser import HTMLParser
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import password_checker as pc  # noqa: E402


def read_text(rel_path: str) -> str:
    with open(os.path.join(ROOT, rel_path), "r", encoding="utf-8") as fh:
        return fh.read()


def strip_js_comments(source: str) -> str:
    pattern = re.compile(
        r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/'
    )
    return pattern.sub(lambda m: m.group(1) if m.group(1) else "", source)


def strip_js_comments_and_strings(source: str) -> str:
    pattern = re.compile(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/'
    )
    return pattern.sub(lambda m: '""' if m.group(0)[0] in "\"'`" else "", source)


def hex_to_rgb(hex_color: str) -> tuple:
    h = hex_color.lstrip("#")
    return tuple(int(h[i : i + 2], 16) for i in (0, 2, 4))


def relative_luminance(rgb: tuple) -> float:
    def channel(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = relative_luminance(hex_to_rgb(fg_hex))
    l2 = relative_luminance(hex_to_rgb(bg_hex))
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


class HtmlAuditParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csp = None
        self.cache_control = None
        self.referrer = None
        self.password_maxlength = None
        self.inline_scripts = 0
        self.inline_event_attrs = []
        self.inline_style_attrs = 0
        self.external_urls = []
        self.local_assets = []
        self.i18n_keys = set()
        self.visibility_btn_svgs = {}
        self.random_btn_has_hardcoded_sample = False
        self._current_vis_btn = None

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)

        if tag == "meta":
            http_equiv = (attr_map.get("http-equiv") or "").lower()
            if http_equiv == "content-security-policy":
                self.csp = attr_map.get("content", "")
            elif http_equiv == "cache-control":
                self.cache_control = attr_map.get("content", "")
            if (attr_map.get("name") or "").lower() == "referrer":
                self.referrer = attr_map.get("content", "")

        if tag == "input" and attr_map.get("id") == "password-input":
            self.password_maxlength = attr_map.get("maxlength")

        if tag == "button" and attr_map.get("id") == "sample-random-btn":
            if "data-sample" in attr_map:
                self.random_btn_has_hardcoded_sample = True

        if tag == "script":
            src = attr_map.get("src")
            if not src:
                self.inline_scripts += 1
            elif src.startswith(("http://", "https://", "//")):
                self.external_urls.append(src)
            else:
                self.local_assets.append(src)

        if tag == "link" and attr_map.get("rel") == "stylesheet":
            href = attr_map.get("href", "")
            if href.startswith(("http://", "https://", "//")):
                self.external_urls.append(href)
            elif href:
                self.local_assets.append(href)

        if tag == "button" and attr_map.get("id") in ("toggle-visibility", "gen-toggle-visibility"):
            self._current_vis_btn = attr_map["id"]
            self.visibility_btn_svgs[self._current_vis_btn] = 0

        if tag == "svg" and self._current_vis_btn:
            self.visibility_btn_svgs[self._current_vis_btn] += 1

        for k, v in attrs:
            if k.startswith("on"):
                self.inline_event_attrs.append((tag, k))
            if k == "style":
                self.inline_style_attrs += 1
            if k in ("data-i18n", "data-i18n-placeholder", "data-i18n-aria-label", "data-i18n-title"):
                if v:
                    self.i18n_keys.add(v)

    def handle_endtag(self, tag):
        if tag == "button" and self._current_vis_btn:
            self._current_vis_btn = None


class TestSecurityAudit(unittest.TestCase):
    FORBIDDEN_JS_PATTERNS = [
        r"\blocalStorage\b",
        r"\bsessionStorage\b",
        r"\bdocument\.cookie\b",
        r"\bindexedDB\b",
        r"\bconsole\.",
        r"\bfetch\s*\(",
        r"\bXMLHttpRequest\b",
        r"\bWebSocket\b",
        r"\bsendBeacon\b",
        r"\binnerHTML\b",
        r"\bouterHTML\b",
        r"\binsertAdjacentHTML\b",
        r"\bdocument\.write\b",
        r"\beval\s*\(",
        r"\bnew\s+Function\b",
        r"\bMath\.random\b",
    ]

    def test_no_forbidden_apis_in_production_js(self):
        for filename in ("crypto-core.js", "i18n.js", "app.js"):
            src = read_text(filename)
            cleaned = (
                strip_js_comments_and_strings(src)
                if filename == "i18n.js"
                else strip_js_comments(src)
            )
            for pat in self.FORBIDDEN_JS_PATTERNS:
                self.assertIsNone(
                    re.search(pat, cleaned),
                    f"Forbidden pattern {pat!r} found in {filename}",
                )

    def test_csp_cache_limits_and_offline_html_hardening(self):
        parser = HtmlAuditParser()
        parser.feed(read_text("index.html"))

        self.assertIsNotNone(parser.csp)
        for required_directive in (
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
            "object-src 'none'",
            "connect-src 'none'",
            "form-action 'none'",
            "base-uri 'none'",
        ):
            self.assertIn(required_directive, parser.csp)

        self.assertIn("no-store", parser.cache_control)
        self.assertEqual(parser.referrer, "no-referrer")
        self.assertEqual(parser.password_maxlength, "256")
        self.assertFalse(parser.random_btn_has_hardcoded_sample)
        self.assertEqual(parser.inline_scripts, 0)
        self.assertEqual(parser.inline_event_attrs, [])
        self.assertEqual(parser.inline_style_attrs, 0)
        self.assertEqual(parser.external_urls, [])

        for asset in parser.local_assets:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, asset)), f"Missing asset: {asset}")

    def test_no_secrets_pii_or_absolute_user_paths(self):
        secret_patterns = [
            r"/Users/[A-Za-z0-9._-]+",
            r"/home/[A-Za-z0-9._-]+",
            r"AKIA[0-9A-Z]{16}",
            r"ghp_[A-Za-z0-9]{36}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        ]
        files_to_scan = (
            "README.md",
            "SECURITY.md",
            "CHANGELOG.md",
            ".gitignore",
            "index.html",
            "styles.css",
            "app.js",
            "crypto-core.js",
            "i18n.js",
            "password_checker.py",
        )
        for filename in files_to_scan:
            text = read_text(filename)
            for pat in secret_patterns:
                self.assertIsNone(
                    re.search(pat, text),
                    f"Potential secret/PII/absolute path matching {pat!r} in {filename}",
                )

    def test_single_visibility_svg_and_css_suppression(self):
        parser = HtmlAuditParser()
        parser.feed(read_text("index.html"))
        self.assertEqual(
            parser.visibility_btn_svgs,
            {"toggle-visibility": 1, "gen-toggle-visibility": 1},
        )
        css = read_text("styles.css")
        self.assertIn("::-ms-reveal", css)
        self.assertIn("::-ms-clear", css)
        self.assertIn("svg[hidden]", css)
        self.assertIn("prefers-reduced-motion", css)

    def test_wcag_aa_contrast_ratios(self):
        css = read_text("styles.css")
        tokens = dict(re.findall(r"(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", css))
        for fg in ("--text-primary", "--text-secondary", "--text-muted"):
            for bg in ("--bg-base", "--bg-panel-solid", "--bg-input"):
                ratio = contrast_ratio(tokens[fg], tokens[bg])
                self.assertGreaterEqual(ratio, 4.5, f"{fg} on {bg} = {ratio:.2f}:1")

    def test_html_i18n_keys_complete_in_en_and_lo(self):
        parser = HtmlAuditParser()
        parser.feed(read_text("index.html"))
        i18n_src = read_text("i18n.js")
        en_block, lo_block = i18n_src.split("\n    lo: {")
        en_keys = set(re.findall(r'^\s+([a-zA-Z0-9_]+):\s*"', en_block, re.MULTILINE))
        lo_keys = set(re.findall(r'^\s+([a-zA-Z0-9_]+):\s*"', lo_block, re.MULTILINE))
        self.assertEqual(sorted(parser.i18n_keys - en_keys), [])
        self.assertEqual(sorted(parser.i18n_keys - lo_keys), [])
        self.assertEqual(sorted(en_keys - lo_keys), [])
        self.assertEqual(sorted(lo_keys - en_keys), [])

    def test_release_files_and_loopback_instructions(self):
        readme = read_text("README.md")
        security = read_text("SECURITY.md")
        changelog = read_text("CHANGELOG.md")
        gitignore = read_text(".gitignore")

        self.assertIn("python3 -m http.server 8000 --bind 127.0.0.1", readme)
        self.assertIn("v2.1.1", readme)
        self.assertIn("v2.1.1", security)
        self.assertIn("[2.1.1]", changelog)
        self.assertIn(".DS_Store", gitignore)
        self.assertIn("__pycache__/", gitignore)
        # Verify approved MIT LICENSE file exists with expected copyright.
        license_text = read_text("LICENSE")
        self.assertIn("MIT License", license_text)
        self.assertIn("Copyright (c) 2026 Vilakone sxyv", license_text)
        self.assertIn("[MIT License](LICENSE)", readme)

    def test_no_hardcoded_old_random_sample(self):
        for filename in ("index.html", "app.js", "crypto-core.js", "i18n.js"):
            self.assertNotIn("xK9#mP2$vL8@qR5!", read_text(filename))

    def test_no_absolute_privacy_overclaim(self):
        for filename in ("index.html", "i18n.js", "README.md"):
            self.assertNotIn("100% Local", read_text(filename))


class TestPythonCliV1(unittest.TestCase):
    def test_empty(self):
        r = pc.check_password_strength("")
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["entropy_bits"], 0.0)

    def test_common_and_trailing_symbols(self):
        for pw in ("123456", "password", "Password123!"):
            r = pc.check_password_strength(pw)
            self.assertEqual(r["score"], 0)

    def test_sequences(self):
        self.assertTrue(pc.has_sequence("654321"))
        self.assertTrue(pc.has_sequence("my_dcba_pass"))
        self.assertFalse(pc.has_sequence("xK9#mP2$vL8@qR5!"))

    def test_passphrase_and_strong_random(self):
        p = pc.check_password_strength("correct horse battery staple")
        self.assertEqual(p["score"], 5)
        self.assertEqual(p["entropy_bits"], 133.1)

        s = pc.check_password_strength("xK9#mP2$vL8@qR5!")
        self.assertEqual(s["score"], 6)
        self.assertEqual(s["entropy_bits"], 104.9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
