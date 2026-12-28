import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import scope as S  # noqa: E402


def md(text):
    fd, path = tempfile.mkstemp(suffix=".md")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        return S._scope_from_md(path)
    finally:
        os.remove(path)


class Rules(unittest.TestCase):
    def test_deny_forms_block(self):
        for rule in ("admin.example.com", "https://admin.example.com", "https://admin.example.com/",
                     "`admin.example.com`", "**admin.example.com**", "admin.example.com:8443",
                     "ADMIN.example.com.", "adm*.example.com", "admin.example.com/login"):
            with self.subTest(rule), contextlib.redirect_stderr(io.StringIO()):
                sc = S.Scope(["example.com"], [rule])
                self.assertFalse(sc.in_scope_host("admin.example.com"))
                self.assertFalse(sc.in_scope_host("https://admin.example.com/x"))
                self.assertTrue(sc.in_scope_host("www.example.com"))

    def test_deny_path_is_host_only_and_warns(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            sc = S.Scope(["example.com"], ["example.com/blog"])
        self.assertIn("WARNING", err.getvalue())
        self.assertFalse(sc.in_scope_host("https://example.com/"))
        self.assertTrue(sc.in_scope_host("https://api.example.com/"))

    def test_unenforceable_rules_raise(self):
        for rule in ("a.com, b.com", "re:(", "admin example.com", "300.1.1.1", "10.0.0.0/99", "http://"):
            for args in (([rule], []), (["x.com"], [rule])):
                with self.subTest(rule), self.assertRaises(S.ScopeError):
                    S.Scope(*args)
        for rule in ("example.com/app", "example.*", "*"):
            with self.subTest(rule), self.assertRaises(S.ScopeError):
                S.Scope([rule])

    def test_in_scope_url_and_port_do_not_widen(self):
        sc = S.Scope(["https://app.example.com", "dev.example.com:8443"])
        self.assertTrue(sc.in_scope_host("https://app.example.com/x"))
        self.assertFalse(sc.in_scope_host("x.app.example.com"))
        self.assertTrue(sc.in_scope_host("https://dev.example.com:8443/"))
        self.assertFalse(sc.in_scope_host("https://dev.example.com/"))

    def test_ip_rules(self):
        sc = S.Scope(["2001:db8::/32", "10.0.0.1-10.0.0.9", "192.168.0.5-7"], ["2001:db8::1", "10.0.0.4"])
        self.assertTrue(sc.in_scope_host("http://[2001:db8::2]:80/"))
        self.assertFalse(sc.in_scope_host("http://[2001:db8:0::1]/"))
        self.assertTrue(sc.in_scope_host("10.0.0.9"))
        self.assertFalse(sc.in_scope_host("10.0.0.4"))
        self.assertFalse(sc.in_scope_host("192.168.0.8"))

    def test_regex_keeps_case_sensitive_escapes(self):
        self.assertFalse(S.Scope([r"re:^\D+\.example\.com$"]).in_scope_host("123.example.com"))

    def test_confusing_targets_rejected(self):
        sc = S.Scope(["example.com"])
        for t in ("http://evil.com\\@example.com/", "http://[bad/", "http://example.com@evil.com", ""):
            self.assertFalse(sc.in_scope_host(t), t)

    def test_enum_domains_never_public_suffix(self):
        self.assertEqual(S.Scope(["shop.example.co.uk"], seeds=["https://shop.example.co.uk"]).enum_domains(),
                         ["shop.example.co.uk"])
        self.assertEqual(S.Scope(["*.example.com.br", "example.com.br", "10.0.0.0/8"],
                                 seeds=["https://a.example.com.br"]).enum_domains(), ["example.com.br"])


class Markdown(unittest.TestCase):
    def test_real_world_lists(self):
        sc = md("""# Scope
## In scope
- *.example.com
- `api.other.com`
- **\\*.bold.com**
- localhost:3000
- [x] https://app.third.com — main app, see https://docs.vendor.com
### APIs
1. [gw.example.net](https://gw.example.net/login)
## Out of scope
- https://admin.example.com
- `pay.example.com`
- **vpn.example.com**
- old.example.com, legacy.example.com and older.example.com
- c1.example.com / c2.example.com
- dev.example.com:8443 (staging)
| tab.example.com | table |
plain.example.com
- Rate limiting on non-auth endpoints
- Missing headers, robots.txt disclosure, e.g. verbose errors
- (paste OOS list here)
## Focus areas
- focus.elsewhere.com
""")
        for h in ("x.example.com", "api.other.com", "x.bold.com", "app.third.com", "gw.example.net",
                  "http://localhost:3000/"):
            self.assertTrue(sc.in_scope_host(h), h)
        for h in ("admin", "pay", "vpn", "old", "legacy", "older", "c1", "c2", "dev", "tab", "plain"):
            self.assertFalse(sc.in_scope_host(h + ".example.com"), h)
        for h in ("docs.vendor.com", "focus.elsewhere.com"):
            self.assertFalse(sc.in_scope_host(h), h)

    def test_alternative_deny_headings(self):
        for title in ("Not in scope", "OOS", "Exclusions", "Out-of-Scope Assets"):
            sc = md(f"## In scope\n- example.com\n## {title}\n- admin.example.com\n")
            self.assertFalse(sc.in_scope_host("admin.example.com"), title)

    def test_ambiguous_lines_raise(self):
        for line in ("- Do not test admin.example.com", "- Web: admin.example.com",
                     "- a.example.com plus b.example.com", "- (admin.example.com)"):
            with self.subTest(line), self.assertRaisesRegex(S.ScopeError, ":4:"):
                md(f"## In scope\n- example.com\n## Out of scope\n{line}\n")

    def test_every_way_of_writing_an_exclusion_blocks(self):
        for tail in ("**Out of scope:**\n- admin.example.com", "Out of scope\n---\n- admin.example.com",
                     "Out of scope: admin.example.com", "- **Out of scope:** admin.example.com",
                     "## Fora do escopo\n- admin.example.com", "## Exclusions list\n- admin.example.com",
                     "## Do not test\n- admin.example.com", "## Out of scope\n> admin.example.com",
                     "## Out of scope\n| Host | Note |\n|---|---|\n| admin.example.com | prod |",
                     "## Out of scope\n- Web\n    - *admin.example.com*"):
            with self.subTest(tail):
                sc = md("## In scope\n- example.com\n" + tail + "\n")
                self.assertFalse(sc.in_scope_host("admin.example.com"))
                self.assertTrue(sc.in_scope_host("www.example.com"))
        for tail in ("- admin.example.com (out of scope)", "- example.com (except admin.example.com)",
                     "## Out of scope\n- x.example.com/admin.example.com"):
            with self.subTest(tail), self.assertRaises(S.ScopeError):
                md("## In scope\n- example.com\n" + tail + "\n")

    def test_portuguese_scope_and_bare_names(self):
        sc = md("## Em escopo\n- example.com — não usar brute force\n- intranet — portal\n"
                "## Fora de escopo\n- wiki (interno)\n- jira, git\n")
        self.assertEqual((sc.in_scope, sc.out_of_scope), (["example.com", "intranet"], ["wiki", "jira", "git"]))

    def test_scaffold_template_parses_to_default_deny(self):
        path = os.path.join(os.path.dirname(__file__), "..", "scripts", "hunt.sh")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        body = src.split("<<'SCOPEMD'\n", 1)[1].split("\nSCOPEMD", 1)[0]
        sc = md(body)
        self.assertEqual((sc.in_scope, sc.out_of_scope), ([], []))


if __name__ == "__main__":
    unittest.main()
