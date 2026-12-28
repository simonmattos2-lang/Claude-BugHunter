#!/usr/bin/env python3
"""
scope.py — deterministic scope safety for the engagement engine.

The engine may run unattended, so scope is enforced in CODE, not by trusting an
LLM. Every host/URL is checked here before any agent is allowed to touch it.
Deny wins: an out-of-scope match excludes even if an in-scope pattern also matches.
Default deny: anything not matching an in-scope pattern is out of scope.

Pattern forms (matched against the target's host):
  example.com        -> that host AND any subdomain (example.com, api.example.com)
  *.example.com      -> any subdomain (NOT the bare apex)
  api-*.example.com  -> glob within the host name
  10.0.0.0/8         -> any IP in the CIDR (IPv4 or IPv6)
  10.0.0.1-10.0.0.9  -> any IP in the range (also 10.0.0.1-9)
  re:^staging[0-9]+\\.example\\.com$   -> explicit regex (prefix re:)
  https://h.example.com       -> in scope: that host only; out of scope: host + subdomains
  h.example.com:8443          -> in scope: that host and port only; out of scope: the whole host
  example.com/blog            -> out of scope: denies the WHOLE host (scope is host-level);
                                 in scope: rejected, since it would widen the authorization

Surrounding Markdown (backticks, bold) is stripped. A rule that cannot be understood
raises ScopeError: a deny rule must never be dropped silently.
"""
import fnmatch
import ipaddress
import re
import sys
from urllib.parse import urlparse

_HOST = re.compile(r"[a-z0-9_*-]+(\.[a-z0-9_*-]+)*")
_RANGE = re.compile(r"(\d+\.\d+\.\d+\.)(\d+)-((?:\d+\.){3})?(\d+)")
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443}


class ScopeError(ValueError):
    """A scope rule that cannot be enforced as written."""


def _ascii_host(host):
    host = host.lower().rstrip(".")
    try:
        return host if host.isascii() else host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def _ip(text):
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


def _split_target(target):
    """-> (host, port); port is None when the target does not say. host '' = unparseable."""
    t = target.strip()
    if re.search(r"[\s\\\x00-\x1f]", t):      # clients disagree on how to read these
        return "", None
    ip = _ip(t)
    if ip:
        return str(ip), None
    try:
        u = urlparse(t if "://" in t else "//" + t)
        host = _ascii_host(u.hostname or "")
        return host, u.port or _DEFAULT_PORT.get(u.scheme)
    except ValueError:
        return "", None


def _host_of(target):
    return _split_target(target)[0]


def _clean(pattern):
    """Strip the Markdown decoration people paste around a rule."""
    p = pattern.strip().strip("`").strip()
    if p.startswith("re:"):
        return p
    p = p.replace("`", "").replace("\\", "").strip("<>")
    for mark in ("**", "__"):
        if p.startswith(mark) and p.endswith(mark) and len(p) > 4:
            p = p[2:-2]
    return p.strip()


class _Rule:
    """One compiled scope pattern. deny=True resolves every ambiguity towards blocking."""

    def __init__(self, pattern, deny):
        self.raw = pattern
        self.port, self.base, self.warning = None, "", None
        p = _clean(pattern)

        def bad(why):
            return ScopeError(f"cannot enforce {'out-of-scope' if deny else 'in-scope'} "
                              f"rule {pattern!r}: {why}")

        if p.startswith("re:"):
            try:
                rx = re.compile(p[3:], re.I)
            except re.error as e:
                raise bad(f"invalid regex ({e})") from None
            self._test = lambda h: rx.search(h) is not None
            return
        if not p or re.search(r"[\s,;]", p):
            raise bad("use one host, URL, IP range or re: pattern per rule")
        nets = self._networks(p)
        if nets:
            self._test = lambda h: (lambda ip: ip is not None and any(ip in n for n in nets))(_ip(h))
            return

        is_url = "://" in p
        try:
            u = urlparse(p if is_url else "//" + p)
            host, self.port = _ascii_host(u.hostname or ""), u.port
        except ValueError as e:
            raise bad(str(e)) from None
        has_path = u.path.strip("/*") or u.query or u.fragment
        ip = _ip(host)
        if ip:
            host = str(ip)
        elif not _HOST.fullmatch(host):
            raise bad("not a valid host name")
        elif re.fullmatch(r"[\d.]+", host):
            raise bad("not a valid IP address")

        if has_path:
            if not deny:
                raise bad("scope is enforced per host, so a path would authorize the whole host; "
                          "list the host itself if that is intended")
            if not is_url and _mentions_host(u.path.strip("/").split("/")[0]):
                raise bad("looks like two hosts joined by '/'; use one rule per host")
            self.warning = (f"out-of-scope rule {pattern!r} names a path, but scope is enforced per "
                            f"host: ALL of {host} is treated as out of scope")
        if deny:
            self.port = None

        if ip:
            self._test = lambda h: h == host
            return
        if host.startswith("*.") and "*" not in host[2:]:
            self.base = host[2:]
            self._test = lambda h: h.endswith("." + self.base)
        elif "*" in host:
            fixed = host.rsplit("*", 1)[1].partition(".")[2]
            if not deny and "." not in fixed:
                raise bad("a wildcard cannot replace the registered domain")
            self.base = fixed
            rx = re.compile(fnmatch.translate(host))
            # deny also covers names below the glob
            self._test = lambda h: any(rx.match(h.split(".", i)[-1])
                                       for i in range(h.count(".") + 1 if deny else 1))
        else:
            self.base = host
            exact = (is_url or self.port) if not deny else has_path
            self._test = (lambda h: h == host) if exact else \
                         (lambda h: h == host or h.endswith("." + host))

    @staticmethod
    def _networks(p):
        m = _RANGE.fullmatch(p)
        try:
            if m:
                pre, lo, pre2, hi = m.groups()
                return list(ipaddress.summarize_address_range(
                    ipaddress.ip_address(pre + lo), ipaddress.ip_address((pre2 or pre) + hi)))
            return [ipaddress.ip_network(p, strict=False)]
        except ValueError:
            if m or re.fullmatch(r"[\d.]+/\d+", p):
                raise ScopeError(f"cannot enforce scope rule {p!r}: invalid IP range") from None
            return None

    def matches(self, host, port=None):
        return self._test(host) and (self.port is None or self.port == port)


class Scope:
    def __init__(self, in_scope, out_of_scope=None, seeds=None, name="engagement"):
        self.in_scope = [p for p in (in_scope or []) if p.strip()]
        self.out_of_scope = [p for p in (out_of_scope or []) if p.strip()]
        self._in = [_Rule(p, deny=False) for p in self.in_scope]
        self._out = [_Rule(p, deny=True) for p in self.out_of_scope]
        for r in self._out:
            if r.warning:
                print(f"scope: WARNING {r.warning}", file=sys.stderr)
        self.seeds = seeds or []
        self.name = name

    @classmethod
    def load(cls, path):
        import json
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        for key in ("in_scope", "out_of_scope", "seeds"):
            if not isinstance(d.get(key, []), list):
                raise ScopeError(f"{path}: {key!r} must be a list")
        return cls(d.get("in_scope", []), d.get("out_of_scope", []),
                   d.get("seeds", []), d.get("name", "engagement"))

    def in_scope_host(self, target):
        return self.reject_reason(target) is None

    def reject_reason(self, target):
        """Return None if in scope, else a human reason (for logging)."""
        host, port = _split_target(target)
        if not host:
            return "could not parse host"
        if any(r.matches(host, port) for r in self._out):
            return f"{host} matches an out-of-scope rule"        # deny wins
        if any(r.matches(host, port) for r in self._in):
            return None
        if any(r.port and r.matches(host, r.port) for r in self._in):
            return f"{host} is in scope only on a specific port"
        return f"{host} matches no in-scope rule (default deny)"

    def allowed_seeds(self, log=print):
        """Seeds that may be contacted. Every active recon step starts from this list."""
        ok = []
        for s in self.seeds:
            why = self.reject_reason(s)
            if why:
                log(f"scope: seed {s} skipped ({why})")
            else:
                ok.append(s)
        return ok

    def enum_domains(self, seeds_only=False):
        """Domains to enumerate subdomains of. Derived from the in-scope rules, never by
        guessing the registrable domain (the last two labels of shop.example.co.uk are co.uk)."""
        hosts = {_host_of(s) for s in self.allowed_seeds(log=lambda *_: None)}
        out = set()
        for h in hosts:
            bases = [r.base for r in self._in if r.base and r._test(h)]
            out.add(min(bases, key=len) if bases else h)
        if not seeds_only:
            out |= {r.base for r in self._in}
        out = {d for d in out if "." in d and not _ip(d)}
        return sorted(d for d in out if not any(d.endswith("." + o) for o in out))


def _selftest():
    s = Scope(in_scope=["example.com", "*.test.example.com", "10.0.0.0/8",
                        "re:^lab[0-9]+\\.acme\\.io$"],
              out_of_scope=["admin.example.com", "internal.example.com"])
    ok = lambda t: s.in_scope_host(t)
    assert ok("https://example.com/login")           # apex
    assert ok("http://api.example.com/x")            # subdomain of bare domain
    assert ok("https://a.test.example.com")          # wildcard
    assert ok("https://10.1.2.3:8080/")              # CIDR
    assert ok("https://lab42.acme.io")               # regex
    assert not ok("https://admin.example.com")       # out-of-scope (deny wins)
    assert not ok("https://internal.example.com/x")  # out-of-scope
    assert ok("https://test.example.com")            # in scope via bare example.com rule
    assert not ok("https://evil.com")                # default deny
    assert not ok("https://notexample.com")          # suffix-confusion guard
    assert not ok("https://example.com.evil.com")    # suffix-confusion guard
    assert not ok("https://11.0.0.1")                # outside CIDR
    assert s.reject_reason("https://evil.com")
    assert s.reject_reason("https://example.com") is None
    # wildcard depth: *.test.example.com needs a label deeper than test.example.com
    s2 = Scope(in_scope=["*.test.example.com"])
    assert s2.in_scope_host("a.test.example.com")
    assert not s2.in_scope_host("test.example.com")
    print("scope.py self-test: PASS")


_FILE_EXT = {"js", "txt", "html", "htm", "php", "json", "xml", "css", "asp", "aspx", "jsp", "pdf"}
_HOSTISH = re.compile(r"(?:https?://)?(?:\*\.)?(?:[\w*-]+\.)+[^\W\d_][\w-]+|\d+(?:\.\d+){3}|"
                      r"[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*", re.I)
_OUT_WORDS = r"out[ -]of[ -]scope|not in scope|off[ -]limits|fora d[eo] escopo"
_OUT_HEADING = re.compile(_OUT_WORDS + r"|exclusions?|excluded|exclus[õo]es|exclu[íi]dos?|prohibited|forbidden|"
                          r"do not test|n[ãa]o testar|^oos(?: assets| targets)?$", re.I)
_IN_HEADING = re.compile(r"in[ -]scope|(?:em|dentro d[eo]|no) escopo", re.I)
# A line that is only a section title, though not written as a Markdown heading ("**Out of scope:**")
_BARE_TITLE = re.compile(r"(?:" + _OUT_WORDS + r"|oos|exclusions?|" + _IN_HEADING.pattern
                         + r")(?: (?:assets|targets|hosts|domains))?", re.I)
_INLINE_OUT = re.compile(r"(?:" + _OUT_WORDS + r"|oos|exclusions?)\W*:\W*(.+)", re.I)
_EXCEPT = re.compile(r"\b(?:except|excluding|excludes?|but not|not|without|exceto|menos|n[ãa]o|sem)\b", re.I)


def _mentions_host(text):
    for m in _HOSTISH.findall(text):
        name = m.split("://")[-1]
        if "://" in m or name.count(".") != 1 or name.rsplit(".", 1)[-1].lower() not in _FILE_EXT:
            return True
    return False


def _rules_from_line(text):
    """Patterns listed at the start of a scope.md bullet: 'a.com, b.com — note' -> [a.com, b.com].

    Returns [] for prose naming no host ('Rate limiting', template placeholders). Raises
    ScopeError if the line names a host in a position that cannot be read unambiguously."""
    text = re.sub(r"^\[[ xX]\]\s+", "", text.strip())                    # task-list checkbox
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)                  # [host](link) -> host
    words = text.split()
    rules, i, more = [], 0, True
    while i < len(words):
        w = words[i]
        if w.lower() in (",", ";", "/", "|", "&", "+", "and", "e", "or", "ou"):
            more, i = True, i + 1
            continue
        if not more:
            break
        if _clean(w).startswith("re:"):
            rules.append(_clean(w))
            more, i = False, i + 1
            continue
        parts = [x for x in re.split(r"[,;]", w) if x.strip("`*_")]
        cleaned = [_clean(x).rstrip(".:") for x in parts]
        if not cleaned or not all(_mentions_host(x) or _RANGE.fullmatch(x) or _ip(x) or x == "localhost"
                                  or re.fullmatch(r"[\w-]+:\d+", x) for x in cleaned) \
                or w.startswith("("):
            break
        rules += cleaned
        more, i = w.endswith((",", ";")), i + 1
    rest = " ".join(words[i:])
    if not rules:
        if words and re.fullmatch(r"[\w-]+", _clean(words[0])) and (
                len(words) == 1 or re.match(r"[-–—:(#]", words[1])) and not _mentions_host(text):
            return [_clean(words[0])]                                   # bare internal host name
        if re.fullmatch(r"[`*]*[\w-]+[`*]*(?:\s*[,;]\s*[`*]*[\w-]+[`*]*)+", text):
            return [_clean(x) for x in re.split(r"[,;]", text)]         # "wiki, jira"
        if _mentions_host(text):
            raise ScopeError("names a host but does not start with it")
        return []
    is_note = re.match(r"[-–—:(#|]|//", rest)
    if rest and not is_note and _mentions_host(rest):
        raise ScopeError("names several hosts in free text")
    return rules


def _scope_from_md(path):
    """Build a Scope from a scaffolded scope.md (the `hunt` template).

    Collects list items under an '## In scope' / '## Out of scope' heading. Each item starts
    with one or more patterns; anything after ' — ' is a note. Lines without a host (bug
    classes, placeholders) are not host rules. A line that names a host but cannot be read
    raises ScopeError, as does any non-list line naming a host under 'Out of scope'.
    """
    in_scope, out_scope, section = [], [], None
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            s = line.strip().lstrip("> ")
            title = s.strip("*_: ")
            if s.startswith("#") or _BARE_TITLE.fullmatch(title):
                hashes = len(s) - len(s.lstrip("#"))
                title = title.strip("#*_: ")
                if _OUT_HEADING.search(title):
                    section = "out"
                elif _IN_HEADING.search(title):
                    section = "in"
                elif hashes <= 2:
                    section = None     # a peer-level section (## Focus areas, etc.)
                # deeper sub-headings (### Web, #### APIs) keep the current section
                continue
            bullet = re.match(r"(?:[-*+]|\d+[.)])\s+(.*)", s)
            text = bullet.group(1) if bullet else s.strip("|").strip()
            inline = _INLINE_OUT.fullmatch(text.strip("*_ "))
            if inline:                 # "Out of scope: admin.example.com", wherever it appears
                text = inline.group(1)
            deny = section == "out" or bool(inline)
            if not s or not (section or inline) or not (bullet or deny):
                continue               # prose never authorizes anything
            try:
                rules = _rules_from_line(text)
                for r in rules:
                    _Rule(r, deny=deny)
                note = text.partition(rules[-1])[2] if rules and not deny else ""
                if re.search(_OUT_WORDS, note, re.I) or (_EXCEPT.search(note) and _mentions_host(note)):
                    raise ScopeError("lists an exclusion inside an in-scope item; move it to '## Out of scope'")
            except ScopeError as e:
                raise ScopeError(f"{path}:{n}: {e}\n    {s}\n  Write one host per list item, e.g. "
                                 f"'- admin.example.com — note'.") from None
            (out_scope if deny else in_scope).extend(rules)
    return Scope(in_scope=in_scope, out_of_scope=out_scope, name=path)


def _main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        prog="scope.py",
        description="Deterministic in-scope check (deny wins, default deny).")
    ap.add_argument("targets", nargs="*", help="hosts/URLs to check")
    ap.add_argument("--md", help="path to a scaffolded scope.md")
    ap.add_argument("--scope-file", help="path to an engagement scope.json")
    ap.add_argument("--in-scope", action="append", default=[], metavar="PATTERN",
                    help="in-scope pattern (repeatable)")
    ap.add_argument("--out-of-scope", action="append", default=[], metavar="PATTERN",
                    help="out-of-scope pattern (repeatable)")
    ap.add_argument("--selftest", action="store_true", help="run the built-in self-test")
    args = ap.parse_args(argv)

    if args.selftest:
        _selftest()
        return 0

    if not (args.md or args.scope_file or args.in_scope or args.out_of_scope):
        ap.error("provide --md, --scope-file, or --in-scope/--out-of-scope patterns")
    try:
        if args.md:
            scope = _scope_from_md(args.md)
        elif args.scope_file:
            scope = Scope.load(args.scope_file)
        else:
            scope = Scope(in_scope=args.in_scope, out_of_scope=args.out_of_scope)
    except ScopeError as e:
        print(f"SCOPE ERROR  {e}", file=sys.stderr)
        return 2

    if not args.targets:
        ap.error("no targets given")

    worst = 0
    for t in args.targets:
        reason = scope.reject_reason(t)
        if reason is None:
            print(f"IN-SCOPE   {t}")
        else:
            print(f"OUT-OF-SCOPE  {t}  ({reason})")
            worst = 1
    return worst


if __name__ == "__main__":
    sys.exit(_main())
