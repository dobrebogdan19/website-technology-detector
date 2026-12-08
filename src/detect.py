# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure Wappalyzer-style detection engine (no network). Fingerprint format: enthec/webappanalyzer.

Pattern syntax: regex, then optional tags version:..., confidence:... separated by a backslash and a semicolon. Supported: headers, cookies, meta, html, scriptSrc, scripts,
url, text, js, dom (the last two need a rendered page), implies, excludes, requires, requiresCategory.
Not supported (skipped): dns, css, xhr, certIssuer, probe, robots.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

MAX_TEXT = 2_000_000


@dataclass
class Pattern:
    regex: re.Pattern | None      # None => "exists" check
    version: str = ""
    confidence: int = 100
    raw: str = ""


def _to_python_regex(src: str) -> str:
    src = re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", src)
    src = src.replace("[^]", r"[\s\S]")
    return src


def parse_pattern(raw) -> Pattern | None:
    """Parse one fingerprint pattern string (with \\;version: and \\;confidence: tags). None if regex is invalid."""
    raw = "" if raw is None else str(raw)
    parts = raw.split("\\;")
    body, version, confidence = parts[0], "", 100
    for tag in parts[1:]:
        k, _, v = tag.partition(":")
        if k == "version":
            version = v
        elif k == "confidence":
            try:
                confidence = max(0, min(100, int(v)))
            except ValueError:
                pass
    if body == "":
        return Pattern(None, version, confidence, raw)
    try:
        return Pattern(re.compile(_to_python_regex(body), re.I), version, confidence, raw)
    except (re.error, RecursionError, OverflowError):
        return None


def resolve_version(template: str, m: re.Match) -> str:
    """Expand `\\1`, and the ternary `\\1?a:b`, using the groups of the match."""
    if not template:
        return ""

    def group(i: int) -> str:
        try:
            return m.group(i) or ""
        except IndexError:
            return ""

    t = re.sub(r"\\(\d)\?([^:]*):(.*)", lambda x: x.group(2) if group(int(x.group(1))) else x.group(3), template)
    t = re.sub(r"\\(\d)", lambda x: group(int(x.group(1))), t)
    return t.strip()[:50]


def _as_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _pats(v) -> list[Pattern]:
    return [p for p in (parse_pattern(x) for x in _as_list(v)) if p]


def _keyed(v) -> dict[str, list[Pattern]]:
    return {str(k).lower(): _pats(x) for k, x in (v or {}).items()} if isinstance(v, dict) else {}


def _tagged(v) -> list[tuple[str, int]]:
    """implies/excludes/requires: 'Name\\;confidence:50' -> (Name, 50)."""
    out = []
    for x in _as_list(v):
        p = str(x).split("\\;")
        conf = 100
        for tag in p[1:]:
            if tag.startswith("confidence:"):
                try:
                    conf = int(tag[11:])
                except ValueError:
                    pass
        out.append((p[0], conf))
    return out


@dataclass
class Tech:
    name: str
    cats: list[int]
    website: str | None
    cpe: str | None
    saas: bool | None
    oss: bool | None
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    meta: dict = field(default_factory=dict)
    js: dict = field(default_factory=dict)
    dom: list = field(default_factory=list)     # [(selector, kind, attr, [Pattern])]
    html: list = field(default_factory=list)
    script_src: list = field(default_factory=list)
    scripts: list = field(default_factory=list)
    url: list = field(default_factory=list)
    text: list = field(default_factory=list)
    implies: list = field(default_factory=list)
    excludes: list = field(default_factory=list)
    requires: list = field(default_factory=list)
    requires_category: list = field(default_factory=list)

    @property
    def needs_render(self) -> bool:
        return bool(self.js or self.dom)


def _parse_dom(v) -> list:
    out = []
    if isinstance(v, (str, list)):
        return [(s, "exists", None, []) for s in _as_list(v)]
    for sel, spec in (v or {}).items():
        spec = spec or {}
        if "exists" in spec:
            out.append((sel, "exists", None, []))
        if "text" in spec:
            out.append((sel, "text", None, _pats(spec["text"])))
        for attr, pat in (spec.get("properties") or {}).items():
            out.append((sel, "property", attr, _pats(pat)))
        for attr, pat in (spec.get("attributes") or {}).items():
            out.append((sel, "attr", attr, _pats(pat)))
    return out


def compile_db(raw: dict) -> dict[str, Tech]:
    """Compile the raw technologies JSON once."""
    db: dict[str, Tech] = {}
    for name, d in raw.items():
        db[name] = Tech(
            name=name, cats=[int(c) for c in d.get("cats") or []], website=d.get("website"), cpe=d.get("cpe"),
            saas=d.get("saas"), oss=d.get("oss"),
            headers=_keyed(d.get("headers")), cookies=_keyed(d.get("cookies")), meta=_keyed(d.get("meta")),
            js={k: _pats(x) for k, x in (d.get("js") or {}).items()}, dom=_parse_dom(d.get("dom")),
            html=_pats(d.get("html")), script_src=_pats(d.get("scriptSrc")), scripts=_pats(d.get("scripts")),
            url=_pats(d.get("url")), text=_pats(d.get("text")),
            implies=_tagged(d.get("implies")), excludes=[n for n, _ in _tagged(d.get("excludes"))],
            requires=[n for n, _ in _tagged(d.get("requires"))],
            requires_category=[int(c) for c in _as_list(d.get("requiresCategory"))])
    return db


@dataclass
class Page:
    """What we know about one page. Cookie VALUES are used for matching only and never output."""
    url: str
    html: str = ""
    headers: dict = field(default_factory=dict)      # lower-case name -> value
    cookies: dict = field(default_factory=dict)      # lower-case name -> value
    meta: dict = field(default_factory=dict)         # lower-case name -> content
    script_src: list = field(default_factory=list)
    scripts: list = field(default_factory=list)      # inline script bodies
    text: str = ""
    js: dict | None = None                           # dotted path -> stringified value (rendered only)
    dom: dict | None = None                          # (selector, kind, attr) -> value (rendered only)


@dataclass
class Hit:
    confidence: int = 0
    version: str = ""
    evidence: list = field(default_factory=list)

    def add(self, pat: Pattern, m: re.Match | None, where: str) -> None:
        self.confidence = min(100, self.confidence + pat.confidence)
        v = resolve_version(pat.version, m) if m else ""
        if v and (not self.version or len(v) > len(self.version)):
            self.version = v
        if len(self.evidence) < 5:
            self.evidence.append(where)


def _search(pats: list[Pattern], value: str, hit: Hit, where: str) -> None:
    for p in pats:
        if p.regex is None:
            hit.add(p, None, where)
            continue
        m = p.regex.search(value)
        if m:
            hit.add(p, m, where)


def _match_tech(t: Tech, page: Page) -> Hit | None:
    hit = Hit()
    html = page.html[:MAX_TEXT]
    for key, pats in t.headers.items():
        if key in page.headers:
            _search(pats, page.headers[key], hit, f"headers:{key}")
    for key, pats in t.cookies.items():
        if key in page.cookies:
            _search(pats, page.cookies[key], hit, f"cookies:{key}")
    for key, pats in t.meta.items():
        if key in page.meta:
            _search(pats, page.meta[key], hit, f"meta:{key}")
    if t.html:
        _search(t.html, html, hit, "html")
    if t.url:
        _search(t.url, page.url, hit, "url")
    if t.text:
        _search(t.text, page.text[:MAX_TEXT], hit, "text")
    for p in t.script_src:
        for s in page.script_src:
            m = p.regex.search(s) if p.regex else True
            if m:
                hit.add(p, m if p.regex else None, "scriptSrc")
                break
    for p in t.scripts:
        for s in page.scripts:
            m = p.regex.search(s[:200_000]) if p.regex else True
            if m:
                hit.add(p, m if p.regex else None, "scripts")
                break
    if page.js is not None:
        for path, pats in t.js.items():
            if path in page.js:
                _search(pats, page.js[path], hit, f"js:{path}")
    if page.dom is not None:
        for sel, kind, attr, pats in t.dom:
            key = (sel, kind, attr)
            if key in page.dom:
                if kind == "exists" or not pats:
                    hit.confidence = min(100, hit.confidence + 100)
                    hit.evidence.append(f"dom:{sel}")
                else:
                    _search(pats, str(page.dom[key]), hit, f"dom:{sel}")
    return hit if hit.confidence > 0 else None


def detect(page: Page, db: dict[str, Tech], categories: dict, budget_s: float = 60.0,
           info: dict | None = None) -> list[dict]:
    """-> list of detected technologies (all confidences), implies/excludes/requires resolved.
    The budget is CPU time of this thread, not wall time: on Apify (1/4 CPU, several sites in parallel) a 10 s wall
    budget silently stopped the alphabetical scan half-way (Shopify, Vercel, WordPress missing; 2026-12-08).
    If the budget is still exceeded, `info["truncated"]` is set so the caller can say the result is partial."""
    deadline = time.thread_time() + budget_s
    found: dict[str, Hit] = {}
    for name, t in db.items():
        if time.thread_time() > deadline:
            if info is not None:
                info["truncated"] = True
            break
        h = _match_tech(t, page)
        if h:
            found[name] = h
    # requires / requiresCategory: only valid if a required tech/category is also detected
    for _ in range(3):
        drop = []
        for name in found:
            t = db[name]
            if t.requires and not any(r in found for r in t.requires):
                drop.append(name)
            elif t.requires_category and not any(c in db[n].cats for n in found if n != name
                                                 for c in t.requires_category):
                drop.append(name)
        if not drop:
            break
        for n in drop:
            found.pop(n, None)
    # implies (transitively)
    queue = list(found)
    while queue:
        src = queue.pop()
        for tgt, conf in db[src].implies:
            if tgt not in db:
                continue
            c = min(conf, found[src].confidence)
            if tgt in found:
                found[tgt].confidence = min(100, max(found[tgt].confidence, c))
            else:
                found[tgt] = Hit(c, "", [f"implied by {src}"])
                queue.append(tgt)
    # excludes
    for name in list(found):
        for ex in db[name].excludes if name in found else []:
            if ex in found and ex != name:
                found.pop(ex, None)
    out = []
    for name, h in sorted(found.items()):
        t = db[name]
        cat_names = [categories[str(c)]["name"] for c in t.cats if str(c) in categories]
        out.append({"name": name, "slug": re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"),
                    "version": h.version or None, "confidence": h.confidence, "categories": cat_names,
                    "website": t.website, "cpe": t.cpe, "saas": t.saas, "oss": t.oss,
                    "evidence": h.evidence, "_cats": t.cats})
    return out


_SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
_SRC_RE = re.compile(r"""\bsrc\s*=\s*["']?([^"'\s>]+)""", re.I)
_META_RE = re.compile(r"<meta\b[^>]*>", re.I)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_TAG_RE = re.compile(r"<(script|style|noscript)\b.*?</\1\s*>|<[^>]+>", re.I | re.S)


def build_page(url: str, html: str, headers: dict, set_cookies: list[str]) -> Page:
    """Extract headers, cookies, meta tags, script src/bodies and visible text from a raw HTTP response."""
    html = html[:MAX_TEXT]
    srcs, inline = [], []
    for attrs, body in _SCRIPT_RE.findall(html):
        m = _SRC_RE.search(attrs)
        if m:
            srcs.append(m.group(1))
        elif body.strip():
            inline.append(body)
    for m in re.finditer(r"<script\b[^>]*\bsrc\s*=\s*[\"']?([^\"'\s>]+)", html, re.I):
        if m.group(1) not in srcs:
            srcs.append(m.group(1))
    meta = {}
    for tag in _META_RE.findall(html):
        a = {k.lower(): (v1 or v2 or v3) for k, v1, v2, v3 in _ATTR_RE.findall(tag)}
        key = (a.get("name") or a.get("property") or "").lower()
        if key and "content" in a:
            meta.setdefault(key, a["content"])
    cookies = {}
    for sc in set_cookies:
        name, _, rest = sc.partition("=")
        cookies[name.strip().lower()] = rest.split(";", 1)[0]
    text = re.sub(r"\s+", " ", _TAG_RE.sub(" ", html))
    return Page(url=url, html=html, headers={k.lower(): v for k, v in headers.items()}, cookies=cookies,
                meta=meta, script_src=srcs, scripts=inline, text=text)


BLOCK_MARKERS = ("just a moment...", "cf-chl-", "attention required! | cloudflare", "enable javascript and cookies",
                 "captcha-delivery.com", "_incapsula_resource", "px-captcha", "access denied",
                 "/_fs-ch-")          # Fastly bot challenge (seen on drupal.org, 2026-12-07)


def looks_blocked(status: int, html: str) -> bool:
    if status in (401, 403, 429, 451):
        return True
    low = html[:20000].lower()
    return len(html) < 20000 and any(m in low for m in BLOCK_MARKERS)
