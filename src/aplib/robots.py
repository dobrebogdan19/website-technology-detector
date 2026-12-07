# SPDX-License-Identifier: GPL-3.0-or-later
"""robots.txt according to RFC 9309 (no dependencies; the same file is in actors/_lib/aplib/robots.py).

Why not urllib.robotparser: it ignores the `*` and `$` wildcards and applies the first matching rule instead of
the longest one, so rules like `Disallow: /companies?*` or `Disallow: /*?` were treated as allowing everything.

    rules = Robots.parse(text)
    rules.allowed("my-bot/1.0", "https://example.com/path?q=1")
"""
from __future__ import annotations

import re
from urllib.parse import urlparse


def _pattern(path: str) -> re.Pattern:
    anchored = path.endswith("$")
    body = path[:-1] if anchored else path
    rx = "".join(".*" if ch == "*" else re.escape(ch) for ch in body)
    return re.compile(rx + ("$" if anchored else ""))


class Robots:
    def __init__(self, groups: list[tuple[list[str], list[tuple[bool, str]]]], allow_all: bool = False,
                 disallow_all: bool = False):
        self.groups = groups
        self.allow_all = allow_all
        self.disallow_all = disallow_all

    @classmethod
    def parse(cls, text: str) -> "Robots":
        groups: list[tuple[list[str], list[tuple[bool, str]]]] = []
        agents: list[str] = []
        rules: list[tuple[bool, str]] = []
        in_rules = False
        for raw in (text or "").splitlines():
            line = raw.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            key, val = (x.strip() for x in line.split(":", 1))
            key = key.lower()
            if key == "user-agent":
                if in_rules:                         # a new group starts
                    groups.append((agents, rules))
                    agents, rules, in_rules = [], [], False
                agents.append(val.lower())
            elif key in ("allow", "disallow"):
                if not agents:
                    continue                         # rules before any user-agent are ignored
                in_rules = True
                if val:                              # an empty Disallow means "nothing disallowed"
                    rules.append((key == "allow", val))
        if agents:
            groups.append((agents, rules))
        return cls(groups)

    def _rules_for(self, user_agent: str) -> list[tuple[bool, str]] | None:
        token = user_agent.split("/", 1)[0].strip().lower()
        named = [r for ags, r in self.groups for a in ags if a != "*" and a and (token == a or token.startswith(a))]
        if named:
            return [x for r in named for x in r]
        star = [r for ags, r in self.groups if "*" in ags]
        return [x for r in star for x in r] if star else None

    def allowed(self, user_agent: str, url: str) -> bool:
        if self.disallow_all:
            return False
        if self.allow_all:
            return True
        p = urlparse(url)
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        if path == "/robots.txt":
            return True
        rules = self._rules_for(user_agent)
        if not rules:
            return True
        best_len, best_allow = -1, True
        for allow, pat in rules:
            if _pattern(pat).match(path):
                n = len(pat)
                if n > best_len or (n == best_len and allow):   # the longest rule wins; a tie goes to Allow
                    best_len, best_allow = n, allow
        return best_allow
