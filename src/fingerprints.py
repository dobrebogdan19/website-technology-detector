# SPDX-License-Identifier: GPL-3.0-or-later
"""Loads the enthec/webappanalyzer fingerprint files (pinned commit). The Docker build downloads them into
/usr/src/app/fingerprints; when that folder is missing (local tests) they are downloaded into a cache dir."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile

import httpx

COMMIT = "9948b9c03c5af51d77c5db040f0d9302e3288000"
BASE = f"https://raw.githubusercontent.com/enthec/webappanalyzer/{COMMIT}/src"
TECH_FILES = ["_"] + [chr(c) for c in range(ord("a"), ord("z") + 1)]
DEFAULT_DIR = pathlib.Path(os.environ.get("FINGERPRINTS_DIR", "/usr/src/app/fingerprints"))


def download(dest: pathlib.Path) -> None:
    (dest / "technologies").mkdir(parents=True, exist_ok=True)
    names = [f"technologies/{c}.json" for c in TECH_FILES] + ["categories.json", "groups.json"]
    with httpx.Client(timeout=60, follow_redirects=True) as c:
        for n in names:
            r = c.get(f"{BASE}/{n}")
            r.raise_for_status()
            (dest / n).write_bytes(r.content)


def ensure_dir() -> pathlib.Path:
    if (DEFAULT_DIR / "categories.json").exists():
        return DEFAULT_DIR
    cache = pathlib.Path(tempfile.gettempdir()) / f"webappanalyzer-{COMMIT[:8]}"
    if not (cache / "categories.json").exists() or not (cache / "technologies" / "z.json").exists():
        download(cache)
    return cache


# Patterns added on top of the pinned fingerprints, for gaps found by the quality tests (tests/golden, D30).
# Only what the HTTP-only mode (no rendered page) would otherwise miss on real, well-known sites.
SUPPLEMENT: dict[str, dict] = {
    # App-Router Next.js sites have no __NEXT_DATA__ (js, needs a browser); they send x-nextjs-* headers and load
    # /_next/static/ chunks (seen on nextjs.org, 2026-12-07).
    "Next.js": {"headers": {"x-nextjs-cache": "", "x-nextjs-prerender": "", "x-nextjs-stale-time": ""},
                "scriptSrc": ["/_next/static/"],
                # Next.js 16 builds with Turbopack, not Webpack: the pinned "implies Webpack" was a false positive
                # on nextjs.org (2026-12-08). Webpack is still detected from its own signals (webpackChunk, js).
                "-implies": ["Webpack"]},
    # Shopify serves theme assets from the store's own domain (/cdn/shop/, /cdn/shopifycloud/) since 2023, so the
    # pinned cdn.shopify.com patterns miss many stores over plain HTTP (colourpop.com, kyliecosmetics.com,
    # allbirds.com on Apify, 2026-12-08). These headers and inline scripts are sent by every Shopify storefront.
    "Shopify": {"headers": {"powered-by": "^Shopify$", "shopify-complexity-score": "", "x-sorting-hat-shopid": ""},
                "scriptSrc": ["/cdn/shop/", "/cdn/shopifycloud/"],
                "scripts": ["Shopify\\.shop\\s*=", "Shopify\\.routes\\s*="],
                "html": ["<link[^>]+href=\"[^\"]*/cdn/shop/"]},
}


def apply_supplement(techs: dict) -> dict:
    for name, extra in SUPPLEMENT.items():
        t = techs.get(name)
        if t is None:
            continue
        for key, val in extra.items():
            if key.startswith("-"):                    # "-implies": remove entries from the pinned list
                key = key[1:]
                cur = t.get(key)
                cur = [cur] if isinstance(cur, str) else list(cur or [])
                t[key] = [c for c in cur if c.split("\\;")[0] not in val]
                continue
            cur = t.get(key)
            if isinstance(val, dict):
                t[key] = {**(cur if isinstance(cur, dict) else {}), **val}
            else:
                t[key] = ([cur] if isinstance(cur, str) else list(cur or [])) + [v for v in val if v not in (cur or [])]
    return techs


def load(directory: pathlib.Path | None = None) -> tuple[dict, dict]:
    """-> (technologies {name: raw}, categories {id: {name, priority}})"""
    d = directory or ensure_dir()
    techs: dict = {}
    for p in sorted((d / "technologies").glob("*.json")):
        techs.update(json.loads(p.read_text(encoding="utf-8")))
    cats = json.loads((d / "categories.json").read_text(encoding="utf-8"))
    return apply_supplement(techs), cats


if __name__ == "__main__":      # used by the Dockerfile: python -m src.fingerprints /usr/src/app/fingerprints
    download(pathlib.Path(sys.argv[1]))
