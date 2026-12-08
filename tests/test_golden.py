# SPDX-License-Identifier: GPL-3.0-or-later
"""Quality tests on real data (D30): known sites must give the known technologies, with the real pinned fingerprints."""
import json
import pathlib

import pytest

from src import detect, fingerprints

GOLDEN = pathlib.Path(__file__).parent / "golden"
SITES = json.loads((GOLDEN / "sites.json").read_text())


@pytest.fixture(scope="module")
def db():
    raw, cats = fingerprints.load(fingerprints.ensure_dir())
    return detect.compile_db(raw), cats


def run(site, db):
    s = json.loads((GOLDEN / "snapshots" / f"{site['name']}.json").read_text())
    page = detect.build_page(s["finalUrl"], s["html"], s["headers"], s["setCookies"])
    return s, {r["name"] for r in detect.detect(page, db[0], db[1])}


@pytest.mark.parametrize("site", SITES, ids=[s["name"] for s in SITES])
def test_known_sites_give_known_technologies(site, db):
    snap, found = run(site, db)
    assert detect.looks_blocked(snap["status"], snap["html"]) == bool(site.get("blocked"))
    assert set(site["expect"]) <= found, f"missing: {set(site['expect']) - found}"
    assert not (set(site["absent"]) & found), f"false positives: {set(site['absent']) & found}"


def test_every_snapshot_has_an_expectation():
    names = {p.stem for p in (GOLDEN / "snapshots").glob("*.json")}
    assert names == {s["name"] for s in SITES}


def test_results_have_categories_and_confidence(db):
    s = json.loads((GOLDEN / "snapshots" / "wordpress-org.json").read_text())
    res = detect.detect(detect.build_page(s["finalUrl"], s["html"], s["headers"], s["setCookies"]), db[0], db[1])
    wp = next(r for r in res if r["name"] == "WordPress")
    assert wp["categories"] and 0 < wp["confidence"] <= 100


def test_shopify_storefront_without_cdn_shopify_com(db):
    """Stores that serve assets from their own domain (/cdn/shop/) over plain HTTP: colourpop.com, kyliecosmetics.com."""
    html = ('<html><head><link rel="stylesheet" href="//colourpop.com/cdn/shop/t/12/assets/theme.css">'
            '<script>window.Shopify = window.Shopify || {}; Shopify.shop = "colourpop.myshopify.com";</script>'
            '</head><body>Lipstick</body></html>')
    page = detect.build_page("https://colourpop.com/", html, {"server": "cloudflare"}, [])
    assert "Shopify" in {r["name"] for r in detect.detect(page, db[0], db[1])}
    only_headers = detect.build_page("https://x.example/", "<html></html>", {"powered-by": "Shopify"}, [])
    assert "Shopify" in {r["name"] for r in detect.detect(only_headers, db[0], db[1])}


def test_nextjs_does_not_imply_webpack(db):
    s = json.loads((GOLDEN / "snapshots" / "nextjs-org.json").read_text())
    page = detect.build_page(s["finalUrl"], s["html"], s["headers"], s["setCookies"])
    assert "Webpack" not in {r["name"] for r in detect.detect(page, db[0], db[1])}
