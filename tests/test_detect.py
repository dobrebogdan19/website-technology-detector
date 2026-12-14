# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests: fingerprint parsing, matching on small fixtures, implies/excludes, categories, blocked pages."""
from src import detect
from src.main import format_result, normalize_url

CATS = {"1": {"name": "CMS", "priority": 1}, "6": {"name": "Ecommerce", "priority": 1},
        "12": {"name": "JavaScript frameworks", "priority": 1}, "10": {"name": "Analytics", "priority": 1},
        "22": {"name": "Web servers", "priority": 1}, "27": {"name": "Programming languages", "priority": 1},
        "18": {"name": "Web frameworks", "priority": 1}}

RAW = {
    "WordPress": {"cats": [1], "website": "https://wordpress.org", "cpe": "cpe:2.3:a:wordpress:wordpress:*",
                  "oss": True, "implies": ["PHP", "MySQL"],
                  "meta": {"generator": "^WordPress(?: ([\\d.]+))?\\;version:\\1"},
                  "scriptSrc": "/wp-(?:content|includes)/", "html": "<link[^>]+wp-content\\;confidence:50"},
    "PHP": {"cats": [27], "website": "https://php.net", "headers": {"X-Powered-By": "^PHP(?:/([\\d.]+))?\\;version:\\1"}},
    "MySQL": {"cats": [34], "website": "https://mysql.com"},
    "Shopify": {"cats": [6], "website": "https://shopify.com", "saas": True,
                "headers": {"X-ShopId": ""}, "cookies": {"_shopify_s": ""},
                "scriptSrc": "cdn\\.shopify\\.com"},
    "Next.js": {"cats": [18, 12], "website": "https://nextjs.org", "implies": "React\\;confidence:50",
                "headers": {"x-powered-by": "^Next\\.js ?([\\d.]+)?\\;version:\\1"},
                "html": "<script id=\"__NEXT_DATA__\" type=\"application/json\">", "excludes": "Nuxt.js"},
    "React": {"cats": [12], "website": "https://react.dev"},
    "Nuxt.js": {"cats": [12], "website": "https://nuxt.com"},
    "Google Analytics": {"cats": [10], "website": "https://analytics.google.com",
                         "scriptSrc": "google-analytics\\.com/(?:ga|analytics)\\.js|googletagmanager\\.com/gtag/js\\?id=(UA-[\\d-]+|G-[A-Z\\d]+)\\;version:\\1"},
    "Nginx": {"cats": [22], "website": "https://nginx.org", "headers": {"Server": "nginx(?:/([\\d.]+))?\\;version:\\1"}},
    "WooCommerce": {"cats": [6], "website": "https://woocommerce.com", "requires": "WordPress",
                    "html": "woocommerce"},
    "Broken": {"cats": [1], "website": "https://x.y", "html": "(unclosed"},
}
DB = detect.compile_db(RAW)


def run(html="", headers=None, cookies=None, url="https://example.com/"):
    page = detect.build_page(url, html, headers or {}, cookies or [])
    return {t["name"]: t for t in detect.detect(page, DB, CATS)}


def test_parse_pattern_tags():
    p = detect.parse_pattern("^nginx(?:/([\\d.]+))?\\;version:\\1\\;confidence:60")
    assert p.confidence == 60 and p.version == "\\1"
    m = p.regex.search("nginx/1.25.3")
    assert detect.resolve_version(p.version, m) == "1.25.3"


def test_empty_pattern_is_exists_and_bad_regex_skipped():
    assert detect.parse_pattern("").regex is None
    assert detect.parse_pattern("(unclosed") is None


def test_version_ternary_and_js_named_group():
    m = detect.parse_pattern("v(\\d+)").regex.search("v3")
    assert detect.resolve_version("\\1?new:old", m) == "new"
    assert detect.parse_pattern("(?<x>a)b").regex.search("ab")


def test_wordpress_meta_version_and_implies():
    r = run('<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>')
    assert r["WordPress"]["version"] == "6.4.2" and r["WordPress"]["confidence"] == 100
    assert r["PHP"]["evidence"] == ["implied by WordPress"] and r["MySQL"]["confidence"] == 100
    assert r["WordPress"]["categories"] == ["CMS"]


def test_confidence_tag_sums_to_threshold():
    r = run('<link rel="stylesheet" href="/wp-content/a.css">')
    assert r["WordPress"]["confidence"] == 50
    r = run('<link href="/wp-content/a.css"><script src="/wp-includes/x.js"></script>')
    assert r["WordPress"]["confidence"] == 100


def test_shopify_header_cookie_and_script():
    r = run("", headers={"X-ShopId": "123"})
    assert "Shopify" in r
    r = run("", cookies=["_shopify_s=abc; Path=/; HttpOnly"])
    assert "Shopify" in r
    r = run('<script src="https://cdn.shopify.com/s/x.js"></script>')
    assert r["Shopify"]["saas"] is True and r["Shopify"]["categories"] == ["Ecommerce"]


def test_nextjs_implies_react_with_lower_confidence_and_excludes():
    r = run('<script id="__NEXT_DATA__" type="application/json">{}</script>', headers={"X-Powered-By": "Next.js 14.1"})
    assert r["Next.js"]["version"] == "14.1"
    assert r["React"]["confidence"] == 50
    assert sorted(r["Next.js"]["categories"]) == ["JavaScript frameworks", "Web frameworks"]


def test_excludes_removes_other_tech():
    raw = {"A": {"cats": [1], "html": "aaa", "excludes": "B"}, "B": {"cats": [1], "html": "bbb"}}
    page = detect.build_page("https://x.com", "aaa bbb", {}, [])
    names = {t["name"] for t in detect.detect(page, detect.compile_db(raw), CATS)}
    assert names == {"A"}


def test_google_analytics_script_version_and_nginx_header():
    r = run('<script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123"></script>',
            headers={"Server": "nginx/1.25.3"})
    assert r["Google Analytics"]["version"] == "G-ABC123"
    assert r["Nginx"]["version"] == "1.25.3"


def test_requires():
    assert "WooCommerce" not in run("<div class='woocommerce'>")
    r = run('<meta name="generator" content="WordPress 6"><div class="woocommerce">')
    assert "WooCommerce" in r


def test_js_and_dom_only_with_rendered_page():
    raw = {"Lib": {"cats": [12], "js": {"Lib.version": "^([\\d.]+)$\\;version:\\1"}, "dom": ".lib-root"}}
    db = detect.compile_db(raw)
    page = detect.build_page("https://x.com", "<html></html>", {}, [])
    assert detect.detect(page, db, CATS) == []
    page.js, page.dom = {"Lib.version": "2.1.0"}, {(".lib-root", "exists", None): ""}
    t = detect.detect(page, db, CATS)[0]
    assert t["version"] == "2.1.0" and t["confidence"] == 100


def test_build_page_extracts_signals_without_cookie_values_in_output():
    page = detect.build_page("https://x.com", '<meta property="og:site_name" content="X"><script>var a=1</script>'
                             '<script src="/a.js"></script>', {"Server": "nginx"}, ["sid=secret; Path=/"])
    assert page.meta["og:site_name"] == "X" and page.script_src == ["/a.js"] and page.scripts == ["var a=1"]
    assert page.cookies == {"sid": "secret"}
    out = format_result("x.com", "https://x.com", 200, [], 50, False, False)
    assert "secret" not in str(out)


def test_blocked_detection():
    assert detect.looks_blocked(403, "")
    assert detect.looks_blocked(200, "<title>Just a moment...</title>")
    assert not detect.looks_blocked(200, "<html>" + "x" * 30000 + "</html>")


def test_format_result_filters_confidence_and_groups_categories():
    r = run('<link href="/wp-content/a.css">')
    res = format_result("example.com", "https://example.com/", 200, list(r.values()), 50, False, False)
    assert res["technologyCount"] == 3 and res["technologies"][0]["evidence"] is None
    assert res["categories"]["CMS"] == ["WordPress"] and res["domain"] == "example.com"
    res = format_result("example.com", "https://example.com/", 200, list(r.values()), 50, True, False)
    assert [t for t in res["technologies"] if t["name"] == "WordPress"][0]["evidence"] == ["html"]


def test_error_item_shape_and_url_normalization():
    res = format_result("bad", None, 403, [], 50, False, False, "blocked", "403")
    assert res["status"] == "blocked" and res["technologies"] == [] and res["errorMessage"] == "403"
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("ftp://x") is None and normalize_url("") is None


def test_detect_budget_is_cpu_time_and_reports_truncation():
    """A wall-clock budget silently cut the alphabetical scan on Apify (2026-12-08); now it is CPU time + a flag."""
    import time as _t
    from src import detect as d
    db = d.compile_db({"Alpha": {"headers": {"x-a": ""}}, "Zeta": {"headers": {"x-z": ""}}})
    page = d.build_page("https://x.example/", "<html></html>", {"x-a": "1", "x-z": "1"}, [])
    _t.sleep(0.05)                                         # waiting (no CPU) must not eat the budget
    info = {}
    assert {r["name"] for r in d.detect(page, db, {}, 5.0, info)} == {"Alpha", "Zeta"} and not info
    info = {}
    d.detect(page, db, {}, -1.0, info)
    assert info.get("truncated") is True


def test_non_web_addresses_are_rejected_not_rewritten():
    """D42 red team (rt-mailto-input): mailto:info@example.com became https://mailto:info@example.com and example.com
    was analyzed and charged."""
    for raw in ("mailto:info@example.com", "tel:+40123", "javascript:alert(1)", "data:text/html,x", "ftp://x"):
        assert normalize_url(raw) is None, raw
    assert normalize_url("localhost:8080") == "https://localhost:8080"
    assert normalize_url("example.com:8443/x") == "https://example.com:8443/x"
