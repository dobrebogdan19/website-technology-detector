# SPDX-License-Identifier: GPL-3.0-or-later
"""No silent failures (D40): a site result that is empty, blocked, redirected elsewhere, not HTML or read without
the JavaScript it needs must say so in `quality` / `qualityReasons`; empty and blocked results are not charged."""
from src import detect
from src.main import format_result, looks_js_only, other_site, page_notes

SPA = ('<!doctype html><html><head><title>App</title><script src="/static/js/main.4f2a.js"></script></head>'
       '<body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>')
ARTICLE = "<html><body>" + "<p>" + "Plain server-rendered text about our products and prices. " * 20 + "</p></body></html>"


def tech(name="Nginx", conf=100):
    return {"name": name, "slug": name.lower(), "version": None, "confidence": conf, "categories": ["Web servers"],
            "website": None, "cpe": None, "saas": None, "oss": None, "evidence": []}


def test_normal_result_is_ok():
    res = format_result("example.com", "https://example.com/", 200, [tech()], 50, False, False)
    assert res["quality"] == "ok" and res["qualityReasons"] == []


def test_nothing_detected_fails_and_is_not_charged():
    res = format_result("example.com", "https://example.com/", 200, [], 50, False, False)
    assert res["quality"] == "failed" and "no technology detected" in res["qualityReasons"][0]


def test_all_below_min_confidence_is_a_warning_not_a_failure():
    res = format_result("example.com", "https://example.com/", 200, [tech(conf=30)], 50, False, False)
    assert res["quality"] == "warning" and "below minConfidence" in res["qualityReasons"][0]


def test_blocked_and_error_fail():
    for st in ("blocked", "error"):
        res = format_result("x.com", None, 403, [], 50, False, False, st, "HTTP 403")
        assert res["quality"] == "failed" and res["qualityReasons"] == [f"{st}: HTTP 403"]


def test_partial_check_is_a_warning():
    res = format_result("x.com", "https://x.com/", 200, [tech()], 50, False, False, "ok", "Partial result: too large")
    assert res["quality"] == "warning"


def test_redirect_to_another_site():
    assert not other_site("example.com", "https://example.com/")
    assert not other_site("example.com", "https://shop.example.com/")
    assert other_site("old-brand.com", "https://new-brand.io/")
    assert other_site("parked-domain.com", "https://sedo.com/search?q=parked")


def test_www_is_the_same_site():
    assert not other_site("example.com", "https://www.example.com/en/")
    assert not other_site("www.example.com", "https://example.com/")


def test_js_only_page_is_flagged_without_rendering():
    spa = detect.build_page("https://app.example.com/", SPA, {"server": "nginx"}, [])
    art = detect.build_page("https://example.com/", ARTICLE, {"server": "nginx"}, [])
    assert looks_js_only(spa) and not looks_js_only(art)
    notes = page_notes("app.example.com", "https://app.example.com/", SPA, "text/html", spa, False, False)
    assert any("built by JavaScript" in r for _, r in notes)
    assert not any("built by JavaScript" in r for _, r in
                   page_notes("app.example.com", "https://app.example.com/", SPA, "text/html", spa, True, True))
    assert page_notes("example.com", "https://example.com/", ARTICLE, "text/html", art, False, False) == []


def test_failed_render_non_html_and_tiny_pages_are_flagged():
    art = detect.build_page("https://example.com/", ARTICLE, {}, [])
    assert any("rendering failed" in r for _, r in
               page_notes("example.com", "https://example.com/", ARTICLE, "text/html", art, True, False))
    pdf = detect.build_page("https://example.com/a.pdf", "", {}, [])
    assert any("did not return a web page (application/pdf)" in r for _, r in
               page_notes("example.com/a.pdf", "https://example.com/a.pdf", "", "application/pdf", pdf, False, False))
    tiny = detect.build_page("https://example.com/", "<html>ok</html>", {}, [])
    assert any("very small page" in r for _, r in
               page_notes("example.com", "https://example.com/", "<html>ok</html>", "text/html", tiny, False, False))


def test_min_confidence_filter_is_counted_not_flagged():   # red team rt-min-confidence-100 (gate, 2026-12-13)
    techs = [{"name": n, "slug": n.lower(), "version": None, "confidence": c, "categories": ["X"], "website": None,
              "cpe": None, "saas": None, "oss": None, "evidence": None} for n, c in (("A", 100), ("B", 40), ("C", 75))]
    res = format_result("example.com", "https://example.com/", 200, techs, 100, False, False)
    assert res["technologyCount"] == 1 and res["belowMinConfidence"] == 2 and res["quality"] == "ok"
    res = format_result("example.com", "https://example.com/", 200, techs[1:], 100, False, False)
    assert res["technologyCount"] == 0 and res["quality"] == "warning"           # everything hidden: flagged


def test_same_site_twice_is_analysed_once():               # red team rt-duplicate-same-site (gate, 2026-12-13)
    from src.main import site_key, unique_sites
    assert site_key("apify.com") == site_key("https://apify.com/") == site_key("http://www.Apify.com") == "apify.com"
    assert site_key("https://apify.com/store") != site_key("https://apify.com/")
    assert site_key("https://a.com/?x=1") != site_key("https://a.com/?x=2")
    urls, dupes = unique_sites(["apify.com", "https://apify.com/", "https://wordpress.org", "not a url"])
    assert urls == ["apify.com", "https://wordpress.org", "not a url"] and dupes == 1
