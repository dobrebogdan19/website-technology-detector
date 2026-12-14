# SPDX-License-Identifier: GPL-3.0-or-later
"""Website Technology Detector: visits each site the user lists ONCE and matches Wappalyzer-style fingerprints.
HTTP first (aplib.Fetcher, robots.txt respected); Playwright only when renderJavaScript=true (js/dom fingerprints).

No silent failures (D40): every result has `quality` (ok / warning / failed) and `qualityReasons`. Blocked sites,
errors and sites where nothing at all was detected are `failed` and not charged; redirects to another site,
non-HTML answers, JavaScript-only pages read without rendering, failed rendering and partial checks are warnings."""
from __future__ import annotations

import asyncio
import datetime as dt
import re
from urllib.parse import urlparse

from apify import Actor

from . import detect, fingerprints
from .aplib import FAILED, Charger, Fetcher, FetchError, RunQuality, assess, get_logger

log = get_logger("actor")
EVENT = "site-analyzed"
BLOCKED_STATUS = {401, 403, 429, 451}


SCHEME_ONLY = re.compile(r"^[a-z][a-z0-9+.-]*:(?!\d)", re.I)   # `scheme:x`, but not `host:8080`


def normalize_url(raw: str) -> str | None:
    raw = (raw or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        if SCHEME_ONLY.match(raw):         # mailto:, tel:, javascript:, data: … — not a website (red team D42)
            return None
        raw = "https://" + raw
    p = urlparse(raw)
    return raw if p.scheme in ("http", "https") and p.hostname else None


def _host(url: str | None) -> str:
    h = (urlparse(url or "").hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def other_site(input_url: str, final_url: str | None) -> bool:
    """Pure: the request ended on another site (not just www./https/path changes or a subdomain of the same one)."""
    a, b = _host(normalize_url(input_url)), _host(final_url)
    if not a or not b or a == b:
        return False
    return not (a.endswith("." + b) or b.endswith("." + a))


_NOT_TEXT = re.compile(r"<(script|style|noscript|template|svg)\b.*?</\1\s*>|<!--.*?-->", re.I | re.S)
_TAGS = re.compile(r"<[^>]+>")


def visible_text_len(html: str) -> int:
    """Pure: characters of readable text in the HTML (scripts, styles, comments and tags removed)."""
    return len(re.sub(r"\s+", "", _TAGS.sub(" ", _NOT_TEXT.sub(" ", html[:1_000_000]))))


def looks_js_only(page: detect.Page) -> bool:
    """Pure: an app shell - almost no text in the HTML, the page is built by scripts in the browser."""
    return visible_text_len(page.html) < 150 and bool(page.script_src or page.scripts)


def page_notes(input_url: str, final_url: str, html: str, content_type: str, page: detect.Page, render: bool,
               rendered: bool) -> list[tuple[str, str]]:
    """Pure: warnings about a page that was fetched but may not show the site's real technologies."""
    notes = []
    if other_site(input_url, final_url):
        notes.append(("warning", f"redirected to another site ({_host(final_url)}); technologies are that site's"))
    if content_type and "html" not in content_type.lower():
        notes.append(("warning", f"the URL did not return a web page ({content_type.split(';')[0].strip()})"))
    elif len(html.strip()) < 512:
        notes.append(("warning", f"very small page ({len(html.strip())} bytes): placeholder or empty response"))
    if render and not rendered:
        notes.append(("warning", "JavaScript rendering failed; js/dom fingerprints were not checked"))
    elif not render and html and looks_js_only(page):
        notes.append(("warning", "page is built by JavaScript (almost no text in the HTML); run with "
                                 "renderJavaScript for a fuller result"))
    return notes


def result_quality(res: dict, raw_count: int | None = None, notes: list[tuple[str, str]] | None = None) -> dict:
    """Pure: quality verdict for one site."""
    extra = list(notes or [])
    if res["status"] != "ok":
        extra.append((FAILED, f"{res['status']}: {res.get('errorMessage') or 'no answer'}"))
    elif res["technologyCount"] == 0:
        if raw_count:
            extra.append(("warning", f"all {raw_count} detections were below minConfidence"))
        else:
            extra.append((FAILED, "no technology detected (empty, placeholder or unusual response)"))
    if res["status"] == "ok" and res.get("errorMessage"):
        extra.append(("warning", res["errorMessage"]))
    return assess(res, extra=extra)


def format_result(input_url: str, final_url: str | None, status_code: int | None, techs: list[dict],
                  min_conf: int, evidence: bool, rendered: bool, status: str = "ok",
                  error: str | None = None, notes: list[tuple[str, str]] | None = None) -> dict:
    kept = [t for t in techs if t["confidence"] >= min_conf]
    cats: dict[str, list[str]] = {}
    out_techs = []
    for t in kept:
        for c in t["categories"]:
            cats.setdefault(c, []).append(t["name"])
        out_techs.append({k: (t[k] if k != "evidence" or evidence else None)
                          for k in ("name", "slug", "version", "confidence", "categories", "website", "cpe",
                                    "saas", "oss", "evidence")})
    res = {"inputUrl": input_url, "finalUrl": final_url,
           "domain": urlparse(final_url or input_url if "://" in input_url else "https://" + input_url).hostname,
           "statusCode": status_code, "technologies": out_techs, "categories": cats,
           "technologyCount": len(out_techs), "belowMinConfidence": len(techs) - len(kept),
           "renderedJavaScript": rendered, "status": status,
           "errorMessage": error, "scrapedAt": dt.datetime.now(dt.UTC).isoformat()}
    res.update(result_quality(res, len(techs), notes))
    return res


async def render_page(url: str, db: dict[str, detect.Tech], timeout_ms: int = 30000) -> detect.Page | None:
    """Open the page in Chromium and evaluate `js` globals and `dom` selectors. Returns a Page or None."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        log.warning("playwright_missing render=skipped")
        return None
    js_paths = sorted({p for t in db.values() for p in t.js})
    dom_specs = sorted({(s, k, a) for t in db.values() for (s, k, a, _) in t.dom})
    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        try:
            page = await browser.new_page()
            resp = await page.goto(url, wait_until="load", timeout=timeout_ms)
            await page.wait_for_timeout(1500)
            js = await page.evaluate("""(paths) => { const out = {};
                for (const p of paths) { try { let v = window; for (const k of p.split('.')) { v = v[k]; }
                  if (v !== undefined && v !== null) out[p] = typeof v === 'object' || typeof v === 'function'
                    ? '' : String(v); } catch (e) {} } return out; }""", js_paths)
            dom = await page.evaluate("""(specs) => { const out = [];
                for (const [sel, kind, attr] of specs) { try { const el = document.querySelector(sel);
                  if (!el) continue; let v = '';
                  if (kind === 'text') v = el.textContent; else if (kind === 'attr') v = el.getAttribute(attr);
                  else if (kind === 'property') v = el[attr];
                  if (v !== null && v !== undefined) out.push([sel, kind, attr, String(v)]); } catch (e) {} }
                return out; }""", [list(s) for s in dom_specs])
            html = await page.content()
            headers = dict(resp.headers) if resp else {}
            pg = detect.build_page(page.url, html, headers, [])
            pg.js = js
            pg.dom = {(s, k, a): v for s, k, a, v in dom}
            return pg
        finally:
            await browser.close()


async def analyze(f: Fetcher, raw: str, db, cats, min_conf: int, evidence: bool, render: bool,
                  retry_empty: bool = True) -> dict:
    url = normalize_url(raw)
    if not url:
        return format_result(raw, None, None, [], min_conf, evidence, False, "error", "Invalid URL or domain (only http/https websites can be analyzed)")
    try:
        r = await f.get(url)
    except FetchError as e:
        status = "blocked" if e.status in BLOCKED_STATUS else "error"
        return format_result(raw, None, e.status, [], min_conf, evidence, False, status, str(e)[:300])
    except Exception as e:  # noqa: BLE001 - one bad site must not stop the run
        return format_result(raw, None, None, [], min_conf, evidence, False, "error", f"{type(e).__name__}: {e}"[:300])
    final = str(r.url)
    ctype = r.headers.get("content-type", "")
    html = r.text if "html" in (ctype or "html").lower() else ""
    if detect.looks_blocked(r.status_code, html):
        return format_result(raw, final, r.status_code, [], min_conf, evidence, False, "blocked",
                             "Site returned an anti-bot challenge; not bypassed.")
    set_cookies = [c for resp in [*r.history, r] for c in resp.headers.get_list("set-cookie")]
    page = detect.build_page(final, html, dict(r.headers), set_cookies)
    rendered = False
    if render:
        try:
            rp = await render_page(final, db)
            if rp:
                # keep HTTP-only signals (headers, cookies) and add the rendered DOM/JS view
                rp.headers, rp.cookies = page.headers, page.cookies
                page, rendered = rp, True
        except Exception as e:  # noqa: BLE001
            log.warning(f"render_failed url={final} error={type(e).__name__}")
    notes = page_notes(raw, final, html, ctype, page, render, rendered)
    info: dict = {}
    techs = await asyncio.to_thread(detect.detect, page, db, cats, 60.0, info)
    if not techs and retry_empty:
        # A real site always sends some signal (server headers at least). Nothing at all = a transient edge or
        # placeholder response (colourpop.com gave 9, then 0, then 8 technologies on 2026-12-08): ask once more.
        log.info(f"empty_result url={final} bytes={len(html)} retry=1")
        await asyncio.sleep(3)
        return await analyze(f, raw, db, cats, min_conf, evidence, render, retry_empty=False)
    if info.get("truncated"):
        log.warning(f"detect_truncated url={final} bytes={len(html)}")
        return format_result(raw, final, r.status_code, techs, min_conf, evidence, rendered, "ok",
                             "Partial result: the page was too large to check every fingerprint in time.", notes)
    return format_result(raw, final, r.status_code, techs, min_conf, evidence, rendered, notes=notes)


def site_key(raw: str) -> str:
    """The same site written two ways (`apify.com`, `https://apify.com/`, `http://www.apify.com`) gives one key:
    no scheme, lowercase host without `www.`, no trailing slash; the query string stays (pure)."""
    u = raw.strip()
    p = urlparse(u if "://" in u else "https://" + u)
    host = (p.hostname or "").lower()
    host = host[4:] if host.startswith("www.") else host
    if not host:
        return u
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    return f"{host}{port}{p.path.rstrip('/')}" + (f"?{p.query}" if p.query else "")


def unique_sites(urls: list[str]) -> tuple[list[str], int]:
    """First spelling of each site kept, in order; returns (urls, number of duplicates skipped) (pure)."""
    seen: dict[str, str] = {}
    for u in urls:
        seen.setdefault(site_key(u), u.strip())
    return list(seen.values()), len(urls) - len(seen)


async def main() -> None:
    async with Actor:
        inp = await Actor.get_input() or {}
        urls = [u for u in (inp.get("urls") or []) if isinstance(u, str) and u.strip()]
        urls, dupes = unique_sites(urls)              # D40 red team: the same site twice was analysed + charged twice
        max_items = int(inp.get("maxItems") or 1000)
        min_conf = int(inp.get("minConfidence") if inp.get("minConfidence") is not None else 50)
        evidence, render = bool(inp.get("includeEvidence")), bool(inp.get("renderJavaScript"))
        if not urls:
            await Actor.fail(status_message="No URLs given: fill the `urls` input.")
            return
        urls = urls[:max_items]
        raw_db, raw_cats = await asyncio.to_thread(fingerprints.load)
        db = detect.compile_db(raw_db)
        log.info(f"fingerprints technologies={len(db)} sites={len(urls)} render={render}")
        charger = Charger(EVENT, max_items=max_items)
        rq = RunQuality(unit="sites")
        blocked = failed = 0
        sem = asyncio.Semaphore(1 if render else 5)
        async with Fetcher(rate_per_sec=2, max_retries=2, timeout=20) as f:
            async def one(u: str) -> dict:
                async with sem:
                    return await analyze(f, u, db, raw_cats, min_conf, evidence, render)

            for i in range(0, len(urls), 10):
                results = await asyncio.gather(*(one(u) for u in urls[i:i + 10]))
                blocked += sum(r["status"] == "blocked" for r in results)
                failed += sum(r["status"] == "error" for r in results)
                for r in results:
                    rq.add(r)
                    if r["quality"] != "ok":
                        log.info(f"site_quality url={r['inputUrl']} quality={r['quality']} "
                                 f"reasons={'; '.join(r['qualityReasons'])[:200]}")
                if not await charger.push(results):     # `failed` results (blocked, errors, empty) are free
                    break
        extra = f"Blocked: {blocked}, errors: {failed}." if blocked or failed else ""
        if dupes:
            extra = (extra + f" Skipped {dupes} duplicate URL(s) of the same site.").strip()
        log.info(f"finish counts={dict(rq.counts)} blocked={blocked} errors={failed} stop={charger.stopped_reason}")
        await rq.finish(charger, extra)
