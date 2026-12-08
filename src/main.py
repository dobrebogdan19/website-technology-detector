# SPDX-License-Identifier: GPL-3.0-or-later
"""Website Technology Detector: visits each site the user lists ONCE and matches Wappalyzer-style fingerprints.
HTTP first (aplib.Fetcher, robots.txt respected); Playwright only when renderJavaScript=true (js/dom fingerprints)."""
from __future__ import annotations

import asyncio
import datetime as dt
from urllib.parse import urlparse

from apify import Actor

from . import detect, fingerprints
from .aplib import Charger, Fetcher, FetchError, get_logger

log = get_logger("actor")
EVENT = "site-analyzed"
BLOCKED_STATUS = {401, 403, 429, 451}


def normalize_url(raw: str) -> str | None:
    raw = (raw or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    return raw if p.scheme in ("http", "https") and p.hostname else None


def format_result(input_url: str, final_url: str | None, status_code: int | None, techs: list[dict],
                  min_conf: int, evidence: bool, rendered: bool, status: str = "ok",
                  error: str | None = None) -> dict:
    kept = [t for t in techs if t["confidence"] >= min_conf]
    cats: dict[str, list[str]] = {}
    out_techs = []
    for t in kept:
        for c in t["categories"]:
            cats.setdefault(c, []).append(t["name"])
        out_techs.append({k: (t[k] if k != "evidence" or evidence else None)
                          for k in ("name", "slug", "version", "confidence", "categories", "website", "cpe",
                                    "saas", "oss", "evidence")})
    return {"inputUrl": input_url, "finalUrl": final_url,
            "domain": urlparse(final_url or input_url if "://" in input_url else "https://" + input_url).hostname,
            "statusCode": status_code, "technologies": out_techs, "categories": cats,
            "technologyCount": len(out_techs), "renderedJavaScript": rendered, "status": status,
            "errorMessage": error, "scrapedAt": dt.datetime.now(dt.UTC).isoformat()}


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
        return format_result(raw, None, None, [], min_conf, evidence, False, "error", "Invalid URL or domain")
    try:
        r = await f.get(url)
    except FetchError as e:
        status = "blocked" if e.status in BLOCKED_STATUS else "error"
        return format_result(raw, None, e.status, [], min_conf, evidence, False, status, str(e)[:300])
    except Exception as e:  # noqa: BLE001 - one bad site must not stop the run
        return format_result(raw, None, None, [], min_conf, evidence, False, "error", f"{type(e).__name__}: {e}"[:300])
    final = str(r.url)
    html = r.text if "html" in r.headers.get("content-type", "html").lower() or not r.headers.get("content-type") else ""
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
                             "Partial result: the page was too large to check every fingerprint in time.")
    return format_result(raw, final, r.status_code, techs, min_conf, evidence, rendered)


async def main() -> None:
    async with Actor:
        inp = await Actor.get_input() or {}
        urls = [u for u in (inp.get("urls") or []) if isinstance(u, str) and u.strip()]
        urls = list(dict.fromkeys(u.strip() for u in urls))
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
        ok = blocked = failed = 0
        sem = asyncio.Semaphore(1 if render else 5)
        async with Fetcher(rate_per_sec=2, max_retries=2, timeout=20) as f:
            async def one(u: str) -> dict:
                async with sem:
                    return await analyze(f, u, db, raw_cats, min_conf, evidence, render)

            for i in range(0, len(urls), 10):
                results = await asyncio.gather(*(one(u) for u in urls[i:i + 10]))
                good = [r for r in results if r["status"] == "ok"]
                bad = [r for r in results if r["status"] != "ok"]
                blocked += sum(r["status"] == "blocked" for r in bad)
                failed += sum(r["status"] == "error" for r in bad)
                if bad:
                    await Actor.push_data(bad)            # failed sites are never charged
                ok_before = charger.pushed
                more = await charger.push(good) if good else True
                ok += charger.pushed - ok_before
                if not more:
                    break
        msg = f"Done: {ok} sites analyzed, {blocked} blocked, {failed} failed ({charger.stopped_reason or 'all sites'})."
        log.info(msg)
        if ok == 0 and charger.stopped_reason != "event_charge_limit_reached":
            await Actor.fail(status_message=f"No site could be analyzed. {blocked} blocked, {failed} failed.")
            return
        await Actor.set_status_message(msg)
