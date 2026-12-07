# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture golden snapshots of well-known sites (run by the `golden-capture` workflow, which has internet access).

Saves per site: final URL, status, response headers, cookie NAMES (values dropped) and the HTML structure with the
visible text removed (tags, attributes, scripts and meta kept: that is what fingerprints match). robots.txt is
respected; one request per site.

    python tests/golden/capture.py            # from the Actor directory
"""
import json
import pathlib
import re
import sys
from urllib.parse import urljoin

import httpx

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from src.aplib.robots import Robots  # noqa: E402

UA = "Mozilla/5.0 (compatible; apify-machine-golden/1.0; +https://apify.com/dobrr19/website-technology-detector)"
SITES = json.loads((pathlib.Path(__file__).parent / "sites.json").read_text())
OUT = pathlib.Path(__file__).parent / "snapshots"
_TEXT = re.compile(r">([^<]+)<")
_BLOCK = re.compile(r"(<(script|style)\b[^>]*>)(.*?)(</\2\s*>)", re.I | re.S)


def strip_text(html: str) -> str:
    """Remove visible text nodes but keep script/style bodies (fingerprints match code, not prose)."""
    keep: list[str] = []

    def stash(m):
        keep.append(m.group(0))
        return f"<!--KEEP{len(keep) - 1}-->"
    html = _BLOCK.sub(stash, html)
    html = _TEXT.sub(lambda m: "><" if m.group(1).strip() else m.group(0), html)
    return re.sub(r"<!--KEEP(\d+)-->", lambda m: keep[int(m.group(1))], html)


def main() -> int:
    OUT.mkdir(exist_ok=True)
    with httpx.Client(headers={"User-Agent": UA}, follow_redirects=True, timeout=30) as c:
        for site in SITES:
            url = site["url"]
            try:
                rb = c.get(urljoin(url, "/robots.txt"))
                robots = Robots.parse(rb.text if rb.status_code == 200 else "")
                if not robots.allowed(UA, url):
                    print(f"[capture] {url}: disallowed by robots.txt, skipped")
                    continue
                r = c.get(url)
            except httpx.HTTPError as e:
                print(f"[capture] {url}: {type(e).__name__}")
                continue
            snap = {"url": url, "finalUrl": str(r.url), "status": r.status_code,
                    "headers": {k: v for k, v in r.headers.items() if k.lower() != "set-cookie"},
                    "setCookies": [h.split("=", 1)[0] + "=" for h in r.headers.get_list("set-cookie")],
                    "html": strip_text(r.text)[:400_000]}
            (OUT / f"{site['name']}.json").write_text(json.dumps(snap, indent=1, ensure_ascii=False))
            print(f"[capture] {url}: {r.status_code}, {len(snap['html'])} chars")
    return 0


if __name__ == "__main__":
    sys.exit(main())
