# SPDX-License-Identifier: GPL-3.0-or-later
"""Polite async HTTP client: retries with exponential backoff, Retry-After, per-host rate limit,
robots.txt check, JSON helpers. Prefer JSON endpoints and plain HTTP over a browser."""
from __future__ import annotations

import asyncio
import random
import time
from urllib.parse import urlparse

import httpx

from .log import get_logger, redact
from .robots import Robots

RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}
DEFAULT_UA = "Mozilla/5.0 (compatible; ApifyActor/1.0; +https://apify.com)"
log = get_logger("aplib.http")


class FetchError(RuntimeError):
    def __init__(self, url: str, status: int | None, msg: str = ""):
        super().__init__(f"{status or 'ERR'} {url} {msg}".strip())
        self.url, self.status = url, status


class Fetcher:
    """async with Fetcher(rate_per_sec=2) as f: html = await f.text(url); data = await f.json(url)"""

    def __init__(self, rate_per_sec: float = 2.0, max_retries: int = 4, timeout: float = 30.0,
                 respect_robots: bool = True, headers: dict | None = None, proxy: str | None = None):
        self.min_interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self.max_retries = max_retries
        self.respect_robots = respect_robots
        self._last: dict[str, float] = {}
        self._robots: dict[str, Robots | None] = {}
        self._lock = asyncio.Lock()
        self.client = httpx.AsyncClient(
            timeout=timeout, follow_redirects=True, proxy=proxy,
            headers={"User-Agent": DEFAULT_UA, "Accept-Language": "en-US,en;q=0.9", **(headers or {})})
        self.requests = 0

    async def __aenter__(self) -> "Fetcher":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.client.aclose()

    async def _wait_turn(self, host: str) -> None:
        async with self._lock:
            wait = self._last.get(host, 0) + self.min_interval - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last[host] = time.monotonic()

    async def allowed(self, url: str) -> bool:
        """robots.txt check (cached per host). Unreachable robots.txt => allowed (standard behaviour)."""
        if not self.respect_robots:
            return True
        p = urlparse(url)
        base = f"{p.scheme}://{p.netloc}"
        if base not in self._robots:
            rp: Robots | None
            try:
                r = await self.client.get(base + "/robots.txt")
                if r.status_code in (401, 403):
                    rp = Robots([], disallow_all=True)      # RFC 9309: robots.txt refused => nothing allowed
                elif r.status_code >= 400:
                    rp = None
                else:
                    rp = Robots.parse(r.text)               # RFC 9309: wildcards + longest match
            except httpx.HTTPError:
                rp = None
            self._robots[base] = rp
        rp = self._robots[base]
        return True if rp is None else rp.allowed(self.client.headers["User-Agent"], url)

    async def get(self, url: str, **kw) -> httpx.Response:
        if not await self.allowed(url):
            raise FetchError(url, None, "disallowed by robots.txt")
        host = urlparse(url).netloc
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            await self._wait_turn(host)
            try:
                self.requests += 1
                r = await self.client.get(url, **kw)
                if r.status_code not in RETRY_STATUS:
                    if r.status_code >= 400:
                        raise FetchError(url, r.status_code)
                    return r
                delay = _retry_after(r) or _backoff(attempt)
                log.warning(f"retry status={r.status_code} attempt={attempt + 1} url={redact(url)} sleep={delay:.1f}")
            except httpx.HTTPError as e:
                last_exc = e
                delay = _backoff(attempt)
                log.warning(f"retry error={type(e).__name__} attempt={attempt + 1} url={redact(url)} sleep={delay:.1f}")
            if attempt < self.max_retries:
                await asyncio.sleep(delay)
        raise FetchError(url, None, f"gave up after {self.max_retries + 1} attempts ({last_exc or 'retryable status'})")

    async def text(self, url: str, **kw) -> str:
        return (await self.get(url, **kw)).text

    async def json(self, url: str, **kw):
        r = await self.get(url, headers={"Accept": "application/json", **kw.pop("headers", {})}, **kw)
        return r.json()


def _backoff(attempt: int) -> float:
    return min(60.0, (2 ** attempt) + random.uniform(0, 1))


def _retry_after(r: httpx.Response) -> float | None:
    v = r.headers.get("Retry-After")
    try:
        return min(120.0, float(v)) if v else None
    except ValueError:
        return None
