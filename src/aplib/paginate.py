# SPDX-License-Identifier: GPL-3.0-or-later
"""Pagination helper: yields pages until the fetcher returns nothing, `next` is None or limits are hit."""
from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

PageFn = Callable[[Any], Awaitable[tuple[list[dict], Any]]]


async def paginate(fetch_page: PageFn, start: Any, max_pages: int = 1000) -> AsyncIterator[list[dict]]:
    """`fetch_page(cursor) -> (items, next_cursor)`; cursor can be a page number, offset or next URL.

        async for items in paginate(fetch, 1):
            ...
    """
    cursor, pages = start, 0
    seen = set()
    while cursor is not None and pages < max_pages:
        key = repr(cursor)
        if key in seen:                      # protects against sites that loop back to page 1
            break
        seen.add(key)
        items, cursor = await fetch_page(cursor)
        pages += 1
        if not items:
            break
        yield items
