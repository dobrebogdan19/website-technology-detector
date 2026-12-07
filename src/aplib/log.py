# SPDX-License-Identifier: GPL-3.0-or-later
"""Standard logging: one line per event, `key=value` pairs, same format in every Actor."""
from __future__ import annotations

import logging

_FMT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"


def get_logger(name: str = "actor") -> logging.Logger:
    log = logging.getLogger(name)
    if not log.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter(_FMT, "%H:%M:%S"))
        log.addHandler(h)
        log.setLevel(logging.INFO)
        log.propagate = False
    return log


def kv(**fields) -> str:
    """kv(page=2, items=20) -> 'page=2 items=20' (stable, grep-friendly)."""
    return " ".join(f"{k}={v}" for k, v in fields.items())
