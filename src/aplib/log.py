# SPDX-License-Identifier: GPL-3.0-or-later
"""Standard logging: one line per event, `key=value` pairs, same format in every Actor."""
from __future__ import annotations

import logging
import re

_FMT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"


_SECRET_PARAM = re.compile(r"([?&](?:token|access_token|api_?key|apikey|key|secret|password|pass|auth|signature|sig|"
                           r"x-amz-signature|x-amz-credential|x-amz-security-token)=)[^&#\s]*", re.I)
_USERINFO = re.compile(r"(https?://)[^/@\s:]+(:[^/@\s]*)?@", re.I)


def redact(text: str) -> str:
    """Hide credentials inside URLs (?token=..., user:pass@host) before logging or storing them."""
    return _USERINFO.sub(r"\1***@", _SECRET_PARAM.sub(r"\1***", str(text or "")))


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
