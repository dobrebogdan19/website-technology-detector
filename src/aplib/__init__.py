# SPDX-License-Identifier: GPL-3.0-or-later
"""aplib — biblioteca comună a Actorilor din acest repo (copiată în fiecare Actor cu scripts/vendor_lib.py).

    from .aplib import Fetcher, paginate, Charger, get_logger, RunQuality, assess   # D40: no silent failures
"""
from .charging import Charger
from .http import Fetcher, FetchError
from .log import get_logger, redact
from .paginate import paginate
from .quality import FAILED, OK, WARNING, RunQuality, assess, count_chars, report_quality, worst

__all__ = ["Charger", "Fetcher", "FetchError", "get_logger", "redact", "paginate", "RunQuality", "assess", "count_chars",
           "worst", "report_quality", "OK", "WARNING", "FAILED"]
__version__ = "1.2.0"
