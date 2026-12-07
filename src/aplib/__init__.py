# SPDX-License-Identifier: GPL-3.0-or-later
"""aplib — biblioteca comună a Actorilor din acest repo (copiată în fiecare Actor cu scripts/vendor_lib.py).

    from .aplib import Fetcher, paginate, Charger, get_logger
"""
from .charging import Charger
from .http import Fetcher, FetchError
from .log import get_logger
from .paginate import paginate

__all__ = ["Charger", "Fetcher", "FetchError", "get_logger", "paginate"]
__version__ = "1.0.0"
