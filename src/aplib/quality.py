# SPDX-License-Identifier: GPL-3.0-or-later
"""No silent failures (D40): every result carries its own quality verdict, and the run's final status says the truth.

Every dataset item gets two fields:
    quality         "ok" | "warning" | "failed"
    qualityReasons  list of short, human-readable reasons (empty when ok)

    from .aplib import RunQuality, assess

    rq = RunQuality(unit="pages")
    item.update(assess(item, required=["title", "price"], text_field="text", min_chars=50, extra=[...]))
    rq.add(item)                      # counts ok / warning / failed
    await charger.push(item)          # Charger never charges `failed` items
    await rq.finish(charger)          # status message with the counts; Actor.fail() when nothing usable came out

Rules:
- `failed` = the item is empty or unusable (no text, all required fields missing, an error). Never charged.
- `warning` = usable but incomplete or doubtful (some required fields missing, short text, low confidence,
  partial table). Charged, but visible: the run's status message lists how many and why.
- A run with any `failed` or `warning` item never ends with a clean "Done" message, and a run where nothing is
  usable ends with Actor.fail().
- Monitoring (D40): at the end of a run, when the env var QUALITY_REPORT_URL is set (only on our deployed Actors),
  `report_quality` sends ANONYMOUS COUNTS: the Actor name, the run ID, how many results were ok / warning / failed
  and generic reason kinds with every number, quoted text, bracketed text, URL, path and field name removed. Never
  inputs, results or any user data. A failed report is ignored.
"""
from __future__ import annotations

from collections import Counter

OK, WARNING, FAILED = "ok", "warning", "failed"
_RANK = {OK: 0, WARNING: 1, FAILED: 2}


def worst(*statuses: str) -> str:
    return max((s for s in statuses if s in _RANK), key=_RANK.__getitem__, default=OK)


def is_empty(v) -> bool:
    return v is None or (isinstance(v, (str, list, dict, tuple, set)) and len(v.strip() if isinstance(v, str) else v) == 0)


def count_chars(text: str | None) -> int:
    """Characters that carry content (whitespace not counted)."""
    return sum(1 for c in (text or "") if not c.isspace())


def assess(item: dict, *, required: list[str] | tuple[str, ...] = (), text_field: str | None = None,
           min_chars: int | None = None, extra: list[tuple[str, str]] | None = None) -> dict:
    """Quality verdict for one item (pure) -> {"quality": ..., "qualityReasons": [...]}.

    required: fields that must not be empty. All empty -> failed; some empty -> warning.
    text_field/min_chars: the main text; 0 characters -> failed, fewer than min_chars -> warning.
    extra: Actor-specific findings as (status, reason), e.g. ("warning", "table 1: header row is empty").
    """
    status, reasons = OK, []
    if required:
        missing = [f for f in required if is_empty(item.get(f))]
        if missing and len(missing) == len(required):
            status, reasons = FAILED, reasons + [f"all required fields are empty: {', '.join(missing)}"]
        elif missing:
            status, reasons = worst(status, WARNING), reasons + [f"empty fields: {', '.join(missing)}"]
    if text_field is not None:
        n = count_chars(item.get(text_field))
        if n == 0:
            status, reasons = FAILED, reasons + [f"no {text_field} found"]
        elif min_chars and n < min_chars:
            status, reasons = worst(status, WARNING), reasons + [f"only {n} characters of {text_field} "
                                                                  f"(expected at least {min_chars})"]
    for st, reason in extra or []:
        status = worst(status, st)
        reasons.append(reason)
    return {"quality": status, "qualityReasons": reasons}


class RunQuality:
    """Counts item verdicts and writes an honest final status."""

    def __init__(self, unit: str = "results"):
        self.unit = unit
        self.counts: Counter = Counter()
        self.reasons: Counter = Counter()

    def add(self, item: dict) -> None:
        q = item.get("quality") or OK
        self.counts[q] += 1
        for r in item.get("qualityReasons") or []:
            self.reasons[_reason_kind(r)] += 1    # kinds, not raw text (raw text may hold user data)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def clean(self) -> bool:
        return self.counts[WARNING] == 0 and self.counts[FAILED] == 0

    def message(self, extra: str = "") -> str:
        """Final status message (pure)."""
        n, w, f = self.total, self.counts[WARNING], self.counts[FAILED]
        tail = f" {extra}" if extra else ""
        if n == 0:
            return f"No {self.unit} produced.{tail}"
        if self.clean:
            return f"Done: {n} {self.unit}, all passed the quality checks.{tail}"
        top = "; ".join(f"{k} ({v})" for k, v in self.reasons.most_common(3))
        return (f"Done with problems: {n} {self.unit} - {self.counts[OK]} ok, {w} with warnings, {f} failed "
                f"(failed ones are not charged). Main reasons: {top}. See the quality and qualityReasons "
                f"fields.{tail}")

    def usable(self) -> int:
        return self.counts[OK] + self.counts[WARNING]

    async def finish(self, charger=None, extra: str = "") -> None:
        """Status message + Actor.fail() when nothing usable came out (unless the spending limit stopped us)."""
        from apify import Actor  # noqa: PLC0415 - keeps the pure parts importable without the SDK
        msg = self.message(extra)
        await report_quality(dict(self.counts), dict(self.reasons))
        stopped = getattr(charger, "stopped_reason", None) == "event_charge_limit_reached"
        if self.usable() == 0 and not stopped:
            await Actor.fail(status_message=msg)
            return
        await Actor.set_status_message(msg)
        try:
            await Actor.set_value("QUALITY_SUMMARY", {"counts": dict(self.counts), "reasons": dict(self.reasons),
                                                      "message": msg})
        except Exception:  # noqa: BLE001 - the summary record is a convenience
            pass


def _reason_kind(reason: str) -> str:
    """Group reasons: numbers, quoted, bracketed and `code` parts, URLs, paths and host names dropped (pure).
    'only 12 characters' -> 'only N characters'; 'redirected to another site (example.net)' -> 'redirected to
    another site (…)'. The result carries no user data, so it can be reported (see report_quality)."""
    import re  # noqa: PLC0415
    r = re.sub(r"['\"“„`].*?['\"”`]", "…", reason)
    r = re.sub(r"\(.*?\)|\[.*?\]|\{.*?\}", "(…)", r)
    r = re.sub(r"\S*(://|/|@|\.[a-z]{2,})\S*", "…", r)
    r = re.sub(r"\d+(\.\d+)?", "N", r)
    return r.split(":")[0][:80].strip()


def report_payload(actor: str, run_id: str | None, counts: dict, reasons: dict) -> dict:
    """Pure: the anonymous report (numbers + reason kinds only)."""
    kinds: Counter = Counter()
    for r, n in (reasons or {}).items():
        kinds[_reason_kind(r)] += int(n)
    return {"actor": actor, "runId": run_id, "ok": int(counts.get(OK, 0)), "warning": int(counts.get(WARNING, 0)),
            "failed": int(counts.get(FAILED, 0)), "reasons": dict(kinds.most_common(10))}


async def report_quality(counts: dict, reasons: dict | None = None) -> None:
    """Send the anonymous counts to QUALITY_REPORT_URL (set only on our deployed Actors). Never raises."""
    import os  # noqa: PLC0415
    url = os.environ.get("QUALITY_REPORT_URL")
    actor = os.environ.get("QUALITY_REPORT_ACTOR") or ""
    if not url or not url.startswith("https://") or not actor:
        return
    try:
        import httpx  # noqa: PLC0415
        payload = report_payload(actor, os.environ.get("ACTOR_RUN_ID") or os.environ.get("APIFY_ACTOR_RUN_ID"),
                                 counts, reasons or {})
        async with httpx.AsyncClient(timeout=5) as c:
            await c.post(url, json=payload)
    except Exception:  # noqa: BLE001 - monitoring must never break a run
        pass
