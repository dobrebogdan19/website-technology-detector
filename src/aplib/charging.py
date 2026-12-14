# SPDX-License-Identifier: GPL-3.0-or-later
"""Pay-per-event helper. Every result is pushed with `charged_event_name`; the run stops cleanly when the
user's spending limit is reached (`event_charge_limit_reached`) or when `max_items` is reached.
Items marked `quality: "failed"` (aplib.quality: empty or unusable) are stored but never charged (D40)."""
from __future__ import annotations

from apify import Actor

from .log import get_logger

log = get_logger("aplib.charging")


class Charger:
    """charger = Charger("result", max_items=100)
    if not await charger.push(items): break      # False => stop the run (limit reached)"""

    def __init__(self, event: str = "result", max_items: int | None = None):
        self.event = event
        self.max_items = max_items
        self.pushed = 0
        self.free = 0                     # items stored without a charge (quality "failed")
        self.stopped_reason: str | None = None

    @property
    def done(self) -> bool:
        return self.stopped_reason is not None

    async def push(self, items: dict | list[dict]) -> bool:
        if self.done:
            return False
        batch = items if isinstance(items, list) else [items]
        if self.max_items is not None:
            batch = batch[: max(0, self.max_items - self.pushed)]
        if not batch:
            self.stopped_reason = "max_items"
            return False
        free = [it for it in batch if isinstance(it, dict) and it.get("quality") == "failed"]
        if free:                                     # empty / unusable results: stored, never charged (D40)
            await Actor.push_data(free)
            self.pushed += len(free)
            self.free += len(free)
            batch = [it for it in batch if not (isinstance(it, dict) and it.get("quality") == "failed")]
            if not batch:
                if self.max_items is not None and self.pushed >= self.max_items:
                    self.stopped_reason = "max_items"
                    return False
                return True
        # how many items the SDK will actually store (at the spending limit it stores only what can be charged,
        # and lets one item through when the budget can't cover any) - `charged_count` can be 0 even then
        try:
            stored = Actor.get_charging_manager().compute_push_data_limit(len(batch), self.event,
                                                                          is_default_dataset=True)
        except Exception:  # noqa: BLE001 - older SDKs: assume the whole batch
            stored = len(batch)
        result = await Actor.push_data(batch, charged_event_name=self.event)
        self.pushed += max(0, min(len(batch), stored))
        if result.event_charge_limit_reached:
            self.stopped_reason = "event_charge_limit_reached"
            log.info(f"stop reason=event_charge_limit_reached pushed={self.pushed}")
            return False
        if self.max_items is not None and self.pushed >= self.max_items:
            self.stopped_reason = "max_items"
            return False
        return True

    async def charge(self, event: str, count: int = 1) -> bool:
        """Charge an extra pay-per-event event (deploy.json `pricing.extraEvents`, D34), e.g. a premium step.
        False => the user's spending limit is reached: stop the run cleanly."""
        if self.done:
            return False
        result = await Actor.charge(event_name=event, count=count)
        if getattr(result, "event_charge_limit_reached", False):
            self.stopped_reason = "event_charge_limit_reached"
            log.info(f"stop reason=event_charge_limit_reached event={event}")
            return False
        return True
