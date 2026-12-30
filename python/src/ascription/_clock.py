"""The one way a clock is read: once per call, whole seconds (rules V5 and C10)."""

from __future__ import annotations

import time
from collections.abc import Callable

MAX = 2**53 - 1

type Clock = Callable[[], int]


def system_clock() -> int:
    return int(time.time())


def read_clock(now: Clock) -> int | None:
    """The time, or None if the clock fails or its reading is not an `int` of at most 2^53 - 1."""
    try:
        reading: object = now()
        if isinstance(reading, int) and not isinstance(reading, bool) and abs(reading) <= MAX:
            return reading
    except Exception:
        pass
    return None
