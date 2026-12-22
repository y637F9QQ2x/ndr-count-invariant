"""Exception types raised by the core, the cancellation poll, and the hard work caps.

The parsers never let a malformed input escape as a built-in exception: a bad
byte sequence always surfaces as :class:`ParseError` (or its subclass
:class:`LimitError`), never as ``IndexError``, ``struct.error``,
``RecursionError`` or ``MemoryError``.
"""

from __future__ import annotations

import time
from typing import Callable, Optional

__all__ = [
    "MAX_DEPTH", "MAX_FINDINGS", "MAX_INTERFACES", "MAX_PROCS", "MAX_PARAMS", "MAX_TYPES", "MAX_OUTPUT_BYTES",
    "MAX_SCAN_BYTES", "MAX_TOTAL_PROCS", "MAX_TOTAL_TYPES", "POLL_INTERVAL", "AnalysisCancelled", "LimitError",
    "ParseError", "cancel_poll",
]

#: Deepest the type-graph walker recurses before it raises :class:`LimitError` (format strings can form cycles).
MAX_DEPTH = 64
#: Most findings one report keeps; past this the count is reported as "at least N".
MAX_FINDINGS = 100000
#: Most interfaces, procedures, parameters and type records one analysis walks (bounds a crafted input).
MAX_INTERFACES = 4096
MAX_PROCS = 65536
MAX_PARAMS = 4096
MAX_TYPES = 1 << 20
#: Per-analysis budgets over ALL interfaces together (the per-interface caps above would otherwise multiply).
MAX_TOTAL_TYPES = 1 << 22
MAX_TOTAL_PROCS = 1 << 20
#: Hard cap on the characters a rendered report may hold.
MAX_OUTPUT_BYTES = 256 * 1024 * 1024
#: Most bytes of a data section scanned for the interface signature in one window pass.
MAX_SCAN_BYTES = 1 << 31
#: Seconds between two questions a time-based poll asks the cancel callback.
POLL_INTERVAL = 0.05


class ParseError(Exception):
    """Malformed, truncated or implausible input.

    ``offset`` is the position (in the parsed buffer or address space) the
    problem was detected at, if known.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        self.message = message
        self.offset = offset
        super().__init__(message if offset is None else f"{message} (at {offset:#x})")


class LimitError(ParseError):
    """A hard cap on a count, size or nesting depth was exceeded."""


class AnalysisCancelled(Exception):
    """Raised by a long-running analysis when the caller asked it to stop."""


def cancel_poll(should_cancel: Optional[Callable[[], bool]], message: str = "analysis cancelled",
                interval: float = POLL_INTERVAL) -> Optional[Callable[[], None]]:
    """A ``tick`` for a long walk: asks ``should_cancel`` at most every ``interval`` seconds.

    The tick raises :class:`AnalysisCancelled` once ``should_cancel`` says so;
    ``None`` when there is no callback to ask.
    """
    if should_cancel is None:
        return None
    due = time.monotonic() + interval

    def tick() -> None:
        nonlocal due
        now = time.monotonic()
        if now >= due:
            due = now + interval
            if should_cancel():
                raise AnalysisCancelled(message)

    return tick
