"""Exceptions, the cancellation poll and the limit constants."""

from __future__ import annotations

import pytest

from ndr_count_invariant.core import errors
from ndr_count_invariant.core.errors import AnalysisCancelled, LimitError, ParseError, cancel_poll


def test_parse_error_message_with_and_without_offset():
    assert str(ParseError("bad")) == "bad"
    exc = ParseError("bad", 0x10)
    assert exc.offset == 0x10 and "0x10" in str(exc)


def test_limit_error_is_a_parse_error():
    assert issubclass(LimitError, ParseError)
    assert isinstance(LimitError("too big"), ParseError)


def test_cancel_poll_without_callback_is_none():
    assert cancel_poll(None) is None


def test_cancel_poll_raises_once_the_callback_says_so():
    tick = cancel_poll(lambda: True, interval=0.0)
    with pytest.raises(AnalysisCancelled):
        tick()


def test_cancel_poll_is_quiet_until_the_interval_passes():
    state = {"n": 0}

    def should() -> bool:
        state["n"] += 1
        return True

    tick = cancel_poll(should, interval=1000.0)
    tick()  # the first call is before the interval elapses: the callback is not asked
    assert state["n"] == 0


def test_limits_are_positive_ints():
    for value in (errors.MAX_DEPTH, errors.MAX_FINDINGS, errors.MAX_INTERFACES, errors.MAX_PROCS,
                  errors.MAX_PARAMS, errors.MAX_TYPES, errors.MAX_OUTPUT_BYTES, errors.MAX_SCAN_BYTES):
        assert isinstance(value, int) and value > 0
