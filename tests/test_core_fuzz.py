"""Mutation fuzzing: malformed input only ever raises the plugin's own errors, and work stays bounded.

The DoS guarantee is asserted functionally (bounded record and finding counts, the plugin's own exception
types), never by a clock; wall-clock bounds are opt-in behind ``NDR_COUNT_INVARIANT_PERF``.
"""

from __future__ import annotations

import os
import random
import time

import pytest

import ndrfixtures as fx
from ndr_count_invariant.core import errors
from ndr_count_invariant.core.analyze import analyze_bytes
from ndr_count_invariant.core.errors import LimitError, ParseError
from ndr_count_invariant.core.fmt import ByteReader, TypeDecoder, decode_proc, read_correlation
from ndr_count_invariant.core.pe import parse_pe

ITERATIONS = 2500
PERF = os.environ.get("NDR_COUNT_INVARIANT_PERF") == "1"
_PERF_BUDGET = 5.0


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        if not buf:
            buf += bytes([rng.randrange(256)])
        choice = rng.random()
        position = rng.randrange(len(buf))
        if choice < 0.4:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.6:
            buf[position] = rng.choice((0x00, 0x1B, 0x1C, 0x21, 0x17, 0x1A, 0x4B, 0x5B, 0xFF, rng.randrange(256)))
        elif choice < 0.78:
            del buf[position:position + rng.randint(1, 8)]
        elif choice < 0.9:
            buf[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            del buf[rng.randrange(len(buf)):]
    return bytes(buf)


def _timed(start: float, longest: float) -> float:
    return max(longest, time.process_time() - start)


@pytest.mark.parametrize("seed", range(5))
def test_fuzz_pe_and_analyze_never_escape(seed):
    rng = random.Random(seed)
    originals = [fx.simple_image(is64=True), fx.simple_image(is64=False),
                 fx.build_pe([(fx.carray(8), [fx.proc([0])])], syntaxes=[fx.NDR64_SYNTAX])]
    longest = 0.0
    analysed = 0
    for _ in range(ITERATIONS // 5):
        data = mutate(rng, rng.choice(originals))
        try:
            parse_pe(data)
        except ParseError:
            pass
        except Exception as exc:  # noqa: BLE001 - the whole point is that nothing else escapes
            raise AssertionError(f"parse_pe raised {type(exc).__name__}: {exc}") from exc
        start = time.process_time()
        report = analyze_bytes(data)  # must never raise
        longest = _timed(start, longest)
        assert report.format in ("pe", "unknown")
        assert len(report.findings) <= errors.MAX_FINDINGS
        assert len(report.interfaces) <= errors.MAX_INTERFACES
        analysed += 1
    assert analysed == ITERATIONS // 5
    if PERF:
        assert longest < _PERF_BUDGET


def test_fuzz_type_decoder_only_raises_parse_errors():
    rng = random.Random(101)
    seeds = [fx.carray(8), fx.cvarray(4, 0, 4), fx.bogus_array(), fx.conformant_struct(fx.carray(2)),
             fx.bogus_struct(fx.carray(4)), bytes([0x4C, 0x00]) + b"\x02\x00" + fx.carray(8)]
    longest = 0.0
    decoded = 0
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds))
        if not data:
            continue
        decoder = TypeDecoder(memoryview(data), rng.random() < 0.5)
        start = time.process_time()
        try:
            result = decoder.decode(rng.randrange(len(data)))
        except (ParseError, LimitError):
            longest = _timed(start, longest)
            continue
        longest = _timed(start, longest)
        decoded += 1
        assert decoder.records <= errors.MAX_TYPES
        assert result is not None
    assert decoded > 0
    if PERF:
        assert longest < _PERF_BUDGET


def test_fuzz_decode_proc_only_raises_parse_errors():
    rng = random.Random(202)
    seeds = [fx.proc([0, 4]), fx.proc([8], extensions=bytes([0x01]) + bytes(7)),
             fx._proc([(fx.IN_PARAM | fx.BASETYPE, 8, fx.FC_LONG)]),
             fx._proc([(fx.IN_PARAM, 8, 0x10)], handle_type=0, explicit_handle=bytes([0x32, 0, 0, 0]))]
    parsed = 0
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds))
        if not data:
            continue
        try:
            proc = decode_proc(memoryview(data), 0, rng.random() < 0.5)
        except (ParseError, LimitError):
            continue
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(f"decode_proc raised {type(exc).__name__}: {exc}") from exc
        parsed += 1
        assert len(proc.params) <= errors.MAX_PARAMS
    assert parsed > 0


def test_fuzz_byte_reader_and_correlation():
    rng = random.Random(303)
    for _ in range(ITERATIONS):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 10)))
        reader = ByteReader(memoryview(data))
        try:
            read_correlation(reader, rng.random() < 0.5)
        except ParseError:
            pass
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(f"read_correlation raised {type(exc).__name__}: {exc}") from exc


def test_fuzz_pointee_walks_and_descriptor_sizes_only_raise_parse_errors():
    """The member, FC_PP, union-arm, sized-string and 16-byte descriptor decoders, mutated (>= 2000 runs)."""
    rng = random.Random(404)
    pp_struct = (bytes([0x16, 0x03, 0x08, 0x00, 0x4B, 0x5C, 0x46, 0x5C, 0, 0, 0, 0, 0x12, 0x00, 0x04, 0x00, 0x5B,
                        0x08, 0x08, 0x5B]) + fx.carray(8))
    union = (bytes([0x2A, 0x08, 0x08, 0x00, 0x02, 0x00]) + b"\x01\x00\x00\x00" + b"\x0a\x00" + b"\x02\x00\x00\x00"
             + b"\x08\x80" + b"\x00\x00" + bytes([0x12, 0x00, 0x02, 0x00]) + fx.carray(8))
    seeds = [(fx.unicode_string_type(), 4), (fx.spoolsv_like_bogus_array(), 16), (pp_struct, 4), (union, 4),
             (bytes([0x25, 0x44]) + fx.correlation(fx.FC_ULONG, 8, robust=True), 6),
             (bytes([0x2B, 0x09]) + fx.correlation16(fx.FC_ULONG, 0) + b"\x02\x00\x08\x00\x00\x00\xff\xff", 16)]
    decoded = 0
    for _ in range(ITERATIONS):
        source, size = rng.choice(seeds)
        data = mutate(rng, source)
        if not data:
            continue
        corr_size = size if rng.random() < 0.7 else rng.choice((4, 6, 16))
        decoder = TypeDecoder(memoryview(data), corr_size > 4, corr_size=corr_size)
        try:
            result = decoder.decode(0 if rng.random() < 0.7 else rng.randrange(len(data)))
        except (ParseError, LimitError):
            continue
        except Exception as exc:  # noqa: BLE001 - the whole point is that nothing else escapes
            raise AssertionError(f"decode raised {type(exc).__name__}: {exc}") from exc
        decoded += 1
        assert result is not None and decoder.records <= errors.MAX_TYPES
        assert len(decoder.incomplete_pointees) <= decoder.records + len(data)
    assert decoded > 0


def test_fuzz_analyze_with_pointee_walks_never_escapes():
    rng = random.Random(505)
    originals = [fx.build_pe([(fx.unicode_string_type(), [fx.proc([0])])]),
                 fx.build_pe([(fx.spoolsv_like_bogus_array(), [fx.proc([0], extensions=bytes([0x41]) + bytes(7))])])]
    for _ in range(ITERATIONS // 5):
        report = analyze_bytes(mutate(rng, rng.choice(originals)))
        assert report.format in ("pe", "unknown") and len(report.findings) <= errors.MAX_FINDINGS
