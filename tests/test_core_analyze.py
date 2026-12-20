"""The top-level analysis pipeline."""

from __future__ import annotations

import os
import struct

import pytest

import ndrfixtures as fx
from ndr_count_invariant.core import analyze
from ndr_count_invariant.core.analyze import AnalysisOptions, analyze_bytes


def test_non_pe_returns_a_warning_not_an_exception():
    report = analyze_bytes(b"not a pe at all")
    assert report.format == "unknown" and report.bits == 0 and report.warnings
    assert report.empty


def test_simple_image_produces_findings_and_stats():
    report = analyze_bytes(fx.simple_image(is64=True))
    assert report.format == "pe" and report.bits == 64
    assert len(report.interfaces) == 1 and report.interfaces[0].decoded
    assert report.stats["ndr20"] == 1 and report.stats["procedures"] == 1
    invariants = {f.invariant for f in report.findings}
    assert {"size-multiply-wrap", "offset-mismatch", "client-length-bound"} <= invariants
    assert report.stats["by_invariant"]["size-multiply-wrap"] >= 1


def test_findings_are_sorted_by_severity():
    report = analyze_bytes(fx.simple_image())
    severities = [f.severity for f in report.findings]
    assert severities == sorted(severities, key=lambda s: {"high": 0, "medium": 1, "low": 2}.get(s, 3))


def _bad_proc_image(**opts):
    bad_proc = bytes([0x00, 0x00]) + struct.pack("<HH", 0, 0x20) + bytes([0x99])  # explicit handle, bad FC
    return fx.build_pe([(fx.carray(element_size=8), [bad_proc])])


def test_scan_fallback_recovers_types_when_procedures_fail():
    report = analyze_bytes(_bad_proc_image())
    assert report.interfaces and report.stats["procedures"] == 0
    assert any(f.invariant == "size-multiply-wrap" for f in report.findings)
    assert all(f.param_index == -1 for f in report.findings)


def test_scan_fallback_can_be_disabled():
    report = analyze_bytes(_bad_proc_image(), AnalysisOptions(scan_fallback=False))
    assert report.findings == ()


def test_ndr64_interface_is_counted_but_not_decoded():
    report = analyze_bytes(fx.build_pe([(fx.carray(8), [fx.proc([0])])], syntaxes=[fx.NDR64_SYNTAX]))
    assert report.stats["ndr64"] == 1 and not report.interfaces[0].decoded and report.findings == ()


def test_findings_are_capped(monkeypatch):
    monkeypatch.setattr(analyze, "MAX_FINDINGS", 1)
    report = analyze_bytes(fx.simple_image())
    assert len(report.findings) == 1 and report.truncated


def test_cancel_callback_is_polled():
    report = analyze_bytes(fx.simple_image(), should_cancel=lambda: False)
    assert report.format == "pe"


def test_analyze_bytes_honours_cancellation(monkeypatch):
    from ndr_count_invariant.core import errors

    # Drop the time throttle so the first cancellation poll fires at once (no clock dependence).
    monkeypatch.setattr(analyze, "cancel_poll", lambda sc, *a, **k: errors.cancel_poll(sc, interval=0.0))
    with pytest.raises(errors.AnalysisCancelled):
        analyze_bytes(fx.simple_image(is64=True), should_cancel=lambda: True)


def test_decode_procs_polls_cancellation():
    from ndr_count_invariant.core.analyze import _decode_procs
    from ndr_count_invariant.core.errors import AnalysisCancelled
    from ndr_count_invariant.core.pe import parse_pe
    from ndr_count_invariant.core.stub import locate

    located = locate(parse_pe(fx.simple_image(is64=True)))[0]

    def tick():
        raise AnalysisCancelled("stop")

    with pytest.raises(AnalysisCancelled):
        _decode_procs(located, True, tick)


def test_type_graph_cap_is_reported_as_a_warning(monkeypatch):
    from ndr_count_invariant.core import fmt

    monkeypatch.setattr(fmt, "MAX_TYPES", 1)
    report = analyze_bytes(fx.simple_image(is64=True))
    assert report.format == "pe"
    assert any("work cap" in w for w in report.warnings)


def test_scan_fallback_cap_is_reported_as_a_warning(monkeypatch):
    from ndr_count_invariant.core import fmt

    # A work cap hit while scanning the type string (rooted=False) is surfaced, not swallowed.
    monkeypatch.setattr(fmt, "MAX_DEPTH", -1)
    bad_proc = bytes([0x00, 0x00]) + struct.pack("<HH", 0, 0x20) + bytes([0x99])
    report = analyze_bytes(fx.build_pe([(fx.carray(element_size=8), [bad_proc])]))
    assert report.stats["procedures"] == 0
    assert any("work cap" in w for w in report.warnings)


def test_scan_range_cap_is_reported_as_a_warning(monkeypatch):
    # A type format string longer than the scan cap notes "at least N" rather than truncating silently.
    monkeypatch.setattr(analyze, "MAX_TYPES", 1)
    bad_proc = bytes([0x00, 0x00]) + struct.pack("<HH", 0, 0x20) + bytes([0x99])
    type_fs = fx.carray(element_size=8) + fx.carray(element_size=8)
    report = analyze_bytes(fx.build_pe([(type_fs, [bad_proc])]))
    assert report.stats["procedures"] == 0
    assert any("scan cap" in w for w in report.warnings)


def test_optional_real_samples_smoke():
    """Opt-in smoke test over real Windows PE samples (set NDR_COUNT_INVARIANT_SAMPLES to a directory)."""
    directory = os.environ.get("NDR_COUNT_INVARIANT_SAMPLES")
    if not directory:
        pytest.skip("set NDR_COUNT_INVARIANT_SAMPLES to a directory of PE samples to run this")
    import pathlib

    for path in sorted(pathlib.Path(directory).glob("*")):
        if path.is_file():
            report = analyze_bytes(path.read_bytes())
            assert report.format in ("pe", "unknown")
