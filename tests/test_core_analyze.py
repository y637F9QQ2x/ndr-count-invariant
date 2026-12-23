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


# --- regression: no silent drops (A-A4, A-A5) -----------------------------------------------------------------


_BAD_PROC = bytes([0x00, 0x00]) + struct.pack("<HH", 0, 0x20) + bytes([0x99])  # explicit handle, bad FC


def test_an_undecodable_procedure_and_parameter_root_are_noted():
    # Root 0 is a conformant array; root 4 is an embedded-complex record pointing out of the type string.
    type_fs = fx.carray(element_size=8) + bytes(3) + bytes([0x4C, 0x00]) + struct.pack("<h", 0x7000)
    root_bad = len(fx.carray(element_size=8)) + 3
    report = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([0, root_bad]), _BAD_PROC])]))
    assert report.stats["procedures"] == 1
    notes = [w for w in report.warnings if "could not be decoded" in w]
    assert len(notes) == 1 and "1 of 2 procedures" in notes[0] and "1 of 2 parameter types" in notes[0]
    assert any(f.invariant == "size-multiply-wrap" for f in report.findings)


def test_an_incomplete_struct_array_description_is_noted():
    header = bytes([fx.FC_CSTRUCT, 0x07]) + struct.pack("<H", 0x10)
    type_fs = header + struct.pack("<h", 2) + bytes([0x4C, 0x00]) + struct.pack("<h", 0x7000)
    report = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([0])])]))
    assert any("conformance and variance are unknown, not absent" in w for w in report.warnings)


def _three_proc_image():
    procs = [fx.proc([0]), fx.proc([0]), fx.proc([0])]
    image = bytearray(fx.build_pe([(fx.carray(element_size=8), procs)]))
    size = len(procs[0])
    table = struct.pack("<HHH", 0, size, 2 * size)
    at = image.find(table)
    assert at > 0 and image.find(table, at + 1) < 0
    return image, at


def test_a_corrupt_fmt_string_offset_skips_only_that_procedure():
    """A-A5: one bad FmtStringOffset entry no longer hides every procedure after it."""
    image, at = _three_proc_image()
    struct.pack_into("<H", image, at + 2, 0xFFFF)  # past the proc format string (and the old summed bound)
    from ndr_count_invariant.core.pe import parse_pe
    from ndr_count_invariant.core.stub import locate

    located = locate(parse_pe(bytes(image)))[0]
    assert len(located.fmt_offsets) == 3 and located.unread_offsets == 1 and located.fmt_offsets[1] == 0xFFFF
    report = analyze_bytes(bytes(image))
    assert report.stats["procedures"] == 2
    assert any("1 of its 3 procedure format-string offsets" in w and "at least 1 procedures" in w
               for w in report.warnings)


def test_an_offset_between_the_proc_and_the_summed_length_is_unread():
    image, at = _three_proc_image()
    from ndr_count_invariant.core.pe import parse_pe
    from ndr_count_invariant.core.stub import locate

    located = locate(parse_pe(bytes(image)))[0]
    proc_len = len(located.proc_string)
    value = proc_len + 1  # in range of type+proc bytes, out of range of the proc string the offsets index
    assert value < proc_len + len(located.type_string) and value <= 0xFFFF
    struct.pack_into("<H", image, at + 4, value)
    located = locate(parse_pe(bytes(image)))[0]
    assert located.unread_offsets == 1 and len(located.fmt_offsets) == 3


# --- regression: cap warnings stay bounded (A-A6) -------------------------------------------------------------


def test_many_cap_hits_yield_one_warning_per_interface(monkeypatch):
    from ndr_count_invariant.core import fmt

    monkeypatch.setattr(fmt, "MAX_DEPTH", -1)  # every root raises a LimitError at its own offset
    type_fs = b"".join(fx.carray(element_size=8) for _ in range(40))
    step = len(fx.carray(element_size=8))
    report = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([i * step for i in range(40)])])]))
    caps = [w for w in report.warnings if "work cap" in w]
    assert len(caps) == 1 and "at 40 parameter roots" in caps[0] and "(at 0x" not in caps[0]


def test_an_exhausted_decoder_stops_and_says_so(monkeypatch):
    from ndr_count_invariant.core import fmt

    monkeypatch.setattr(fmt, "MAX_TYPES", 2)
    type_fs = b"".join(fx.carray(element_size=8) for _ in range(40))
    step = len(fx.carray(element_size=8))
    calls = {"n": 0}
    real = fmt.TypeDecoder.decode

    def counting(self, offset, depth=0):
        calls["n"] += 1
        return real(self, offset, depth)

    monkeypatch.setattr(fmt.TypeDecoder, "decode", counting)
    report = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([i * step for i in range(40)])])]))
    caps = [w for w in report.warnings if "work cap" in w]
    assert len(caps) == 1 and "remaining parameter roots were not decoded" in caps[0]
    assert calls["n"] <= 3  # two records, then one capped attempt; the other roots are not retried


def test_the_warning_list_dedups_in_constant_time():
    notes = analyze._Notes()
    for _ in range(3):
        analyze._note(notes, "same")
    analyze._note(notes, "other")
    assert list(notes) == ["same", "other"] and "same" in notes and "missing" not in notes


# --- regression: aliased interfaces and the per-analysis budget (A-A7) ----------------------------------------


def _aliased_image():
    blob = fx._Blob(fx.IMAGE_BASE_64)
    iface_va = fx.build_interface(blob, fx.carray(element_size=8), [fx.proc([0])], True)
    start = iface_va - blob.va(0)
    alias = bytearray(blob.buf[start:start + 0x60])
    alias[4:20] = bytes(range(16, 32))  # a different UUID, the same DispatchTable and InterpreterInfo
    blob.add(bytes(alias), align=8)
    return fx._dos_and_headers(True, bytes(blob.buf))


def test_aliased_interfaces_are_decoded_once_and_both_reported(monkeypatch):
    calls = {"n": 0}
    real = analyze._analyze_interface

    def counting(*args, **kwargs):
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(analyze, "_analyze_interface", counting)
    report = analyze_bytes(_aliased_image())
    assert len(report.interfaces) == 2 and all(i.decoded for i in report.interfaces)
    assert calls["n"] == 1
    by_interface = {}
    for finding in report.findings:
        by_interface.setdefault((finding.interface_offset, finding.interface_uuid), []).append(finding.invariant)
    keys = {(i.file_offset, i.uuid) for i in report.interfaces}
    assert set(by_interface) == keys
    first, second = (by_interface[k] for k in sorted(keys))
    assert sorted(first) == sorted(second)
    assert report.stats["procedures"] == 2


def test_the_per_analysis_type_budget_skips_later_interfaces_with_a_warning(monkeypatch):
    monkeypatch.setattr(analyze, "MAX_TOTAL_TYPES", 1)
    image = fx.build_pe([(fx.carray(8), [fx.proc([0])]), (fx.cvarray(4, 0, 4), [fx.proc([0])])])
    report = analyze_bytes(image)
    assert len(report.interfaces) == 2
    assert any("per-analysis work budget" in w and "at least 1 interfaces" in w for w in report.warnings)


def test_the_per_analysis_procedure_budget_is_noted(monkeypatch):
    monkeypatch.setattr(analyze, "MAX_TOTAL_PROCS", 1)
    image = fx.build_pe([(fx.carray(8), [fx.proc([0]), fx.proc([0])])])
    report = analyze_bytes(image)
    assert report.stats["procedures"] == 1
    assert any("budget of 1 procedures" in w and "at least 1 of its 2" in w for w in report.warnings)



# --- reviewed improvements (2026-12-23) -----------------------------------------------------------------------


def _robust_ext(flags2: int) -> bytes:
    return bytes([flags2]) + bytes(7)


def test_range_on_conformance_switches_the_interface_to_sixteen_byte_descriptors():
    image = fx.build_pe([(fx.spoolsv_like_bogus_array(), [fx.proc([0], extensions=_robust_ext(0x41))])])
    report = analyze_bytes(image)
    assert report.findings and not any("FC_ZERO" in f.detail for f in report.findings)
    wraps = [f for f in report.findings if f.invariant == "size-multiply-wrap"]
    assert len(wraps) == 1 and wraps[0].severity == "high" and "FC_ULONG at offset -8" in wraps[0].detail
    assert not any(f.invariant in ("offset-mismatch", "client-length-bound") for f in report.findings)


def test_without_range_on_conformance_the_six_byte_layout_still_applies():
    report = analyze_bytes(fx.simple_image(is64=True, robust=True))
    assert {"size-multiply-wrap", "offset-mismatch", "client-length-bound"} <= {f.invariant for f in report.findings}


def test_a_counted_struct_and_its_array_are_reported_once():
    report = analyze_bytes(fx.build_pe([(fx.conformant_struct(fx.carray(element_size=2)), [fx.proc([0])])]))
    assert [f.type_fc for f in report.findings] == ["FC_CARRAY"]
    assert "(embedded in FC_CSTRUCT at type offset 0x0)" in report.findings[0].detail
    bogus = analyze_bytes(fx.build_pe([(fx.bogus_struct(fx.cvarray(4, 0, 4)), [fx.proc([0])])]))
    assert {f.type_fc for f in bogus.findings} == {"FC_CVARRAY"}
    assert len(bogus.findings) == 3 and all("embedded in FC_BOGUS_STRUCT" in f.detail for f in bogus.findings)


def test_simple_image_reports_each_correlation_once():
    report = analyze_bytes(fx.simple_image(is64=True))
    assert not any(f.type_fc == "FC_CSTRUCT" for f in report.findings)
    assert len({(f.invariant, f.type_offset) for f in report.findings}) == len(report.findings)


def test_a_struct_whose_array_did_not_decode_still_reports_through_the_struct():
    # A bogus struct with no conformant array has no array_offset, so nothing is suppressed for it.
    from ndr_count_invariant.core.model import Correlation, StructType
    from ndr_count_invariant.core.invariants import struct_findings

    record = StructType("FC_BOGUS_STRUCT", 0, 0x10, Correlation("normal", "FC_ULONG", "none", 0), None, 8)
    assert record.array_offset == -1 and struct_findings(record)


def test_a_top_level_correlation_names_its_parameter():
    count_then_array = fx._proc([(fx.IN_PARAM | fx.BASETYPE, 8, fx.FC_LONG), (fx.IN_PARAM | fx.SIMPLE_REF, 16, 0)])
    type_fs = fx.carray(element_size=8, conf_offset=8, corr_type=0x20)
    report = analyze_bytes(fx.build_pe([(type_fs, [count_then_array])]))
    wraps = [f for f in report.findings if f.invariant == "size-multiply-wrap"]
    assert wraps and "top-level field FC_ULONG at offset 8 (param 0)" in wraps[0].detail
    # A top-level offset no parameter sits at keeps the plain text.
    report = analyze_bytes(fx.build_pe([(fx.carray(8, conf_offset=40, corr_type=0x20), [count_then_array])]))
    assert all("(param" not in f.detail for f in report.findings)


def test_pointees_inside_structs_are_analysed():
    report = analyze_bytes(fx.build_pe([(fx.unicode_string_type(), [fx.proc([0])])]))
    invariants = {(f.invariant, f.type_fc) for f in report.findings}
    assert ("offset-mismatch", "FC_CVARRAY") in invariants and ("client-length-bound", "FC_CVARRAY") in invariants
    assert all(f.param_index == 0 for f in report.findings)


def test_an_undecodable_pointee_layout_is_noted():
    tfs = bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<hh", 0, 0) + bytes([0xEE])
    report = analyze_bytes(fx.build_pe([(tfs, [fx.proc([0])])]))
    assert any("union-arm descriptions of 1 type(s)" in w and "were not checked" in w for w in report.warnings)


def test_interfaces_carry_their_server_routine_addresses():
    blob = fx._Blob(fx.IMAGE_BASE_64)
    fx.build_interface(blob, fx.carray(8), [fx.proc([0]), fx.proc([0])], True,
                       routines=[0x140005000, 0x140005100])
    report = analyze_bytes(fx._dos_and_headers(True, bytes(blob.buf)))
    assert report.interfaces[0].handlers == (0x140005000, 0x140005100)
    assert analyze_bytes(fx.simple_image()).interfaces[0].handlers == ()


# --- fix-in regressions (2026-12-23) --------------------------------------------------------------------------


def _failing_root_then_carray():
    """An FC_SMFARRAY whose FC_PP pointee (an FC_CARRAY) decodes before its element description fails.

    Layout: SMFARRAY header(4) | FC_PP NO_REPEAT layout(13, FC_UP -> the CARRAY) | element FC_EMBEDDED_COMPLEX
    with an out-of-range offset(4) | the CARRAY(9).  Returns ``(type_fs, carray_offset)``.
    """
    field_at = 4 + 10
    carray_at = 4 + 13 + 4
    layout = (bytes([0x4B, fx.FC_PAD, 0x46, fx.FC_PAD]) + struct.pack("<HH", 0, 0)
              + bytes([0x12, 0x00]) + struct.pack("<h", carray_at - field_at) + bytes([fx.FC_END]))
    head = bytes([0x1D, 0x07]) + struct.pack("<H", 0x40)
    element = bytes([0x4C, 0x00]) + struct.pack("<h", 0x7000)
    type_fs = head + layout + element + fx.carray(element_size=8)
    assert len(head + layout + element) == carray_at
    return type_fs, carray_at


def test_pointees_decoded_under_a_failing_root_are_still_reported():
    type_fs, carray_at = _failing_root_then_carray()
    alone = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([carray_at])])]))
    assert [(f.invariant, f.type_offset) for f in alone.findings] == [("size-multiply-wrap", carray_at)]
    both = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([0]), fx.proc([carray_at])])]))
    assert [(f.invariant, f.type_offset) for f in both.findings] == [("size-multiply-wrap", carray_at)]
    assert any("1 of 2 parameter types could not be decoded" in w for w in both.warnings)


def test_a_struct_reached_after_a_failing_root_memoized_its_array_is_reported():
    type_fs, carray_at = _failing_root_then_carray()
    struct_at = len(type_fs)
    type_fs += bytes([fx.FC_CSTRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<h", carray_at - (struct_at + 4))
    type_fs += bytes([fx.FC_END])
    report = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([0]), fx.proc([struct_at])])]))
    offsets = {f.type_offset for f in report.findings}
    assert carray_at in offsets and struct_at in offsets


def test_every_struct_sharing_one_array_description_is_reported():
    shared = fx.carray(element_size=8)
    first = bytes([fx.FC_CSTRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<h", 2 + 1) + bytes([fx.FC_END])
    array_at = len(first)
    second_at = array_at + len(shared)
    second = (bytes([fx.FC_CSTRUCT, 0x07]) + struct.pack("<H", 0x20)
              + struct.pack("<h", array_at - (second_at + 4)) + bytes([fx.FC_END]))
    type_fs = first + shared + second
    report = analyze_bytes(fx.build_pe([(type_fs, [fx.proc([0, second_at])])]))
    by_offset = {(f.type_fc, f.type_offset) for f in report.findings}
    assert ("FC_CARRAY", array_at) in by_offset and ("FC_CSTRUCT", second_at) in by_offset
    assert ("FC_CSTRUCT", 0) not in by_offset  # the first struct is named by the array finding instead
    named = [f for f in report.findings if f.type_offset == array_at]
    assert named and all("(embedded in FC_CSTRUCT at type offset 0x0)" in f.detail for f in named)


def test_a_struct_whose_array_was_reported_first_on_its_own_is_still_reported():
    shared = fx.carray(element_size=8)
    struct_at = len(shared)
    wrapper = (bytes([fx.FC_CSTRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<h", -(struct_at + 4))
               + bytes([fx.FC_END]))
    report = analyze_bytes(fx.build_pe([(shared + wrapper, [fx.proc([0]), fx.proc([struct_at])])]))
    offsets = {f.type_offset for f in report.findings}
    assert offsets == {0, struct_at}


def test_the_scan_fallback_reports_pointees_of_a_failing_candidate():
    type_fs, carray_at = _failing_root_then_carray()
    report = analyze_bytes(fx.build_pe([(type_fs, [_BAD_PROC])]))
    assert report.stats["procedures"] == 0
    # The scan runs over the whole rest of the section, so other candidates may report too.
    assert ("size-multiply-wrap", carray_at, -1) in [(f.invariant, f.type_offset, f.param_index)
                                                     for f in report.findings]
