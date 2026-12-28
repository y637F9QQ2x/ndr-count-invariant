"""Regression: when the type-string scan runs, and the element size of arrays of pointers.

Synthetic images only.  An interface whose procedures decode but take only base-type
parameters reaches no type; the type format string it points at is shared by the other
interfaces of the stub, so scanning it would attribute their records to this interface.
"""

from __future__ import annotations

import struct

import ndrfixtures as fx
from ndr_count_invariant.core import fmt
from ndr_count_invariant.core import analyze
from ndr_count_invariant.core.analyze import analyze_bytes
from ndr_count_invariant.core.model import Finding

_BAD_PROC = bytes([0x00, 0x00]) + struct.pack("<HH", 0, 0x20) + bytes([0x99])  # explicit handle, bad FC
_BASETYPE_ONLY = fx._proc([(fx.IN_PARAM | fx.BASETYPE, 8, fx.FC_LONG), (fx.IN_PARAM | fx.BASETYPE, 16, fx.FC_LONG)])


def test_a_decoded_interface_with_only_base_type_parameters_is_not_scanned():
    report = analyze_bytes(fx.build_pe([(fx.carray(element_size=8), [_BASETYPE_ONLY])]))
    assert report.interfaces[0].decoded and report.stats["procedures"] == 1
    assert report.findings == ()
    assert not any("type-string scan" in w for w in report.warnings)


def test_procedures_that_do_not_decode_still_fall_back_to_the_scan_and_say_it_is_undecided():
    report = analyze_bytes(fx.build_pe([(fx.carray(element_size=8), [_BAD_PROC])]))
    assert report.stats["procedures"] == 0
    wraps = [f for f in report.findings if f.invariant == "size-multiply-wrap"]
    assert wraps and all(f.param_index == -1 and f.detail.endswith(analyze.SCAN_NOTE) for f in wraps)
    assert "undecided, because" in analyze.SCAN_NOTE


def _pointer_array() -> bytes:
    """``[size_is(n)] long **`` style: a bogus array whose element is a simple unique pointer to a long."""
    return fx.bogus_array(element_fc=0x12)[:-1] + bytes([0x12, 0x08, fx.FC_LONG, fx.FC_PAD, fx.FC_END])


def test_an_array_of_pointers_is_reported_with_the_pointer_size_as_its_element_size():
    for is64, size, severity in ((True, 8, "high"), (False, 4, "medium")):
        report = analyze_bytes(fx.build_pe([(_pointer_array(), [fx.proc([0])])], is64=is64))
        wraps = [f for f in report.findings if f.invariant == "size-multiply-wrap"]
        assert len(wraps) == 1, (is64, report.findings)
        assert wraps[0].element_size == size and wraps[0].severity == severity and wraps[0].param_index == 0


def test_a_decoder_without_a_pointer_size_keeps_pointer_elements_unsized():
    array = fmt.TypeDecoder(memoryview(_pointer_array()), False).decode(0)
    assert array.element_fc == "FC_UP" and array.element_size == 0
    sized = fmt.TypeDecoder(memoryview(_pointer_array()), False, pointer_size=8).decode(0)
    assert sized.element_size == 8
    assert fmt.TypeDecoder(memoryview(b"\x08"), False, pointer_size=3).pointer_size == 0


def test_int3264_elements_take_the_pointer_size():
    tfs = fx.bogus_array(element_fc=0xB8)  # FC_INT3264
    assert fmt.TypeDecoder(memoryview(tfs), False, pointer_size=8).decode(0).element_size == 8
    assert fmt.TypeDecoder(memoryview(tfs), False).decode(0).element_size == 4


def test_the_scan_skips_opcode_bytes_without_a_valid_alignment():
    good = fx.carray(element_size=8)
    tfs = bytes([fx.FC_CARRAY, 0x54]) + good  # 0x54 cannot be a record alignment
    assert list(fmt.scan_records(memoryview(tfs), False)) == [2]
    assert list(fmt.scan_records(memoryview(bytes([fx.FC_CARRAY])), False)) == []


def test_plausible_record_rejects_bad_alignment_and_correlations():
    decoder = fmt.TypeDecoder(memoryview(fx.carray(element_size=8)), False)
    record = decoder.decode(0)
    assert fmt.plausible_record(decoder.data, record)
    bad_align = fmt.TypeDecoder(memoryview(fx.carray(element_size=8, align=0x54)), False)
    assert not fmt.plausible_record(bad_align.data, bad_align.decode(0))
    float_field = bytes([fx.FC_CARRAY, 0x03]) + struct.pack("<H", 8) + fx.correlation(0x0A, 0) + bytes([fx.FC_ULONG])
    float_decoder = fmt.TypeDecoder(memoryview(float_field), False)
    assert not fmt.plausible_record(float_decoder.data, float_decoder.decode(0))
    unknown_kind = bytes([fx.FC_CARRAY, 0x03]) + struct.pack("<H", 8) + fx.correlation(fx.FC_ULONG, 0, 0x30)
    unknown_decoder = fmt.TypeDecoder(memoryview(unknown_kind + bytes([fx.FC_ULONG])), False)
    assert not fmt.plausible_record(unknown_decoder.data, unknown_decoder.decode(0))
    constant = bytes([fx.FC_CARRAY, 0x03]) + struct.pack("<H", 8) + fx.correlation(fx.FC_ULONG, 4, 0x40)
    constant_decoder = fmt.TypeDecoder(memoryview(constant + bytes([fx.FC_ULONG])), False)
    assert fmt.plausible_record(constant_decoder.data, constant_decoder.decode(0))
    sized = bytes([0x25, fmt.FC_STRING_SIZED]) + fx.correlation(fx.FC_ULONG, 0)
    sized_decoder = fmt.TypeDecoder(memoryview(sized), False)
    assert fmt.plausible_record(sized_decoder.data, sized_decoder.decode(0))
    assert not fmt.plausible_record(sized_decoder.data, fmt.SimpleType("FC_LONG", 0))
    assert not fmt.plausible_record(sized_decoder.data, fmt.ArrayType("FC_CARRAY", 99, 8, None, None))
    assert not fmt.plausible_record(sized_decoder.data, fmt.ArrayType("FC_C_WSTRING", 2, 2, None, None))


def test_scan_findings_whose_records_are_implausible_are_dropped():
    # The only candidate's correlation reads a float field: no MIDL record looks like that.
    float_field = bytes([fx.FC_CARRAY, 0x03]) + struct.pack("<H", 8) + fx.correlation(0x0A, 0) + bytes([fx.FC_ULONG])
    report = analyze_bytes(fx.build_pe([(float_field, [_BAD_PROC])]))
    assert not any(f.type_offset == 0 for f in report.findings)


def test_reached_findings_rank_before_scan_findings():
    reached = Finding("offset-mismatch", "medium", "u", 0, 0, "FC_CVARRAY", 4, 2, "d")
    scanned = Finding("size-multiply-wrap", "high", "u", 0, -1, "FC_CARRAY", 0, 60000, "d")
    assert sorted([scanned, reached], key=lambda f: f.sort_key()) == [reached, scanned]
