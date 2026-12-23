"""The NDR format-string interpreter: reader, correlation, type graph and procedure decode."""

from __future__ import annotations

import struct

import pytest

import ndrfixtures as fx
from ndr_count_invariant.core import fmt
from ndr_count_invariant.core.errors import LimitError, ParseError
from ndr_count_invariant.core.fmt import (ByteReader, TypeDecoder, base_size, decode_proc, fc_name, is_array_fc,
                                          is_base_fc, is_struct_fc, read_correlation, scan_records)
from ndr_count_invariant.core.model import ArrayType, SimpleType, StructType


def test_fc_name_low_high_and_unknown():
    assert fc_name(0x1B) == "FC_CARRAY" and fc_name(0x5B) == "FC_END"
    assert fc_name(0x74) == "FC_SPLIT_DEREFERENCE" and fc_name(0xBA) == "FC_END_OF_UNIVERSE"
    assert fc_name(0x5D) == "FC_UNKNOWN_5d" and fc_name(0x100) == fc_name(0x00)


def test_classifications_and_sizes():
    assert is_array_fc("FC_CARRAY") and is_array_fc("FC_BOGUS_ARRAY")
    assert is_struct_fc("FC_BOGUS_STRUCT") and not is_struct_fc("FC_CARRAY")
    assert is_base_fc("FC_LONG") and not is_base_fc("FC_CARRAY")
    assert base_size("FC_LONG") == 4 and base_size("FC_HYPER") == 8 and base_size("FC_CARRAY") == 0
    assert fmt.array_fcs() and fmt.struct_fcs()


def test_byte_reader_reads_and_bounds():
    reader = ByteReader(memoryview(b"\x01\x02\x03\xfe\xff\x00\x04\x00\x00\x00"))
    assert reader.u8() == 1
    assert reader.u16() == 0x0302
    assert reader.i16() == -2
    reader.skip(1)
    assert reader.u32() == 4
    with pytest.raises(ParseError):
        reader.u8()


def test_byte_reader_rejects_bad_start_and_negative():
    with pytest.raises(ParseError):
        ByteReader(memoryview(b"\x00"), pos=5)
    reader = ByteReader(memoryview(b"\x00\x00"))
    with pytest.raises(ParseError):
        reader.skip(-1)


def test_read_correlation_classic_robust_and_constant():
    classic = read_correlation(ByteReader(memoryview(fx.correlation(fx.FC_ULONG, 4))), robust=False)
    assert classic.kind == "normal" and classic.value_fc == "FC_ULONG" and classic.offset == 4
    assert not classic.robust and classic.operator == "none"
    robust_bytes = fx.correlation(fx.FC_ULONG, -4, operator=0x55, robust=True)
    reader = ByteReader(memoryview(robust_bytes))
    robust = read_correlation(reader, robust=True)
    assert robust.robust and robust.offset == -4 and robust.operator == "FC_DIV_2"
    assert reader.pos == 6  # consumed the 2 extra bytes
    const = read_correlation(ByteReader(memoryview(fx.correlation(0, 7, corr_type=0x40))), robust=False)
    assert const.kind == "constant" and const.is_constant


def _decode(tfs: bytes, robust=False, offset=0):
    return TypeDecoder(memoryview(tfs), robust).decode(offset)


def test_decode_conformant_array():
    result = _decode(fx.carray(element_size=8, conf_offset=2))
    assert isinstance(result, ArrayType) and result.fc == "FC_CARRAY"
    assert result.element_size == 8 and result.conformance.offset == 2 and result.variance is None
    assert result.element_fc == "FC_ULONG"


def test_decode_varying_arrays():
    cv = _decode(fx.cvarray(element_size=4, conf_offset=0, var_offset=4))
    assert cv.fc == "FC_CVARRAY" and cv.conformance.offset == 0 and cv.variance.offset == 4
    bogus = _decode(fx.bogus_array(element_fc=fx.FC_HYPER))
    assert bogus.fc == "FC_BOGUS_ARRAY" and bogus.element_size == 8 and bogus.variance is not None


def test_decode_fixed_and_simple_varying_arrays():
    smf = bytes([0x1D, 0x03]) + struct.pack("<H", 0x40) + bytes([fx.FC_ULONG])
    assert _decode(smf).conformance is None and _decode(smf).variance is None
    lgf = bytes([0x1E, 0x03]) + struct.pack("<I", 0x400) + bytes([fx.FC_ULONG])
    assert _decode(lgf).fc == "FC_LGFARRAY"
    smv = bytes([0x1F, 0x03]) + struct.pack("<HHH", 0x40, 0x10, 4) + fx.correlation(fx.FC_ULONG, 4) + bytes([fx.FC_ULONG])
    assert _decode(smv).variance.offset == 4 and _decode(smv).conformance is None
    lgv = (bytes([0x20, 0x03]) + struct.pack("<IIH", 0x400, 0x100, 4) + fx.correlation(fx.FC_ULONG, 8)
           + bytes([fx.FC_ULONG]))
    assert _decode(lgv).fc == "FC_LGVARRAY" and _decode(lgv).variance.offset == 8


def test_decode_conformant_and_bogus_struct():
    struct_tfs = fx.conformant_struct(fx.carray(element_size=2, conf_offset=0))
    result = _decode(struct_tfs)
    assert isinstance(result, StructType) and result.fc == "FC_CSTRUCT"
    assert result.element_size == 2 and result.conformance is not None
    # FC_BOGUS_STRUCT in the real -Oicf ABI: the FIRST short is the conformant-array offset.
    bogus = _decode(fx.bogus_struct(fx.carray(element_size=4, conf_offset=0)))
    assert bogus.fc == "FC_BOGUS_STRUCT" and bogus.element_size == 4 and bogus.conformance is not None


def test_bogus_struct_uses_the_first_offset_as_the_array_description():
    """Real-ABI layout (the finding's failing input): first short = conformant-array offset, second = pointer layout.

    An earlier revision read these two shorts in the reverse order, so a bogus struct that carries a
    conformant array but no pointer layout (second short 0) decoded no array and emitted nothing.
    """
    # Hand-built to match the finding: memory_size, array offset, pointer-layout offset 0, then the FC_CARRAY.
    header = bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10)
    member = bytes([fx.FC_END])
    arr = fx.carray(element_size=8, conf_offset=5)
    array_delta = 4 + len(member)  # from the first short: past both shorts and the member layout
    tfs = header + struct.pack("<h", array_delta) + struct.pack("<h", 0) + member + arr
    bogus = _decode(tfs)
    assert bogus.fc == "FC_BOGUS_STRUCT"
    assert bogus.element_size == 8 and bogus.conformance is not None and bogus.conformance.offset == 5


def test_bogus_struct_ignores_the_pointer_layout_offset():
    """The SECOND short (pointer layout) must not be mistaken for the array description."""
    # First short 0 (no conformant array); second short points at FC_UP pointer-layout bytes.
    header = bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10)
    member = bytes([fx.FC_END])
    ptr_layout = bytes([0x12, 0x08]) + struct.pack("<h", 2) + bytes([fx.FC_ULONG])  # FC_UP -> FC_ULONG
    ptr_delta = 2 + len(member)  # from the second short to the pointer layout
    tfs = header + struct.pack("<h", 0) + struct.pack("<h", ptr_delta) + member + ptr_layout
    bogus = _decode(tfs)
    assert bogus.fc == "FC_BOGUS_STRUCT"
    assert bogus.conformance is None and bogus.variance is None and bogus.element_size == 0


def test_decode_embedded_complex_and_pointers():
    arr = fx.carray(element_size=4, conf_offset=0)
    ec = bytes([0x4C, 0x00]) + struct.pack("<h", 2) + arr  # FC_EMBEDDED_COMPLEX -> the array right after
    result = _decode(ec)
    assert isinstance(result, ArrayType) and result.element_size == 4
    # -Oicf has no inline-pointee form: a non-simple pointer is ``FC_UP flags offset<2>`` (relative to the field).
    pointer_to_array = bytes([0x12, 0x00]) + struct.pack("<h", 2) + arr  # FC_UP, flags 0, offset -> the array
    decoder = TypeDecoder(memoryview(pointer_to_array), False)
    assert isinstance(decoder.decode(0), SimpleType)  # the pointer itself is simple
    assert any(isinstance(r, ArrayType) for r in decoder.counted)  # the target array was decoded
    pointer_ref = bytes([0x12, 0x08]) + struct.pack("<h", 2) + bytes([fx.FC_ULONG])
    assert isinstance(_decode(pointer_ref), SimpleType)


def test_decode_simple_type_and_out_of_range():
    assert _decode(bytes([fx.FC_ULONG])).size == 4
    with pytest.raises(ParseError):
        TypeDecoder(memoryview(b"\x1b\x03\x08\x00"), False).decode(99)


def test_decode_memoizes_and_breaks_cycles():
    # FC_EMBEDDED_COMPLEX whose offset points back at itself: the visited placeholder breaks the cycle.
    tfs = bytes([0x4C, 0x00]) + struct.pack("<h", -2)
    decoder = TypeDecoder(memoryview(tfs), False)
    result = decoder.decode(0)
    assert result is decoder.decode(0)  # memoized


def test_depth_and_record_limits(monkeypatch):
    chain = bytearray()
    for _ in range(6):  # a chain of embedded-complex records, each pointing two bytes ahead
        chain += bytes([0x4C, 0x00]) + struct.pack("<h", 2)
    chain += bytes([fx.FC_ULONG])
    monkeypatch.setattr(fmt, "MAX_DEPTH", 2)
    with pytest.raises(LimitError):
        TypeDecoder(memoryview(bytes(chain)), False).decode(0)
    monkeypatch.setattr(fmt, "MAX_DEPTH", 64)
    monkeypatch.setattr(fmt, "MAX_TYPES", 2)
    with pytest.raises(LimitError):
        TypeDecoder(memoryview(bytes(chain)), False).decode(0)


def test_decode_proc_plain_and_basetype_params():
    one = fx._proc([(fx.IN_PARAM | fx.BASETYPE, 8, fx.FC_LONG), (fx.IN_PARAM | fx.SIMPLE_REF, 16, 0x20)])
    proc = decode_proc(memoryview(one), 0, is64=True)
    assert len(proc.params) == 2
    assert proc.params[0].is_basetype and proc.params[0].type_fc == "FC_LONG"
    assert not proc.params[1].is_basetype and proc.params[1].type_offset == 0x20


def test_decode_proc_rpc_flags_and_extensions():
    ext = decode_proc(memoryview(fx.proc([0x10], extensions=bytes([0x01]) + bytes(7))), 0, is64=True)
    assert ext.has_new_corr
    flags = fx._proc([(fx.IN_PARAM, 8, 0x10)], has_rpc_flags=True)
    assert decode_proc(memoryview(flags), 0, is64=True).params[0].is_in


def test_decode_proc_explicit_handles():
    primitive = fx._proc([(fx.IN_PARAM, 8, 0x10)], handle_type=0,
                         explicit_handle=bytes([fx.FC_SHORT if False else 0x32, 0, 0, 0]))
    assert decode_proc(memoryview(primitive), 0, is64=True).params
    generic = fx._proc([(fx.IN_PARAM, 8, 0x10)], handle_type=0, explicit_handle=bytes([0x31, 0, 0, 0, 0, 0]))
    assert decode_proc(memoryview(generic), 0, is64=True).params
    bad = fx._proc([(fx.IN_PARAM, 8, 0x10)], handle_type=0, explicit_handle=bytes([0x99]))
    with pytest.raises(ParseError):
        decode_proc(memoryview(bad), 0, is64=True)


def test_decode_proc_short_extension_and_param_cap(monkeypatch):
    # an extension whose size byte claims fewer than two bytes is malformed
    body = bytearray([0x33, 0x00]) + struct.pack("<HH", 0, 0x20) + struct.pack("<HH", 0, 0) + bytes([0x40, 0])
    body += bytes([0x01, 0x00])  # ext_size = 1 (too short)
    with pytest.raises(ParseError):
        decode_proc(memoryview(bytes(body)), 0, is64=True)
    monkeypatch.setattr(fmt, "MAX_PARAMS", 0)
    with pytest.raises(LimitError):
        decode_proc(memoryview(fx.proc([0, 4])), 0, is64=True)


def test_scan_records_finds_array_and_struct_opcodes():
    tfs = bytes([fx.FC_ULONG]) + fx.carray(8) + fx.conformant_struct(fx.carray(2))
    offsets = list(scan_records(memoryview(tfs), False))
    assert 1 in offsets  # the FC_CARRAY after the leading base type


# --- regression: pointer descriptors (A-A1) ---------------------------------------------------------------


@pytest.mark.parametrize("delta", list(range(0x15, 0x22)) + [0x4C])
def test_pointer_offset_whose_low_byte_looks_like_an_opcode_is_followed(delta):
    """``12 00 <delta>``: the low offset byte equals an array/struct/embedded-complex opcode; it is an offset."""
    filler = bytes(delta - 2)  # from the offset field (at 2) to the target
    tfs = bytes([0x12, 0x00]) + struct.pack("<h", delta) + filler + fx.carray(element_size=8, conf_offset=4)
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), SimpleType)
    offsets = [r.offset for r in decoder.counted]
    assert offsets == [2 + delta], offsets  # the real pointee only; nothing decoded at the offset field
    assert decoder.counted[0].element_size == 8 and decoder.counted[0].conformance.offset == 4


def test_simple_pointer_has_an_inline_base_type_and_follows_nothing():
    """``11 08 08 5c`` (FC_RP, FC_SIMPLE_POINTER, FC_LONG, FC_PAD): the base type and pad are not an offset."""
    tfs = bytes([0x11, 0x08, fx.FC_LONG, fx.FC_PAD])
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), SimpleType) and decoder.counted == [] and decoder.records == 1
    # Read as an i16 the inline ``FC_LONG 00`` would be +8 and land on this unrelated array: never decoded.
    tfs = bytes([0x11, 0x08, fx.FC_LONG, 0x00]) + bytes(6) + fx.carray(element_size=8)
    decoder = TypeDecoder(memoryview(tfs), False)
    decoder.decode(0)
    assert decoder.counted == [] and decoder.records == 1


# --- regression: non-conformant / non-varying complex arrays (A-A2) -------------------------------------------


@pytest.mark.parametrize("robust", [False, True])
def test_bogus_array_all_ff_descriptors_mean_no_correlation(robust):
    none = b"\xff\xff\xff\xff" + (b"\x00\x00" if robust else b"")
    tfs = bytes([fx.FC_BOGUS_ARRAY, 0x07]) + struct.pack("<H", 4) + none + none + bytes([fx.FC_HYPER])
    array = _decode(tfs, robust=robust)
    assert array.conformance is None and array.variance is None and array.element_size == 8
    assert array.element_fc == "FC_HYPER"  # the descriptor length was consumed correctly
    from ndr_count_invariant.core.invariants import array_findings

    assert array_findings(array) == []


def test_bogus_array_with_conformance_only_keeps_it():
    none = b"\xff\xff\xff\xff"
    tfs = (bytes([fx.FC_BOGUS_ARRAY, 0x07]) + struct.pack("<H", 0) + fx.correlation(fx.FC_ULONG, 8) + none
           + bytes([fx.FC_HYPER]))
    array = _decode(tfs)
    assert array.conformance is not None and array.conformance.offset == 8 and array.variance is None


# --- regression: decoder cache poisoning (A-A3) -----------------------------------------------------------


def test_failed_decode_does_not_poison_the_cache(monkeypatch):
    chain = bytes([0x4C, 0x00]) + struct.pack("<h", 2)  # each embedded-complex record points 4 bytes ahead
    tfs = chain * 3 + fx.carray(element_size=8)  # 0 -> 4 -> 8 -> the array at 12
    monkeypatch.setattr(fmt, "MAX_DEPTH", 2)
    decoder = TypeDecoder(memoryview(tfs), False)
    with pytest.raises(LimitError):
        decoder.decode(0)  # the array sits at depth 3
    # Rooted at depth 0 the same records decode: no placeholder was left behind by the failed walk.
    result = decoder.decode(8)
    assert isinstance(result, ArrayType) and result.offset == 12
    assert isinstance(decoder.decode(4), ArrayType)


def test_cycle_placeholder_still_breaks_recursion():
    tfs = bytes([0x4C, 0x00]) + struct.pack("<h", -2)
    decoder = TypeDecoder(memoryview(tfs), False)
    assert decoder.decode(0) is decoder.decode(0) and decoder.records == 1


# --- regression: struct array description failures (A-A4) --------------------------------------------------


def test_struct_with_an_undecodable_array_description_is_recorded():
    # FC_CSTRUCT whose array offset lands on an embedded-complex record pointing far out of range.
    header = bytes([fx.FC_CSTRUCT, 0x07]) + struct.pack("<H", 0x10)
    tfs = header + struct.pack("<h", 2) + bytes([0x4C, 0x00]) + struct.pack("<h", 0x7000)
    decoder = TypeDecoder(memoryview(tfs), False)
    result = decoder.decode(0)
    assert isinstance(result, StructType) and result.conformance is None
    assert decoder.incomplete_structs == [0]


def test_struct_does_not_swallow_a_work_cap(monkeypatch):
    monkeypatch.setattr(fmt, "MAX_DEPTH", 0)
    decoder = TypeDecoder(memoryview(fx.conformant_struct(fx.carray(element_size=2))), False)
    with pytest.raises(LimitError):
        decoder.decode(0)
    assert decoder.incomplete_structs == []


# --- regression: element size of an embedded struct element (A-A8) -----------------------------------------


def test_array_of_embedded_structs_uses_the_struct_memory_size():
    head = bytes([fx.FC_BOGUS_ARRAY, 0x07]) + struct.pack("<H", 0) + fx.correlation(fx.FC_ULONG, 0)
    head += b"\xff\xff\xff\xff"
    element = bytes([0x4C, 0x00]) + struct.pack("<h", 2)  # -> the struct right after
    inner = fx.conformant_struct(fx.carray(element_size=2), memory_size=0x40)
    array = _decode(head + element + inner)
    assert array.element_fc == "FC_CSTRUCT" and array.element_size == 0x40
    from ndr_count_invariant.core.invariants import array_findings

    wraps = [f for f in array_findings(array) if f.invariant == "size-multiply-wrap"]
    assert wraps and wraps[0].severity == "high" and wraps[0].element_size == 0x40


def test_array_of_embedded_simple_elements_uses_their_size():
    tfs = (bytes([fx.FC_BOGUS_ARRAY, 0x07]) + struct.pack("<H", 0) + fx.correlation(fx.FC_ULONG, 0)
           + b"\xff\xff\xff\xff" + bytes([0x4C, 0x00]) + struct.pack("<h", 2) + bytes([fx.FC_HYPER]))
    assert _decode(tfs).element_size == 8


# --- regression: decoder budget and cancellation (A-A7) -----------------------------------------------------


def test_decoder_limit_and_tick(monkeypatch):
    chain = bytes([0x4C, 0x00]) + struct.pack("<h", 2)
    tfs = chain * 4 + bytes([fx.FC_ULONG])
    with pytest.raises(LimitError):
        TypeDecoder(memoryview(tfs), False, limit=2).decode(0)
    limited = TypeDecoder(memoryview(tfs), False, limit=0)
    assert limited.exhausted and limited.cap == 0
    monkeypatch.setattr(fmt, "_DECODE_TICK", 1)
    calls = []
    TypeDecoder(memoryview(tfs), False, tick=lambda: calls.append(1)).decode(0)
    assert len(calls) == 5

    from ndr_count_invariant.core.errors import AnalysisCancelled

    def stop():
        raise AnalysisCancelled("stop")

    decoder = TypeDecoder(memoryview(tfs), False, tick=stop)
    with pytest.raises(AnalysisCancelled):
        decoder.decode(0)
    assert decoder._seen == {}  # nothing left half-decoded



# --- 16-byte correlation descriptors (HasRangeOnConformance) ----------------------------------------------


def test_read_correlation_sixteen_byte_layout_with_and_without_a_range():
    reader = ByteReader(memoryview(fx.correlation16(fx.FC_ULONG, -8, valid=1, low=0, high=1000) + b"\xaa"))
    corr = read_correlation(reader, robust=True, size=16)
    assert reader.pos == 16 and corr.robust and corr.offset == -8 and corr.value_fc == "FC_ULONG"
    assert (corr.range_min, corr.range_max) == (0, 1000) and "(range 0 to 1000)" in corr.describe()
    reader = ByteReader(memoryview(fx.correlation16(fx.FC_ULONG, 4)))
    corr = read_correlation(reader, robust=True, size=16)
    assert reader.pos == 16 and corr.range_min is None and corr.range_max is None
    assert fmt.corr_size_for(False, True) == 4 and fmt.corr_size_for(True) == 6 and fmt.corr_size_for(True, True) == 16


def test_sixteen_byte_descriptors_are_not_misread_as_fc_zero():
    tfs = fx.spoolsv_like_bogus_array()
    array = TypeDecoder(memoryview(tfs), True, corr_size=16).decode(0)
    assert array.conformance.value_fc == "FC_ULONG" and array.conformance.offset == -8
    assert array.variance is None and array.element_size == 8
    # Read with the 6-byte layout the zero range tail becomes a bogus "normal FC_ZERO at offset 0" variance.
    misread = TypeDecoder(memoryview(tfs), True, corr_size=6).decode(0)
    assert misread.variance is not None and misread.variance.value_fc == "FC_ZERO"


def test_an_unknown_corr_size_falls_back_to_the_robust_flag():
    assert TypeDecoder(memoryview(b"\x08"), True, corr_size=5).corr_size == 6
    assert TypeDecoder(memoryview(b"\x08"), False).corr_size == 4


def test_decode_proc_reads_range_on_conformance_and_stack_offsets():
    one = fx._proc([(fx.IN_PARAM | fx.BASETYPE, 8, fx.FC_LONG), (fx.IN_PARAM | fx.SIMPLE_REF, 16, 0x20)],
                   extensions=bytes([0x41]) + bytes(7))
    proc = decode_proc(memoryview(one), 0, is64=True)
    assert proc.has_new_corr and proc.has_range_on_conformance
    assert [p.stack_offset for p in proc.params] == [8, 16]


# --- sized conformant strings ------------------------------------------------------------------------------


def test_sized_conformant_strings_decode_as_counted_arrays():
    wide = bytes([0x25, fmt.FC_STRING_SIZED]) + fx.correlation(fx.FC_ULONG, 16, corr_type=0x20)
    array = _decode(wide)
    assert isinstance(array, ArrayType) and array.fc == "FC_C_WSTRING" and array.element_size == 2
    assert array.element_fc == "FC_WCHAR" and array.conformance.kind == "top-level" and array.variance is None
    narrow = _decode(bytes([0x22, fmt.FC_STRING_SIZED]) + fx.correlation(fx.FC_ULONG, 8))
    assert narrow.fc == "FC_C_CSTRING" and narrow.element_size == 1
    # Without FC_STRING_SIZED the string is unsized (terminated), not a counted array.
    assert isinstance(_decode(bytes([0x25, fx.FC_PAD])), SimpleType)


# --- embedded pointees: complex-struct members, FC_PP layouts and union arms -------------------------------


def test_bogus_struct_pointer_layout_reaches_the_buffer_array():
    tfs = fx.unicode_string_type()
    decoder = TypeDecoder(memoryview(tfs), False)
    result = decoder.decode(0)
    assert isinstance(result, StructType) and result.conformance is None and result.array_offset == -1
    arrays = [r for r in decoder.counted if isinstance(r, ArrayType)]
    assert len(arrays) == 1 and arrays[0].fc == "FC_CVARRAY" and arrays[0].element_size == 2
    assert arrays[0].conformance.offset == 2 and arrays[0].variance.offset == 0
    assert decoder.incomplete_pointees == []


def test_bogus_struct_embedded_complex_members_are_followed():
    inner = fx.carray(element_size=8, conf_offset=4)
    members = bytes([fx.FC_LONG, 0x4C, 0x00]) + struct.pack("<h", 2 + 1) + bytes([fx.FC_END])  # -> after FC_END
    tfs = bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<hh", 0, 0) + members + inner
    decoder = TypeDecoder(memoryview(tfs), False)
    decoder.decode(0)
    assert {(r.fc, r.offset) for r in decoder.counted if isinstance(r, ArrayType)} == {("FC_CARRAY", 14)}


def test_a_malformed_member_layout_is_recorded_not_fatal():
    tfs = bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<hh", 0, 0) + bytes([0xEE])
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), StructType) and decoder.incomplete_pointees == [0]


def test_a_pointer_layout_entry_that_is_not_a_pointer_stops_the_walk():
    members = bytes([fmt.FC_POINTER, fmt.FC_POINTER, fx.FC_END, fx.FC_PAD])
    layout = bytes([fx.FC_LONG, 0x00, 0x00, 0x00]) + bytes([0x12, 0x00]) + struct.pack("<h", 2) + fx.carray(8)
    tfs = (bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<hh", 0, 2 + len(members))
           + members + layout)
    decoder = TypeDecoder(memoryview(tfs), False)
    decoder.decode(0)
    assert decoder.incomplete_pointees == [0] and not [r for r in decoder.counted if isinstance(r, ArrayType)]


def _pp_no_repeat(target_delta: int) -> bytes:
    """``FC_PP FC_PAD FC_NO_REPEAT FC_PAD mem buf <FC_UP 00 offset> FC_END``; ``target_delta`` from the offset field."""
    return (bytes([fmt.FC_PP, fx.FC_PAD, fmt.FC_NO_REPEAT, fx.FC_PAD]) + struct.pack("<HH", 0, 0)
            + bytes([0x12, 0x00]) + struct.pack("<h", target_delta) + bytes([fx.FC_END]))


def test_pointer_struct_pp_layout_is_followed():
    # FC_PSTRUCT: header(4) | pointer layout(13) | members FC_LONG FC_LONG FC_END | the pointee array.
    members = bytes([fx.FC_LONG, fx.FC_LONG, fx.FC_END])
    field_at = 4 + 10  # the pointer description's offset field inside the layout
    array_at = 4 + 13 + len(members)
    tfs = bytes([0x16, 0x03]) + struct.pack("<H", 8) + _pp_no_repeat(array_at - field_at) + members + fx.carray(8)
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), StructType)
    assert [r.offset for r in decoder.counted if isinstance(r, ArrayType)] == [array_at]


def test_conformant_pointer_struct_pp_layout_is_followed():
    # FC_CPSTRUCT: header(4) array offset(2) | pointer layout(13) | members | its conformant array | the pointee.
    members = bytes([fx.FC_LONG, fx.FC_END])
    own_array_at = 6 + 13 + len(members)
    pointee_at = own_array_at + len(fx.carray(2))
    field_at = 6 + 10
    tfs = (bytes([0x18, 0x03]) + struct.pack("<H", 8) + struct.pack("<h", own_array_at - 4)
           + _pp_no_repeat(pointee_at - field_at) + members + fx.carray(2) + fx.carray(8, conf_offset=12))
    decoder = TypeDecoder(memoryview(tfs), False)
    struct_record = decoder.decode(0)
    assert struct_record.array_offset == own_array_at and struct_record.element_size == 2
    assert {r.offset for r in decoder.counted if isinstance(r, ArrayType)} == {own_array_at, pointee_at}
    assert decoder.enclosing == {own_array_at: ("FC_CPSTRUCT", 0)}


@pytest.mark.parametrize("repeat", ["fixed", "variable"])
def test_array_pp_repeat_layouts_are_followed_and_the_element_is_read_after_them(repeat):
    head = bytes([fx.FC_CARRAY, 0x07]) + struct.pack("<H", 8) + fx.correlation(fx.FC_ULONG, 0)
    if repeat == "fixed":
        entry = bytes([fmt.FC_FIXED_REPEAT, fx.FC_PAD]) + struct.pack("<HHHH", 2, 8, 0, 1)
    else:
        entry = bytes([fmt.FC_VARIABLE_REPEAT, 0x49]) + struct.pack("<HHH", 8, 0, 1)
    pp_head = bytes([fmt.FC_PP, fx.FC_PAD]) + entry + struct.pack("<HH", 0, 0)
    field_at = len(head) + len(pp_head) + 2
    tail = bytes([fx.FC_END, fx.FC_HYPER, fx.FC_END])
    pointee_at = field_at + 2 + len(tail)
    tfs = head + pp_head + bytes([0x12, 0x00]) + struct.pack("<h", pointee_at - field_at) + tail + fx.carray(4)
    decoder = TypeDecoder(memoryview(tfs), False)
    array = decoder.decode(0)
    assert array.element_fc == "FC_HYPER" and array.element_size == 8
    assert pointee_at in {r.offset for r in decoder.counted if isinstance(r, ArrayType)}


def test_a_malformed_pp_layout_is_recorded_and_the_array_kept():
    tfs = (bytes([fx.FC_CARRAY, 0x07]) + struct.pack("<H", 8) + fx.correlation(fx.FC_ULONG, 0)
           + bytes([fmt.FC_PP, fx.FC_PAD, 0x77]))
    decoder = TypeDecoder(memoryview(tfs), False)
    array = decoder.decode(0)
    assert array.element_size == 8 and array.element_fc == "" and decoder.incomplete_pointees == [0]


def test_bogus_array_of_pointers_follows_each_pointee():
    head = (bytes([fx.FC_BOGUS_ARRAY, 0x07]) + struct.pack("<H", 0) + fx.correlation(fx.FC_ULONG, 0)
            + b"\xff\xff\xff\xff")
    field_at = len(head) + 2
    tfs = head + bytes([0x12, 0x00]) + struct.pack("<h", 2 + 1) + bytes([fx.FC_END]) + fx.carray(8)
    decoder = TypeDecoder(memoryview(tfs), False)
    array = decoder.decode(0)
    assert array.element_fc == "FC_UP" and (field_at + 3) in {r.offset for r in decoder.counted}


def _arms(arm_target_delta_from: int, target: int) -> bytes:
    return struct.pack("<h", target - arm_target_delta_from)


def test_encapsulated_union_arms_are_followed():
    # 2a switch memsize<2> arms<2> | case 1 -> pointer | case 2 -> inline FC_LONG | default: empty | pointer | array
    head = bytes([0x2A, 0x08]) + struct.pack("<HH", 8, 2)
    arm1_field = len(head) + 4
    arm2_field = arm1_field + 2 + 4
    default_field = arm2_field + 2
    pointer_at = default_field + 2
    array_at = pointer_at + 4
    tfs = (head + struct.pack("<I", 1) + _arms(arm1_field, pointer_at)
           + struct.pack("<I", 2) + bytes([fx.FC_LONG, 0x80]) + struct.pack("<H", 0)
           + bytes([0x12, 0x00]) + struct.pack("<h", array_at - (pointer_at + 2)) + fx.carray(8))
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), SimpleType)
    assert [r.offset for r in decoder.counted] == [array_at] and decoder.incomplete_pointees == []


@pytest.mark.parametrize("corr_size", [4, 6, 16])
def test_non_encapsulated_union_reads_its_switch_descriptor_and_arms(corr_size):
    descriptor = {4: fx.correlation(fx.FC_ULONG, 0), 6: fx.correlation(fx.FC_ULONG, 0, robust=True),
                  16: fx.correlation16(fx.FC_ULONG, 0)}[corr_size]
    head = bytes([0x2B, 0x09]) + descriptor
    field = len(head)
    arms_at = field + 2
    arm_field = arms_at + 4 + 4
    array_at = arm_field + 2 + 2
    tfs = (head + struct.pack("<h", arms_at - field) + struct.pack("<HH", 8, 1) + struct.pack("<I", 7)
           + struct.pack("<h", array_at - arm_field) + struct.pack("<H", 0xFFFF)
           + bytes([fx.FC_CARRAY, 0x03]) + struct.pack("<H", 8) + descriptor + bytes([fx.FC_ULONG]))
    decoder = TypeDecoder(memoryview(tfs), corr_size > 4, corr_size=corr_size)
    decoder.decode(0)
    assert [r.offset for r in decoder.counted] == [array_at]


def test_a_truncated_union_is_recorded_not_fatal():
    decoder = TypeDecoder(memoryview(bytes([0x2A, 0x08]) + struct.pack("<HH", 8, 5)), False)
    assert isinstance(decoder.decode(0), SimpleType) and decoder.incomplete_pointees == [0]


def test_a_self_referencing_struct_pointer_terminates():
    members = bytes([fmt.FC_POINTER, fx.FC_END, fx.FC_PAD])
    layout_at = 8 + len(members)
    tfs = (bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 8) + struct.pack("<hh", 0, layout_at - 6)
           + members + bytes([0x12, 0x00]) + struct.pack("<h", -(layout_at + 2)))  # FC_UP -> the struct itself
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), StructType) and decoder.incomplete_pointees == []


def test_a_work_cap_inside_a_pointee_walk_still_propagates(monkeypatch):
    monkeypatch.setattr(fmt, "MAX_DEPTH", 1)
    decoder = TypeDecoder(memoryview(fx.unicode_string_type()), False)
    with pytest.raises(LimitError):
        decoder.decode(0)


def test_pointer_members_without_a_pointer_layout_are_recorded():
    members = bytes([fx.FC_LONG, fmt.FC_POINTER, fx.FC_END])
    tfs = bytes([fx.FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<hh", 0, 0) + members
    decoder = TypeDecoder(memoryview(tfs), False)
    assert isinstance(decoder.decode(0), StructType) and decoder.incomplete_pointees == [0]
