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
    pointer_inline = bytes([0x12, 0x08]) + arr  # FC_UP, flags, then an inline array
    decoder = TypeDecoder(memoryview(pointer_inline), False)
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
