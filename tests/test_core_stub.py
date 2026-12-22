"""Locating interfaces and resolving the NDR format-string chain."""

from __future__ import annotations

import struct

import pytest

import ndrfixtures as fx
from ndr_count_invariant.core.pe import parse_pe
from ndr_count_invariant.core.stub import NDR20_SIGNATURE, format_guid, iter_signatures, locate


def test_format_guid():
    raw = bytes(range(16))
    assert format_guid(raw) == "03020100-0504-0706-0809-0a0b0c0d0e0f"
    assert format_guid(b"\x00" * 8) == ""


def test_iter_signatures_finds_all_and_none():
    data = b"xx" + NDR20_SIGNATURE + b"yy" + NDR20_SIGNATURE
    assert list(iter_signatures(data, NDR20_SIGNATURE)) == [2, 2 + len(NDR20_SIGNATURE) + 2]
    assert list(iter_signatures(b"nothing here", NDR20_SIGNATURE)) == []


def test_iter_signatures_across_windows(monkeypatch):
    import ndr_count_invariant.core.stub as stub

    monkeypatch.setattr(stub, "_SEARCH_WINDOW", 4)
    data = b"\x00" * 10 + NDR20_SIGNATURE + b"\x00" * 10
    assert list(iter_signatures(data, NDR20_SIGNATURE)) == [10]


def test_locate_resolves_an_ndr20_interface():
    pe = parse_pe(fx.simple_image(is64=True))
    found = locate(pe)
    assert len(found) == 1
    interface = found[0]
    assert interface.syntax == "NDR20" and interface.decoded and interface.proc_count == 1
    assert interface.uuid == "03020100-0504-0706-0809-0a0b0c0d0e0f" and interface.version == "1.0"
    assert interface.type_string is not None and interface.fmt_offsets


def test_locate_on_32bit():
    pe = parse_pe(fx.simple_image(is64=False))
    found = locate(pe)
    assert found and found[0].decoded


def test_locate_detects_ndr64_without_decoding():
    pe = parse_pe(fx.build_pe([(fx.carray(8), [fx.proc([0])])], syntaxes=[fx.NDR64_SYNTAX]))
    found = locate(pe)
    assert len(found) == 1 and found[0].syntax == "NDR64" and not found[0].decoded
    assert "NDR64" in found[0].note


def test_locate_multiple_interfaces():
    image = fx.build_pe([(fx.carray(8), [fx.proc([0])]), (fx.cvarray(4, 0, 4), [fx.proc([0])])])
    found = locate(parse_pe(image))
    assert len(found) == 2 and all(i.decoded for i in found)


def _bare_interface(length=0x60, interp=0):
    iface = bytearray(0x60)
    struct.pack_into("<I", iface, 0, length)
    iface[4:24] = fx.SAMPLE_UUID + struct.pack("<HH", 1, 0)
    iface[24:44] = fx.NDR20_SYNTAX
    struct.pack_into("<Q", iface, 0x50, interp)
    return fx._dos_and_headers(True, bytes(iface))


def test_locate_reports_unresolved_chain():
    found = locate(parse_pe(_bare_interface(interp=0)))
    assert len(found) == 1 and not found[0].decoded and "could not be resolved" in found[0].note


def test_locate_rejects_an_implausible_length():
    assert locate(parse_pe(_bare_interface(length=0x10))) == []


def test_locate_polls_cancellation_during_resolution():
    from ndr_count_invariant.core.errors import AnalysisCancelled

    pe = parse_pe(fx.simple_image(is64=True))

    def tick():
        raise AnalysisCancelled("stop")

    with pytest.raises(AnalysisCancelled):
        locate(pe, tick)


def test_locate_polls_each_offset_window(monkeypatch):
    import ndr_count_invariant.core.stub as stub
    from ndr_count_invariant.core.errors import AnalysisCancelled

    monkeypatch.setattr(stub, "_LOOP_TICK", 1)
    image = fx.build_pe([(fx.carray(8), [fx.proc([0]), fx.proc([0]), fx.proc([0])])])
    pe = parse_pe(image)
    calls = {"n": 0}

    def tick():
        calls["n"] += 1
        if calls["n"] >= 2:
            raise AnalysisCancelled("stop")

    with pytest.raises(AnalysisCancelled):
        locate(pe, tick)
    assert calls["n"] >= 2


def test_locate_warns_when_the_interface_cap_is_hit(monkeypatch):
    import ndr_count_invariant.core.stub as stub

    monkeypatch.setattr(stub, "MAX_INTERFACES", 1)
    image = fx.build_pe([(fx.carray(8), [fx.proc([0])]), (fx.cvarray(4, 0, 4), [fx.proc([0])])])
    warnings = []
    found = locate(parse_pe(image), warnings=warnings)
    assert len(found) == 1
    assert any("at least 1 interface" in w for w in warnings)


def test_locate_warns_when_the_scan_cap_is_hit(monkeypatch):
    import ndr_count_invariant.core.stub as stub

    monkeypatch.setattr(stub, "MAX_SCAN_BYTES", 8)
    warnings = []
    locate(parse_pe(fx.simple_image(is64=True)), warnings=warnings)
    assert any("scan cap" in w for w in warnings)


# --- reviewed improvements (2026-12-23) -----------------------------------------------------------------------


def test_iter_signatures_honours_bounds_and_yields_absolute_offsets():
    data = NDR20_SIGNATURE + b"--" + NDR20_SIGNATURE + b"--" + NDR20_SIGNATURE
    step = len(NDR20_SIGNATURE) + 2
    assert list(iter_signatures(data, NDR20_SIGNATURE, start=1)) == [step, 2 * step]
    assert list(iter_signatures(data, NDR20_SIGNATURE, start=1, end=2 * step + 4)) == [step]
    assert list(iter_signatures(data, NDR20_SIGNATURE, start=0, end=0)) == []


def test_a_whole_buffer_memoryview_is_searched_in_place():
    from ndr_count_invariant.core.stub import _backing_bytes

    raw = b"abc" + NDR20_SIGNATURE
    assert _backing_bytes(memoryview(raw)) is raw
    sliced = memoryview(raw)[1:]
    assert _backing_bytes(sliced) == raw[1:] and _backing_bytes(sliced) is not raw
    assert list(iter_signatures(memoryview(raw), NDR20_SIGNATURE)) == [3]


def test_locate_does_not_copy_sections(monkeypatch):
    import ndr_count_invariant.core.stub as stub

    pe = parse_pe(fx.simple_image(is64=True))
    seen = []
    real = stub.iter_signatures

    def spy(data, *args, **kwargs):
        seen.append(data)
        return real(data, *args, **kwargs)

    monkeypatch.setattr(stub, "iter_signatures", spy)
    assert len(locate(pe)) == 1
    assert seen and all(data is pe.data.obj for data in seen)


@pytest.mark.parametrize("length", [0x44, 0x5F, 0x61, 0x80, 0x10B])
def test_locate_requires_the_exact_64bit_interface_length(length):
    assert locate(parse_pe(_bare_interface(length=length))) == []


def test_locate_requires_the_exact_32bit_interface_length():
    image = bytearray(fx.simple_image(is64=False))
    at = image.find(struct.pack("<I", 0x44) + fx.SAMPLE_UUID)
    assert at > 0 and locate(parse_pe(bytes(image)))
    struct.pack_into("<I", image, at, 0x60)
    assert locate(parse_pe(bytes(image))) == []


def test_a_client_interface_is_labelled_as_such():
    from ndr_count_invariant.core.stub import CLIENT_INTERFACE_NOTE

    mapped = fx.IMAGE_BASE_64 + fx.SECTION_RVA  # any mapped address stands in for a MIDL_STUBLESS_PROXY_INFO
    found = locate(parse_pe(_bare_interface(interp=mapped)))
    assert len(found) == 1 and not found[0].decoded and found[0].note == CLIENT_INTERFACE_NOTE
    # An InterpreterInfo that is not mapped is a broken chain, not a client interface.
    found = locate(parse_pe(_bare_interface(interp=0x7FF000000000)))
    assert "could not be resolved" in found[0].note


def test_server_routine_addresses_are_read_per_procedure():
    for is64, base in ((True, fx.IMAGE_BASE_64), (False, fx.IMAGE_BASE_32)):
        blob = fx._Blob(base)
        fx.build_interface(blob, fx.carray(8), [fx.proc([0]), fx.proc([0]), fx.proc([0])], is64,
                           routines=[base + 0x5000, 0, base + 0x5200])
        found = locate(parse_pe(fx._dos_and_headers(is64, bytes(blob.buf))))
        assert found[0].handlers == (base + 0x5000, 0, base + 0x5200)
