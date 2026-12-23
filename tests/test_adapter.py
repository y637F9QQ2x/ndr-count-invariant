"""The Binary Ninja glue layer (run against the fake API)."""

from __future__ import annotations

import binaryninja as bn

import ndrfixtures as fx
from ndr_count_invariant import bn_adapter as adapter
from ndr_count_invariant.core.analyze import analyze_bytes


def test_log_ui_and_messages():
    adapter.log("info", "hello")
    assert bn.LOG and bn.LOG[-1][0] == "info"
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    adapter.show_message("T", "body", warning=True)
    assert bn.MESSAGES and bn.MESSAGES[-1][0] == "T"
    adapter.show_message("T", "err", error=True)
    adapter.show_message("T", "ok")


def test_show_report_prefers_the_view():
    bv = bn.BinaryView(b"\x00" * 16)
    adapter.show_report(bv, "T", "md", "txt")
    assert bn.REPORTS[-1][0] is bv
    adapter.show_report(None, "T", "md", "txt")
    assert bn.REPORTS[-1][0] is None


def test_file_name_uses_display_name_then_filename():
    bv = bn.BinaryView(b"\x00" * 4, filename="C:/x/y/rpcss.dll")
    assert adapter.file_name(bv) == "rpcss.dll"


def test_image_bytes_from_raw_view():
    pe = fx.simple_image()
    bv = bn.BinaryView(b"\x00" * 8, raw=pe)
    assert adapter.image_bytes(bv)[:2] == b"MZ"


def test_image_bytes_fallback_to_the_view():
    pe = fx.simple_image()
    bv = bn.BinaryView(pe, start=0, raw=b"")  # empty raw view: fall back to the view bytes
    assert adapter.image_bytes(bv)[:2] == b"MZ"
    bv2 = bn.BinaryView(pe, start=0)  # no raw view at all
    assert adapter.image_bytes(bv2)[:2] == b"MZ"


def _mapped_view(image, base=None):
    """A view that maps ``image``'s sections as a PE loader does, at the header ImageBase or at ``base``."""
    segments = [bn.Segment(start, length, data_length=data_length, data_offset=data_offset)
                for start, length, data_offset, data_length in fx.pe_segments(image, base)]
    return bn.BinaryView(b"\x00" * 16, raw=image, segments=segments)


def test_comment_interfaces_writes_and_is_idempotent():
    report = analyze_bytes(fx.simple_image())
    bv = _mapped_view(fx.simple_image())
    count = adapter.comment_interfaces(bv, report)
    assert count == len(report.interfaces)
    va = report.interfaces[0].va
    assert "[ndr-count-invariant]" in bv.get_comment_at(va)
    assert adapter.comment_interfaces(bv, report) == 0  # already written: nothing changes


def test_comment_interfaces_keeps_other_comment_text():
    report = analyze_bytes(fx.simple_image())
    bv = _mapped_view(fx.simple_image())
    va = report.interfaces[0].va
    bv.set_comment_at(va, "user note")
    adapter.comment_interfaces(bv, report)
    assert "user note" in bv.get_comment_at(va) and "[ndr-count-invariant]" in bv.get_comment_at(va)


def test_comment_interfaces_follow_a_rebased_view():
    """B-B1: the comment goes to the view's address of the interface, not to header ImageBase + RVA."""
    image = fx.simple_image()
    report = analyze_bytes(image)
    item = report.interfaces[0]
    rebased = 0x180000000
    bv = _mapped_view(image, base=rebased)
    assert adapter.comment_interfaces(bv, report) == 1
    expected = rebased + (item.va - fx.IMAGE_BASE_64)
    assert expected != item.va
    assert "[ndr-count-invariant]" in bv.get_comment_at(expected)
    assert bv.get_comment_at(item.va) == ""  # nothing lands on the stale header address


def test_comment_interfaces_skips_an_unmapped_interface_with_a_warning():
    report = analyze_bytes(fx.simple_image())
    bv = bn.BinaryView(b"\x00" * 16)  # no file-backed segment holds the interface
    assert adapter.comment_interfaces(bv, report) == 0
    assert bv.comments == {}
    assert any(level == "warn" and "not mapped" in text for level, text, _logger in bn.LOG)


def test_comment_counts_are_per_interface_not_per_uuid():
    """B-B2: two interfaces with the same UUID each get only their own findings counted."""
    fixed = bytes([0x1D, 0x03, 0x40, 0x00, fx.FC_ULONG])  # FC_SMFARRAY: no correlations, no findings
    image = fx.build_pe([(fx.carray(element_size=8), [fx.proc([0])]), (fixed, [fx.proc([0])])])
    report = analyze_bytes(image)
    assert len(report.interfaces) == 2 and report.interfaces[0].uuid == report.interfaces[1].uuid
    assert report.findings and {f.interface_offset for f in report.findings} == {report.interfaces[0].file_offset}
    bv = _mapped_view(image)
    assert adapter.comment_interfaces(bv, report) == 2
    first, second = report.interfaces
    first_comment = bv.get_comment_at(first.va)
    second_comment = bv.get_comment_at(second.va)
    assert f": {len(report.findings)} potential" in first_comment
    assert ": 0 potential" in second_comment


def test_image_bytes_cap_is_reported_not_silent():
    pe = fx.simple_image()
    bv = bn.BinaryView(b"\x00" * 8, raw=pe)
    notes = []
    data = adapter.image_bytes(bv, max_bytes=0x100, notes=notes)
    assert len(data) == 0x100 and len(notes) == 1
    assert f"at least {len(pe) - 0x100} bytes were not analysed" in notes[0]
    adapter.image_bytes(bv, max_bytes=0x100, notes=notes)
    assert len(notes) == 1  # the same cut is noted once
    # Without a notes list the cut is logged as a warning instead.
    adapter.image_bytes(bv, max_bytes=0x100)
    assert any(level == "warn" and "read cap" in text for level, text, _logger in bn.LOG)
    # A view within the cap adds nothing.
    quiet = []
    adapter.image_bytes(bv, notes=quiet)
    assert quiet == []


def _failing_read(addr, length):
    raise RuntimeError("read failed")


def test_a_failed_read_adds_no_cap_note():
    pe = fx.simple_image()
    bv = bn.BinaryView(pe, start=0)
    bv.read = _failing_read
    notes = []
    assert adapter.image_bytes(bv, max_bytes=0x100, notes=notes) == b""
    assert notes == []


def test_only_the_returned_views_cap_note_is_kept():
    pe = fx.simple_image()
    own = pe + bytes(0x200)  # a different length, so each view's cap note differs
    bv = bn.BinaryView(own, start=0, raw=pe)
    bv.file.raw.read = _failing_read  # the Raw view fails: the view's own bytes are used
    notes = []
    data = adapter.image_bytes(bv, max_bytes=0x100, notes=notes)
    assert len(data) == 0x100 and len(notes) == 1 and f"the view is {len(own)} bytes" in notes[0]
    raw_ok = bn.BinaryView(b"\x00" * 0x400, start=0, raw=pe)  # the Raw view is used: only its note is kept
    notes = []
    data = adapter.image_bytes(raw_ok, max_bytes=0x100, notes=notes)
    assert data[:2] == b"MZ" and len(notes) == 1 and f"the view is {len(pe)} bytes" in notes[0]
