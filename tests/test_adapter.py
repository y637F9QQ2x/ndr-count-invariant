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


def test_comment_interfaces_writes_and_is_idempotent():
    report = analyze_bytes(fx.simple_image())
    bv = bn.BinaryView(b"\x00" * 16)
    count = adapter.comment_interfaces(bv, report)
    assert count == len(report.interfaces)
    va = report.interfaces[0].va
    assert "[ndr-count-invariant]" in bv.get_comment_at(va)
    assert adapter.comment_interfaces(bv, report) == 0  # already written: nothing changes


def test_comment_interfaces_keeps_other_comment_text():
    report = analyze_bytes(fx.simple_image())
    bv = bn.BinaryView(b"\x00" * 16)
    va = report.interfaces[0].va
    bv.set_comment_at(va, "user note")
    adapter.comment_interfaces(bv, report)
    assert "user note" in bv.get_comment_at(va) and "[ndr-count-invariant]" in bv.get_comment_at(va)
