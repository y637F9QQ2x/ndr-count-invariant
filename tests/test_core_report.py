"""Rendering reports as Markdown, plain text and JSON."""

from __future__ import annotations

import ndrfixtures as fx
from ndr_count_invariant.core.analyze import analyze_bytes
from ndr_count_invariant.core.model import Finding, Interface, Report
from ndr_count_invariant.core.report import (export_json, invariant_title, markdown_report, md_escape, plain,
                                             plaintext_report, summary_line)


def _report():
    return analyze_bytes(fx.simple_image(is64=True))


def test_md_escape_handles_specials_and_control():
    assert md_escape("a|b`c") == "a\\|b\\`c"
    assert md_escape("x\ny") == "x\\x0ay"


def test_plain_cuts_and_escapes():
    assert plain("a\x00b") == "a\\x00b"
    assert plain("x" * 300).endswith("...") and len(plain("x" * 300)) == 259


def test_invariant_title_known_and_unknown():
    assert "overflow" in invariant_title("size-multiply-wrap")
    assert invariant_title("made-up") == "made-up"


def test_summary_line_pe_and_non_pe():
    assert "RPC/COM interfaces" in summary_line(_report(), "sample.dll")
    assert "not a PE" in summary_line(analyze_bytes(b"junk"), "x.bin")


def test_markdown_report_has_every_section():
    text = markdown_report(_report(), "Title", "sample.dll")
    assert "## Interfaces" in text and "## Potential invariant violations" in text
    assert "## Invariants checked" in text and "| Severity |" in text
    assert "size-multiply-wrap" in text


def test_markdown_report_for_a_non_pe():
    text = markdown_report(analyze_bytes(b"junk"), "T", "x.bin")
    assert "not a PE" in text and "## Potential invariant violations" not in text


def test_plaintext_report_pe_and_non_pe():
    text = plaintext_report(_report(), "Title", "sample.dll")
    assert "Potential invariant violations:" in text and "NDR20" in text
    assert text.endswith("\n")
    assert "not a PE" in plaintext_report(analyze_bytes(b"junk"), "T", "x.bin")


def test_truncated_and_warnings_render():
    finding = Finding("size-multiply-wrap", "high", "u", 1, 0, "FC_CARRAY", 0, 8, "detail")
    interface = Interface("u", "1.0", "NDR20", 0x1000, 0, True, 1, "")
    report = Report("pe", 64, interfaces=(interface,), findings=(finding,), warnings=("careful",), truncated=True)
    md = markdown_report(report, "T", "n")
    assert "at least 1 findings" in md and "careful" in md
    text = plaintext_report(report, "T", "n")
    assert "at least 1 findings" in text and "Warnings:" in text


def test_interface_rows_put_decoded_first():
    decoded = Interface("bbbb", "1.0", "NDR20", 0x20, 0, True, 1, "")
    undecoded = Interface("aaaa", "1.0", "NDR64", 0x10, 0, False, 0, "note")
    report = Report("pe", 64, interfaces=(undecoded, decoded))
    text = plaintext_report(report, "T", "n")
    assert text.index("bbbb") < text.index("aaaa")


def test_output_cap_is_enforced_and_marked(monkeypatch):
    import ndr_count_invariant.core.report as rpt

    monkeypatch.setattr(rpt, "MAX_OUTPUT_BYTES", 200)
    md = markdown_report(_report(), "Title", "sample.dll")
    assert len(md) <= 200 and "output capped" in md
    text = plaintext_report(_report(), "Title", "sample.dll")
    assert len(text) <= 200 and "output capped" in text


def test_export_json_round_trips():
    data = export_json(_report())
    assert data["tool"] == "ndr-count-invariant" and data["format"] == "pe" and data["bits"] == 64
    assert data["interfaces"] and data["findings"]
    assert set(data["findings"][0]) == {"invariant", "severity", "interface", "proc", "param", "type_fc",
                                        "type_offset", "element_size", "detail"}
    assert "stats" in data and data["truncated"] is False


def test_export_json_interfaces_carry_server_routine_addresses():
    interface = Interface("u", "1.0", "NDR20", 0x1000, 0, True, 2, "", handlers=(0x140005000, 0))
    data = export_json(Report("pe", 64, interfaces=(interface,)))
    assert data["interfaces"][0]["handlers"] == [0x140005000, 0]
    assert export_json(_report())["interfaces"][0]["handlers"] == []
