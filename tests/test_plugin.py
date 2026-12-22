"""The plugin commands and background tasks (run against the fake API)."""

from __future__ import annotations

import json

import binaryninja as bn

import ndrfixtures as fx
from ndr_count_invariant import plugin
from ndr_count_invariant.plugin import AnalyzeTask, CommentTask, ExportTask, Options


def _view():
    image = fx.simple_image(is64=True)
    segments = [bn.Segment(start, length, data_length=data_length, data_offset=data_offset)
                for start, length, data_offset, data_length in fx.pe_segments(image)]
    return bn.BinaryView(b"\x00" * 16, raw=image, segments=segments)


def test_options_defaults_without_registered_settings():
    options = Options.from_settings()
    assert options.scan_fallback and options.show_report
    assert options.analysis_options().scan_fallback


def test_options_read_from_settings():
    plugin._register_settings()
    settings = bn.Settings()
    settings.set_bool("ndr_count_invariant.scanFallback", False)
    assert not Options.from_settings().scan_fallback


def test_analyze_task_reports():
    task = AnalyzeTask(_view())
    task.start()
    assert task.completed and task.report.findings
    assert bn.REPORTS and "Potential invariant violations" in bn.REPORTS[-1][2]


def test_comment_task_annotates_interfaces():
    bv = _view()
    task = CommentTask(bv)
    task.start()
    assert task.completed and task.count == len(task.report.interfaces)


def test_comment_task_on_a_non_pe_is_quiet():
    task = CommentTask(bn.BinaryView(b"not a pe"))
    task.start()
    assert not task.completed and task.count == 0
    assert bn.LOG and any("nothing was commented" in t for _l, t, _g in bn.LOG)


def test_export_task_writes_json(tmp_path):
    out = tmp_path / "findings.json"
    task = ExportTask(_view(), str(out))
    task.start()
    assert task.completed and out.is_file()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tool"] == "ndr-count-invariant" and data["findings"]


def test_export_task_reports_a_write_error():
    task = ExportTask(_view(), "")  # an empty path cannot be written
    task.start()
    assert not task.completed


def test_commands_are_registered_once():
    plugin._REGISTERED = False  # the module global is sticky across tests in one process
    plugin.register()
    names = {c["name"] for c in bn.PluginCommand.registered}
    assert f"{plugin.MENU}\\Check NDR Invariants" in names
    before = list(bn.PluginCommand.registered)
    plugin.register()
    assert bn.PluginCommand.registered == before


def test_show_report_can_be_disabled():
    task = AnalyzeTask(_view(), Options(scan_fallback=True, show_report=False))
    task.start()
    reports_before = len(bn.REPORTS)
    assert task.completed
    assert len(bn.REPORTS) == reports_before  # no report shown


def test_show_report_setting_matches_the_commands_that_show_one(tmp_path):
    """D-D2: Export writes JSON and shows no report; the setting and README say so."""
    before = len(bn.REPORTS)
    task = ExportTask(_view(), str(tmp_path / "out.json"))
    task.start()
    assert task.completed and len(bn.REPORTS) == before
    description = dict(plugin.SETTINGS)["showReport"]["description"]
    assert "Check NDR Invariants" in description and "Comment Interfaces" in description
    assert "after a command" not in description
    from pathlib import Path

    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    line = " ".join(readme.split("`ndr_count_invariant.showReport`", 1)[1].split("\n\n", 1)[0].split())
    assert "after a command" not in line and "Export Findings... writes its JSON file and shows no report" in line



def test_a_read_cap_hit_becomes_the_first_report_warning(monkeypatch):
    from ndr_count_invariant import bn_adapter as adapter

    real = adapter.image_bytes
    monkeypatch.setattr(adapter, "image_bytes", lambda bv, notes=None: real(bv, max_bytes=0x200, notes=notes))
    task = AnalyzeTask(_view(), Options(scan_fallback=True, show_report=False))
    task.start()
    assert task.completed and "read cap" in task.report.warnings[0]
    assert any(level == "warn" and "read cap" in text for level, text, _logger in bn.LOG)
