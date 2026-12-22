"""Plugin registration (commands, settings) and the command implementations.

Each command reads the view's raw PE bytes and runs the count/size invariant
analysis in a cancellable background task, one at a time per view.
"""

from __future__ import annotations

import functools
import json
import threading
import traceback
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.analyze import AnalysisOptions, analyze_bytes
from .core.errors import AnalysisCancelled
from .core.report import export_json, markdown_report, plaintext_report

__all__ = ["MENU", "SETTINGS_GROUP", "AnalyzeTask", "CommentTask", "ExportTask", "Options", "register"]

MENU = "NDR Count-Invariant Checker"
SETTINGS_GROUP = "ndr_count_invariant"

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("scanFallback", {
        "title": "Scan the type format string when procedures do not decode",
        "type": "boolean",
        "default": True,
        "description": ("When an interface's procedure format string cannot be decoded, scan its type format "
                        "string for array and counted-struct records so the invariants still run."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after Check NDR Invariants and Comment Interfaces.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    scan_fallback: bool = True
    show_report: bool = True

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str) -> bool:
            try:
                if not settings.contains(_key(name)):
                    return bool(_DEFAULTS[name])
                return bool(settings.get_bool(_key(name), bv))
            except Exception:  # API differences: fall back to the default
                return bool(_DEFAULTS[name])

        return cls(scan_fallback=read("scanFallback"), show_report=read("showReport"))

    def analysis_options(self) -> AnalysisOptions:
        return AnalysisOptions(scan_fallback=self.scan_fallback)


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _launch(bv, task: "_Task") -> Optional["_Task"]:
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _notify(f"{MENU} is already running on {adapter.file_name(bv)}. Wait for it to finish (or cancel it in the "
                "status bar) and try again.", level="warn")
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.guard: Optional[object] = None
        self.completed = False
        self.report = None

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._run()
        except AnalysisCancelled:
            adapter.log("warn", "cancelled")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _analyze(self):
        self._progress("Reading the view")
        notes: list = []
        data = adapter.image_bytes(self.bv, notes=notes)
        self._progress("Checking NDR invariants")
        self.report = analyze_bytes(data, self.options.analysis_options(), should_cancel=self._cancelled)
        if notes:  # a read cap is reported with the analysis, never dropped silently
            self.report = replace(self.report, warnings=tuple(notes) + tuple(self.report.warnings))
        for warning in self.report.warnings:
            adapter.log("warn", warning)
        return self.report

    def _show(self) -> None:
        if not self.options.show_report:
            return
        title = f"{MENU}: {adapter.file_name(self.bv)}"
        name = adapter.file_name(self.bv)
        adapter.show_report(self.bv, title, markdown_report(self.report, title, name),
                            plaintext_report(self.report, title, name))


class AnalyzeTask(_Task):
    """Analyse the view and show the report (no changes to the view)."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "checking NDR invariants", options)

    def _run(self) -> None:
        report = self._analyze()
        adapter.log("info", f"{adapter.file_name(self.bv)}: {len(report.interfaces)} interfaces, "
                            f"{len(report.findings)} potential NDR count/size findings")
        self._show()
        self.completed = True


class CommentTask(_Task):
    """Analyse the view and comment each located interface's address with its finding count."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "commenting interfaces", options)
        self.count = 0

    def _run(self) -> None:
        report = self._analyze()
        if not report.interfaces:
            _notify(f"No RPC/COM interfaces were found in {adapter.file_name(self.bv)}; nothing was commented.",
                    level="warn")
            return
        self.count = adapter.comment_interfaces(self.bv, report, cancelled=self._cancelled)
        adapter.log("info", f"Commented {self.count} interfaces in {adapter.file_name(self.bv)}.")
        self._show()
        self.completed = True


class ExportTask(_Task):
    """Analyse the view and write the findings to a JSON file."""

    def __init__(self, bv, path: str, options: Optional[Options] = None) -> None:
        super().__init__(bv, "exporting", options)
        self.path = path

    def _run(self) -> None:
        report = self._analyze()
        self._progress("Writing the JSON export")
        data = (json.dumps(export_json(report), indent=1, ensure_ascii=False) + "\n").encode("utf-8")
        target = Path(self.path)
        try:
            target.write_bytes(data)
        except OSError as exc:
            _notify(f"Could not write {target}: {exc}", level="error")
            return
        _notify(f"Exported {len(report.findings)} findings of {adapter.file_name(self.bv)} to {target}.")
        self.completed = True


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def check_invariants(bv) -> Optional[AnalyzeTask]:
    """Command: find RPC/COM interfaces and report potential NDR count/size invariant violations."""
    if bv is None:
        raise ValueError(f"{MENU} needs a view")
    return _launch(bv, AnalyzeTask(bv))  # type: ignore[return-value]


def comment_interfaces_command(bv) -> Optional[CommentTask]:
    """Command: comment each located interface's address with its finding count."""
    if bv is None:
        raise ValueError(f"{MENU} needs a view")
    return _launch(bv, CommentTask(bv))  # type: ignore[return-value]


def export_findings(bv) -> Optional[ExportTask]:
    """Command: write the findings to a JSON file."""
    if bv is None:
        raise ValueError(f"{MENU} needs a view")
    default = f"{adapter.file_name(bv)}.ndr-count-invariant.json"
    path = bn.get_save_filename_input("Export NDR findings to", "JSON (*.json)", default)
    if not path:
        return None
    return _launch(bv, ExportTask(bv, str(path)))  # type: ignore[return-value]


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("Check NDR Invariants", "Find RPC/COM interfaces and report potential NDR count/size invariant violations",
     check_invariants),
    ("Comment Interfaces", "Comment each located interface address with its finding count", comment_interfaces_command),
    ("Export Findings...", "Write the located interfaces and findings to a JSON file", export_findings),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for name, description, action in COMMANDS:
        bn.PluginCommand.register(f"{MENU}\\{name}", description, _safe(action), _safe_check(_has_view))
