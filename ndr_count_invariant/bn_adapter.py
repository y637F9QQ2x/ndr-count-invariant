"""Binary Ninja glue: read the raw PE bytes of a view and write a summary comment back.

The core works on the on-disk PE image (file offsets and RVAs), so the bytes come
from the view's Raw view (``bv.file.raw``), not the mapped address space.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Callable, Iterator, List, Optional, Tuple

import binaryninja as bn

from .core.errors import AnalysisCancelled
from .core.model import Report

__all__ = [
    "LOGGER_NAME", "MAX_IMAGE_BYTES", "comment_interfaces", "file_name", "image_bytes", "log", "show_message",
    "show_report", "ui_enabled",
]

LOGGER_NAME = "NDR Count-Invariant Checker"
#: Hard cap on the bytes read from a view into the analyser.
MAX_IMAGE_BYTES = 1 << 31
COMMENT_PREFIX = "[ndr-count-invariant]"


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


def file_name(bv) -> str:
    metadata = getattr(bv, "file", None)
    try:
        shown = str(getattr(metadata, "display_name", "") or "")
    except Exception:
        shown = ""
    name = shown or str(getattr(metadata, "filename", "") or "")
    return name.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _read_all(view, max_bytes: int) -> Tuple[bytes, str]:
    """The view's bytes up to ``max_bytes``, and the read-cap note for them ("" when nothing was cut or read)."""
    start = int(getattr(view, "start", 0))
    end = int(getattr(view, "end", start))
    length = max(0, min(end - start, max_bytes))
    if length <= 0:
        return b"", ""
    message = ""
    if end - start > max_bytes:  # never truncate silently: say how much was left out
        message = (f"the view is {end - start} bytes, longer than the {max_bytes}-byte read cap; only its first "
                   f"{max_bytes} bytes were analysed, so at least {end - start - max_bytes} bytes were not analysed")
    try:
        data = bytes(view.read(start, length) or b"")
    except Exception as exc:  # an API difference must not break the command
        log("debug", f"could not read the view bytes: {exc}")
        return b"", ""
    return data, (message if data else "")


def _note_cap(message: str, notes: Optional[List[str]]) -> None:
    if not message:
        return
    if notes is None:
        log("warn", message)
    elif message not in notes:
        notes.append(message)


def image_bytes(bv, max_bytes: int = MAX_IMAGE_BYTES, notes: Optional[List[str]] = None) -> bytes:
    """The on-disk PE bytes of ``bv``: its Raw view when present, else the view's own bytes.

    A view longer than ``max_bytes`` is read up to the cap; the cut is appended to
    ``notes`` (for the report) or, without ``notes``, logged as a warning.  Only the
    cut of the view whose bytes are returned is noted.
    """
    raw_view = getattr(getattr(bv, "file", None), "raw", None)
    if raw_view is not None:
        data, message = _read_all(raw_view, max_bytes)
        if data:
            _note_cap(message, notes)
            return data
    data, message = _read_all(bv, max_bytes)
    _note_cap(message, notes)
    return data


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        raise
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def _strip(text: Optional[str]) -> str:
    if not text:
        return ""
    return "\n".join(line for line in text.split("\n") if not line.startswith(COMMENT_PREFIX))


def _view_address(bv, file_offset: int) -> Optional[int]:
    """The view's address of a PE file offset (honours a custom or rebased image base), or ``None``.

    The core's ``Interface.va`` is the PE header ImageBase plus the RVA, which is not where the
    interface lives when the view was opened at another base or rebased; the file offset is exact.
    """
    try:
        address = bv.get_address_for_data_offset(file_offset)
    except Exception as exc:  # an API difference must not break the command
        log("debug", f"could not map file offset {file_offset:#x} to an address: {exc}")
        return None
    return None if address is None else int(address)


def comment_interfaces(bv, report: Report, *, cancelled: Optional[Callable[[], bool]] = None) -> int:
    """Comment each located interface's address with its finding count (one undo step)."""
    counts: dict = {}
    for finding in report.findings:
        # Keyed by the exact interface (file offset), so interfaces that share a UUID are counted apart.
        key = (finding.interface_offset, finding.interface_uuid)
        counts[key] = counts.get(key, 0) + 1
    written = 0
    with _undo_group(bv):
        for item in report.interfaces:
            if cancelled is not None and cancelled():
                raise AnalysisCancelled("cancelled while commenting")
            address = _view_address(bv, item.file_offset)
            if address is None:
                log("warn", f"interface {item.uuid} at file offset {item.file_offset:#x} is not mapped in this view; "
                            "it was not commented")
                continue
            total = counts.get((item.file_offset, item.uuid), 0)
            line = (f"{COMMENT_PREFIX} RPC interface {item.uuid} v{item.version} ({item.syntax}): "
                    f"{total} potential count/size findings")
            try:
                existing = bv.get_comment_at(address) or ""
                merged = _strip(existing)
                merged = f"{merged}\n{line}" if merged else line
                if merged != existing:
                    bv.set_comment_at(address, merged)
                    written += 1
            except Exception as exc:
                log("warn", f"could not comment {address:#x}: {exc}")
    return written
