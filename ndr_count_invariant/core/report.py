"""Render a :class:`~.model.Report` as Markdown, plain text or a JSON-compatible dict."""

from __future__ import annotations

from typing import Any, Dict, List

from .errors import MAX_OUTPUT_BYTES
from .invariants import INVARIANTS
from .model import Finding, Interface, Report

__all__ = ["INVARIANT_TITLE", "MAX_SHOWN", "export_json", "invariant_title", "markdown_report", "md_escape",
           "plain", "plaintext_report", "summary_line"]

#: Longest string taken from the binary that a report row shows.
MAX_SHOWN = 256
_MD_SPECIAL = "\\`*_[]<>|"
_OUTPUT_CAP_NOTE = "\n[output capped at the maximum report size; use the JSON export for the full data]\n"


def _cap_output(text: str) -> str:
    """Enforce the hard rendered-report size cap, marking the cut so it is never silent."""
    if len(text) <= MAX_OUTPUT_BYTES:
        return text
    keep = max(0, MAX_OUTPUT_BYTES - len(_OUTPUT_CAP_NOTE))
    return (text[:keep] + _OUTPUT_CAP_NOTE)[:MAX_OUTPUT_BYTES]


def md_escape(text: object) -> str:
    """``text`` as inert Markdown on one line."""
    out = []
    for char in str(text):
        if char in _MD_SPECIAL:
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def plain(text: object, limit: int = MAX_SHOWN) -> str:
    """``text`` on one line with control characters escaped, cut to ``limit`` characters."""
    rendered = "".join(c if ord(c) >= 0x20 and ord(c) != 0x7F else f"\\x{ord(c):02x}" for c in str(text)[:limit + 1])
    return rendered if len(rendered) <= limit else rendered[:limit] + "..."


def invariant_title(invariant: str) -> str:
    for name, title in INVARIANTS:
        if name == invariant:
            return title
    return invariant


INVARIANT_TITLE = invariant_title


def summary_line(report: Report, name: str) -> str:
    if report.format != "pe":
        warning = report.warnings[0] if report.warnings else "no PE image"
        return f"{name}: {warning}."
    decoded = sum(1 for i in report.interfaces if i.decoded)
    return (f"{name}: {len(report.interfaces)} RPC/COM interfaces ({decoded} decoded), "
            f"{len(report.findings)} potential NDR count/size invariant violations "
            f"({report.bits}-bit).")


def _interface_rows(report: Report) -> List[Interface]:
    return sorted(report.interfaces, key=lambda i: (not i.decoded, i.uuid))


def markdown_report(report: Report, title: str, name: str) -> str:
    lines = [f"# {md_escape(title)}", "", md_escape(summary_line(report, name)), ""]
    if report.interfaces:
        lines += ["## Interfaces", "", "| UUID | Version | Syntax | VA | Procedures | Decoded | Note |",
                  "|---|---|---|---|---|---|---|"]
        for item in _interface_rows(report):
            lines.append(f"| {md_escape(item.uuid)} | {md_escape(item.version)} | {md_escape(item.syntax)} | "
                         f"{item.va:#x} | {item.proc_count} | {'yes' if item.decoded else 'no'} | "
                         f"{md_escape(item.note)} |")
        lines.append("")
    if report.findings:
        lines += ["## Potential invariant violations", "",
                  "| Severity | Invariant | Interface | Proc | Param | Type | Offset | Element size | Detail |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for finding in report.findings:
            lines.append(_md_finding(finding))
        if report.truncated:
            lines.append(f"| ... | at least {len(report.findings)} findings; the rest were capped | | | | | | | |")
        lines.append("")
    lines += ["## Invariants checked", ""]
    lines += [f"- **{md_escape(name_)}**: {md_escape(title_)}" for name_, title_ in INVARIANTS]
    lines.append("")
    if report.warnings:
        lines += ["## Warnings", ""] + [f"- {md_escape(w)}" for w in report.warnings] + [""]
    return _cap_output("\n".join(lines))


def _md_finding(finding: Finding) -> str:
    param = "-" if finding.param_index < 0 else str(finding.param_index)
    return (f"| {md_escape(finding.severity)} | {md_escape(finding.invariant)} | "
            f"{md_escape(finding.interface_uuid)} | {finding.proc_num} | {param} | {md_escape(finding.type_fc)} | "
            f"{finding.type_offset:#x} | {finding.element_size} | {md_escape(finding.detail)} |")


def plaintext_report(report: Report, title: str, name: str) -> str:
    lines = [plain(title), "=" * min(len(str(title)), 80), "", plain(summary_line(report, name)), ""]
    for item in _interface_rows(report):
        note = f"  [{plain(item.note)}]" if item.note else ""
        lines.append(f"{item.uuid} v{item.version} {item.syntax} @ {item.va:#x}  "
                     f"{item.proc_count} procs  {'decoded' if item.decoded else 'not decoded'}{note}")
    if report.findings:
        lines += ["", "Potential invariant violations:"]
        for finding in report.findings:
            param = "-" if finding.param_index < 0 else str(finding.param_index)
            lines.append(f"  [{finding.severity}] {finding.invariant} {finding.interface_uuid} "
                         f"proc {finding.proc_num} param {param} {finding.type_fc} @ {finding.type_offset:#x} "
                         f"(element {finding.element_size}): {plain(finding.detail)}")
        if report.truncated:
            lines.append(f"  ... at least {len(report.findings)} findings; the rest were capped")
    if report.warnings:
        lines += ["", "Warnings:"] + [f"  {plain(w)}" for w in report.warnings]
    return _cap_output("\n".join(lines) + "\n")


def _finding_json(finding: Finding) -> Dict[str, Any]:
    return {
        "invariant": finding.invariant, "severity": finding.severity, "interface": finding.interface_uuid,
        "proc": finding.proc_num, "param": finding.param_index, "type_fc": finding.type_fc,
        "type_offset": finding.type_offset, "element_size": finding.element_size, "detail": finding.detail,
    }


def export_json(report: Report) -> Dict[str, Any]:
    """Everything in ``report`` as a JSON-compatible dict."""
    return {
        "tool": "ndr-count-invariant",
        "format": report.format,
        "bits": report.bits,
        "interfaces": [{
            "uuid": i.uuid, "version": i.version, "syntax": i.syntax, "va": i.va, "file_offset": i.file_offset,
            "decoded": i.decoded, "procedures": i.proc_count, "note": i.note, "handlers": list(i.handlers),
        } for i in report.interfaces],
        "findings": [_finding_json(f) for f in report.findings],
        "truncated": report.truncated,
        "warnings": list(report.warnings),
        "stats": dict(report.stats),
    }
