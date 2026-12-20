"""Top-level analysis: PE bytes in, a count/size invariant :class:`~.model.Report` out.

The pipeline is: parse the PE, locate every RPC/COM interface through the NDR
transfer-syntax anchor, decode each NDR20 interface's procedures and the type
graph their parameters root, and apply the count/size invariants to every array
and counted struct reached.  When an interface's procedures cannot be decoded, a
bounded scan of its type format string is the fallback source.  Everything is
bounded and a malformed binary never raises past :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import fmt, invariants
from .errors import MAX_FINDINGS, MAX_TYPES, LimitError, ParseError, cancel_poll
from .model import ArrayType, Finding, Interface, Procedure, Report, StructType
from .pe import parse_pe
from .stub import LocatedInterface, locate

__all__ = ["AnalysisOptions", "analyze_bytes"]

#: How often the per-procedure decode loop polls the cancel callback (the poll is itself time-throttled).
_LOOP_TICK = 1024


def _note(warnings: Optional[List[str]], message: str) -> None:
    """Record a non-silent truncation/partial-result note once (the suite no-silent-truncation rule)."""
    if warnings is not None and message not in warnings:
        warnings.append(message)


@dataclass(frozen=True)
class AnalysisOptions:
    """What the analysis does.  ``scan_fallback`` enables the type-string scan when procedures do not decode."""

    scan_fallback: bool = True


@dataclass
class _Accumulator:
    findings: List[Finding] = field(default_factory=list)
    emitted: set = field(default_factory=set)
    truncated: bool = False

    def add(self, interface_uuid: str, new: List[Finding]) -> None:
        for finding in new:
            key = (interface_uuid, finding.invariant, finding.type_offset)
            if key in self.emitted:
                continue
            self.emitted.add(key)
            if len(self.findings) >= MAX_FINDINGS:
                self.truncated = True
                return
            self.findings.append(finding)


def _decode_procs(located: LocatedInterface, is64: bool,
                  tick: Optional[Callable[[], None]] = None) -> List[Procedure]:
    procs: List[Procedure] = []
    for index, offset in enumerate(located.fmt_offsets):
        if tick is not None and index % _LOOP_TICK == 0:
            tick()
        if offset >= len(located.proc_string):
            continue
        try:
            proc = fmt.decode_proc(located.proc_string, offset, is64)
        except ParseError:
            continue
        procs.append(Procedure(index=index, proc_num=index, offset=offset, params=proc.params,
                               has_new_corr=proc.has_new_corr))
    return procs


def _collect(decoder: fmt.TypeDecoder, uuid: str, proc_num: int, param_index: int, start: int,
             acc: _Accumulator) -> None:
    """Run the invariants over every array/struct the decoder produced since index ``start``."""
    for record in decoder.counted[start:]:
        if isinstance(record, ArrayType):
            acc.add(uuid, invariants.array_findings(record, uuid, proc_num, param_index))
        elif isinstance(record, StructType):
            acc.add(uuid, invariants.struct_findings(record, uuid, proc_num, param_index))


def _analyze_interface(located: LocatedInterface, is64: bool, options: AnalysisOptions, acc: _Accumulator,
                       tick: Optional[Callable[[], None]], warnings: Optional[List[str]] = None) -> int:
    """Decode one NDR20 interface; return the number of procedures decoded."""
    procs = _decode_procs(located, is64, tick)
    robust = any(proc.has_new_corr for proc in procs)
    decoder = fmt.TypeDecoder(located.type_string, robust)
    rooted = False
    for proc in procs:
        if tick is not None:
            tick()
        for param in proc.params:
            if param.is_basetype or param.type_offset >= len(located.type_string):
                continue
            before = len(decoder.counted)
            try:
                decoder.decode(param.type_offset)
            except LimitError as exc:
                _note(warnings, f"interface {located.uuid}: the type graph hit a work cap ({exc}); "
                                "its count/size results are partial")
                rooted = True
                _collect(decoder, located.uuid, proc.proc_num, param.index, before, acc)
                continue
            except ParseError:
                continue
            rooted = True
            _collect(decoder, located.uuid, proc.proc_num, param.index, before, acc)
    if not rooted and options.scan_fallback:
        if len(located.type_string) > MAX_TYPES:
            _note(warnings, f"interface {located.uuid}: the type format string is longer than the "
                            f"{MAX_TYPES}-byte scan cap; at least that many bytes were scanned")
        scan_decoder = fmt.TypeDecoder(located.type_string, robust)
        for offset in fmt.scan_records(located.type_string, robust):
            if tick is not None:
                tick()
            before = len(scan_decoder.counted)
            try:
                scan_decoder.decode(offset)
            except LimitError as exc:
                _note(warnings, f"interface {located.uuid}: the type graph hit a work cap ({exc}); "
                                "its count/size results are partial")
                _collect(scan_decoder, located.uuid, 0, -1, before, acc)
                continue
            except ParseError:
                continue
            _collect(scan_decoder, located.uuid, 0, -1, before, acc)
    return len(procs)


def analyze_bytes(data: bytes, options: Optional[AnalysisOptions] = None, *,
                  should_cancel: Optional[Callable[[], bool]] = None) -> Report:
    """Analyse PE ``data`` and return the NDR count/size invariant report.

    A non-PE or malformed input never raises: it comes back as a report with a
    warning and no interfaces.
    """
    options = options or AnalysisOptions()
    tick = cancel_poll(should_cancel)
    try:
        pe = parse_pe(bytes(data))
    except ParseError as exc:
        return Report(format="unknown", bits=0, warnings=(f"not a PE file: {exc}",))
    warnings: List[str] = []
    located = locate(pe, tick, warnings)
    acc = _Accumulator()
    interfaces: List[Interface] = []
    procs_total = 0
    ndr20 = ndr64 = 0
    for item in located:
        if tick is not None:
            tick()
        if item.syntax == "NDR64":
            ndr64 += 1
        else:
            ndr20 += 1
        proc_count = 0
        if item.decoded and item.type_string is not None:
            proc_count = _analyze_interface(item, pe.is64, options, acc, tick, warnings)
            procs_total += proc_count
        interfaces.append(Interface(uuid=item.uuid, version=item.version, syntax=item.syntax, va=item.va,
                                    file_offset=item.file_offset, decoded=item.decoded,
                                    proc_count=proc_count or item.proc_count, note=item.note))
    findings = tuple(sorted(acc.findings, key=lambda f: f.sort_key()))
    by_invariant: Dict[str, int] = {}
    for finding in findings:
        by_invariant[finding.invariant] = by_invariant.get(finding.invariant, 0) + 1
    stats = {
        "interfaces": len(interfaces), "ndr20": ndr20, "ndr64": ndr64, "procedures": procs_total,
        "findings": len(findings), "by_invariant": by_invariant,
    }
    return Report(format="pe", bits=64 if pe.is64 else 32, interfaces=tuple(interfaces), findings=findings,
                  warnings=tuple(warnings), truncated=acc.truncated, stats=stats)
