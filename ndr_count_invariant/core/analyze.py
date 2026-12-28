"""Top-level analysis: PE bytes in, a count/size invariant :class:`~.model.Report` out.

The pipeline is: parse the PE, locate every RPC/COM interface through the NDR
transfer-syntax anchor, decode each NDR20 interface's procedures and the type
graph their parameters root, and apply the count/size invariants to every array
and counted struct reached.  When an interface's procedures cannot be decoded, a
bounded scan of its type format string is the fallback source.  Everything is
bounded and a malformed binary never raises past :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional, Tuple

from . import fmt, invariants
from .errors import MAX_FINDINGS, MAX_TOTAL_PROCS, MAX_TOTAL_TYPES, MAX_TYPES, LimitError, ParseError, cancel_poll
from .model import ArrayType, Finding, Interface, Procedure, ProcParam, Report, StructType
from .pe import parse_pe
from .stub import LocatedInterface, locate

__all__ = ["AnalysisOptions", "analyze_bytes"]

#: How often the per-procedure decode loop polls the cancel callback (the poll is itself time-throttled).
_LOOP_TICK = 1024


def _note(warnings: Optional[List[str]], message: str) -> None:
    """Record a truncation or partial-result note once, so a cap never drops data without a record."""
    if warnings is not None and message not in warnings:
        warnings.append(message)


class _Notes(list):
    """The analysis warning list, with a set beside it so the duplicate check in :func:`_note` is O(1)."""

    def __init__(self) -> None:
        super().__init__()
        self._seen: set = set()

    def __contains__(self, message: object) -> bool:
        return message in self._seen

    def append(self, message: str) -> None:
        self._seen.add(message)
        super().append(message)


@dataclass
class _Budget:
    """What is left of the per-analysis work budget, shared by every interface of one binary."""

    types: int = MAX_TOTAL_TYPES
    procs: int = MAX_TOTAL_PROCS


@dataclass(frozen=True)
class AnalysisOptions:
    """What the analysis does.  ``scan_fallback`` enables the type-string scan when procedures do not decode."""

    scan_fallback: bool = True


@dataclass
class _Accumulator:
    findings: List[Finding] = field(default_factory=list)
    emitted: set = field(default_factory=set)
    #: ``(interface_offset, uuid, array_offset, (struct fc, struct offset))`` of every struct an array finding names.
    named: set = field(default_factory=set)
    truncated: bool = False

    def add(self, interface_uuid: str, new: List[Finding], interface_offset: int = -1) -> None:
        for finding in new:
            key = (interface_offset, interface_uuid, finding.invariant, finding.type_offset)
            if key in self.emitted:
                continue
            self.emitted.add(key)
            if len(self.findings) >= MAX_FINDINGS:
                self.truncated = True
                return
            self.findings.append(replace(finding, interface_offset=interface_offset))


def _decode_procs(located: LocatedInterface, is64: bool,
                  tick: Optional[Callable[[], None]] = None, limit: Optional[int] = None) -> List[Procedure]:
    procs: List[Procedure] = []
    offsets = located.fmt_offsets if limit is None else located.fmt_offsets[:limit]
    for index, offset in enumerate(offsets):
        if tick is not None and index % _LOOP_TICK == 0:
            tick()
        if offset < 0 or offset >= len(located.proc_string):  # unread entry (counted by the caller)
            continue
        try:
            proc = fmt.decode_proc(located.proc_string, offset, is64)
        except ParseError:
            continue
        procs.append(Procedure(index=index, proc_num=index, offset=offset, params=proc.params,
                               has_new_corr=proc.has_new_corr,
                               has_range_on_conformance=proc.has_range_on_conformance))
    return procs


def _stack_params(params: Tuple[ProcParam, ...]) -> Dict[int, int]:
    """Stack offset -> parameter index, so a top-level correlation can name the parameter it reads."""
    out: Dict[int, int] = {}
    for param in params:
        if param.stack_offset >= 0:
            out.setdefault(param.stack_offset, param.index)
    return out


#: Appended to every finding of the type-string scan: whether a procedure can reach that record is unknown.
SCAN_NOTE = ("; undecided, because the record was found by the type-string scan and no decoded procedure "
             "parameter reaches it")


def _scan_marked(found: List[Finding], scanned: bool) -> List[Finding]:
    return [replace(f, detail=f.detail + SCAN_NOTE) for f in found] if scanned else found


def _collect(decoder: fmt.TypeDecoder, uuid: str, proc_num: int, param_index: int, start: int,
             acc: _Accumulator, interface_offset: int = -1, params: Tuple[ProcParam, ...] = (),
             scanned: bool = False) -> None:
    """Run the invariants over every array/struct the decoder produced since index ``start``.

    ``scanned`` marks records of the type-string scan: a record that fails
    :func:`~.fmt.plausible_record` is not a MIDL record start and yields nothing, and the
    findings of the others carry :data:`SCAN_NOTE`.

    A counted struct whose embedded array description decoded is not reported on its own when
    the array's finding names it: the array carries the same correlations, so its finding stands
    for both.  A struct the array finding does not name (a second struct sharing the array
    description, or an array reported before the struct was reached) is reported itself.
    """
    stack = _stack_params(params) if params else None
    for record in decoder.counted[start:]:
        if scanned and not fmt.plausible_record(decoder.data, record):
            continue
        if isinstance(record, ArrayType):
            found = invariants.array_findings(record, uuid, proc_num, param_index, stack_params=stack)
            enclosing = decoder.enclosing.get(record.offset)
            if enclosing is not None:
                suffix = f" (embedded in {enclosing[0]} at type offset {enclosing[1]:#x})"
                found = [replace(f, detail=f.detail + suffix) for f in found]
                acc.named.add((interface_offset, uuid, record.offset, enclosing))
            acc.add(uuid, _scan_marked(found, scanned), interface_offset)
        elif isinstance(record, StructType):
            if (record.array_offset >= 0
                    and (interface_offset, uuid, record.array_offset, (record.fc, record.offset)) in acc.named):
                continue  # reported once, through its embedded array record
            found = invariants.struct_findings(record, uuid, proc_num, param_index, stack_params=stack)
            acc.add(uuid, _scan_marked(found, scanned), interface_offset)


def _cap_note(warnings: Optional[List[str]], uuid: str, reasons: set, hits: int, what: str) -> None:
    """One cap warning per interface and walk (the reasons carry no offset, so they never multiply)."""
    if hits:
        _note(warnings, f"interface {uuid}: the type graph hit a work cap ({'; '.join(sorted(reasons))}) at "
                        f"{hits} {what}; its count/size results are partial")


def _incomplete_note(warnings: Optional[List[str]], uuid: str, decoder: fmt.TypeDecoder) -> None:
    if decoder.incomplete_structs:
        _note(warnings, f"interface {uuid}: the array description of {len(decoder.incomplete_structs)} counted "
                        f"struct(s) could not be decoded (first at type offset {decoder.incomplete_structs[0]:#x}); "
                        "their conformance and variance are unknown, not absent")
    if decoder.incomplete_pointees:
        _note(warnings, f"interface {uuid}: the member, pointer-layout or union-arm descriptions of "
                        f"{len(decoder.incomplete_pointees)} type(s) could not all be decoded (first at type offset "
                        f"{decoder.incomplete_pointees[0]:#x}); the types they reach were not checked")


def _analyze_interface(located: LocatedInterface, is64: bool, options: AnalysisOptions, acc: _Accumulator,
                       tick: Optional[Callable[[], None]], warnings: Optional[List[str]] = None,
                       budget: Optional[_Budget] = None) -> int:
    """Decode one NDR20 interface; return the number of procedures decoded.

    Every procedure, parameter root or struct array description that cannot be
    decoded, and every work cap hit, is counted and noted once per interface in
    ``warnings`` (never silently dropped).  ``budget`` is the per-analysis work
    budget shared with the other interfaces of the binary.
    """
    uuid = located.uuid
    where = located.file_offset
    proc_string_len = len(located.proc_string) if located.proc_string is not None else 0
    total = len(located.fmt_offsets)
    considered = total
    if budget is not None and total > budget.procs:
        considered = max(0, budget.procs)
        _note(warnings, f"interface {uuid}: the per-analysis budget of {MAX_TOTAL_PROCS} procedures was reached; "
                        f"at least {total - considered} of its {total} procedures were not decoded")
    procs = _decode_procs(located, is64, tick, considered if considered != total else None)
    if budget is not None:
        budget.procs -= considered
    unread = sum(1 for offset in located.fmt_offsets[:considered] if offset < 0 or offset >= proc_string_len)
    if unread:
        _note(warnings, f"interface {uuid}: {unread} of its {total} procedure format-string offsets could not be "
                        "read or point past the procedure format string; at least "
                        f"{unread} procedures were not decoded")
    failed_procs = considered - unread - len(procs)
    robust = any(proc.has_new_corr for proc in procs)
    # One type format string has one descriptor layout: 16 bytes once range-on-conformance is in use.
    corr_size = fmt.corr_size_for(robust, any(p.has_new_corr and p.has_range_on_conformance for p in procs))
    pointer_size = 8 if is64 else 4
    decoder = fmt.TypeDecoder(located.type_string, robust, budget.types if budget is not None else None, tick,
                              corr_size, pointer_size)
    roots = failed_roots = cap_hits = 0
    cap_reasons: set = set()
    stopped = False
    for proc in procs:
        if stopped:
            break
        if tick is not None:
            tick()
        for param in proc.params:
            if param.is_basetype or param.type_offset >= len(located.type_string):
                continue
            if decoder.exhausted:  # every later new root would only raise the same cap again: stop, and say so
                stopped = True
                cap_hits += 1
                cap_reasons.add(f"type-record cap of {decoder.cap} reached; the remaining parameter roots were "
                                "not decoded")
                break
            roots += 1
            before = len(decoder.counted)
            try:
                decoder.decode(param.type_offset)
            except LimitError as exc:
                cap_hits += 1
                cap_reasons.add(exc.message)
                _collect(decoder, uuid, proc.proc_num, param.index, before, acc, where, proc.params)
                continue
            except ParseError:
                failed_roots += 1
                # The root failed, but the records it decoded before failing are complete and memoized:
                # a later root that reaches them gets the memo, so report them now or never.
                _collect(decoder, uuid, proc.proc_num, param.index, before, acc, where, proc.params)
                continue
            _collect(decoder, uuid, proc.proc_num, param.index, before, acc, where, proc.params)
    _cap_note(warnings, uuid, cap_reasons, cap_hits, "parameter roots")
    if failed_procs or failed_roots:
        _note(warnings, f"interface {uuid}: {failed_procs} of {considered} procedures and {failed_roots} of "
                        f"{roots} parameter types could not be decoded; its count/size results are partial")
    _incomplete_note(warnings, uuid, decoder)
    if budget is not None:
        budget.types -= decoder.records
    # The scan stands in for procedures that could not be decoded.  When procedures did decode, their
    # parameters are the whole reachable type graph (possibly empty, when every parameter is a base type):
    # one type format string serves every interface of the stub, so scanning it would report records this
    # interface never uses.
    if not procs and options.scan_fallback:
        if len(located.type_string) > MAX_TYPES:
            _note(warnings, f"interface {uuid}: the type format string is longer than the "
                            f"{MAX_TYPES}-byte scan cap; at least that many bytes were scanned")
        scan_decoder = fmt.TypeDecoder(located.type_string, robust, budget.types if budget is not None else None,
                                       tick, corr_size, pointer_size)
        scan_hits = scan_failed = 0
        scan_reasons: set = set()
        for offset in fmt.scan_records(located.type_string, robust):
            if tick is not None:
                tick()
            if scan_decoder.exhausted:
                scan_hits += 1
                scan_reasons.add(f"type-record cap of {scan_decoder.cap} reached; the rest of the scan was skipped")
                break
            before = len(scan_decoder.counted)
            try:
                scan_decoder.decode(offset)
            except LimitError as exc:
                scan_hits += 1
                scan_reasons.add(exc.message)
                _collect(scan_decoder, uuid, 0, -1, before, acc, where, scanned=True)
                continue
            except ParseError:
                scan_failed += 1
                _collect(scan_decoder, uuid, 0, -1, before, acc, where, scanned=True)  # its completed records
                continue
            _collect(scan_decoder, uuid, 0, -1, before, acc, where, scanned=True)
        _cap_note(warnings, uuid, scan_reasons, scan_hits, "scanned type records")
        if scan_failed:
            _note(warnings, f"interface {uuid}: {scan_failed} candidate records of the type-string scan could not "
                            "be decoded")
        _incomplete_note(warnings, uuid, scan_decoder)
        if budget is not None:
            budget.types -= scan_decoder.records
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
    warnings: List[str] = _Notes()
    located = locate(pe, tick, warnings)
    acc = _Accumulator()
    budget = _Budget(MAX_TOTAL_TYPES, MAX_TOTAL_PROCS)
    #: Interfaces that share one (InterpreterInfo, DispatchTable) chain share their format strings: decode once.
    chains: Dict[Tuple[int, ...], Tuple[int, List[Finding]]] = {}
    over_budget = 0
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
            cached = chains.get(item.chain) if item.chain else None
            if cached is not None:
                proc_count = cached[0]
                acc.add(item.uuid, [replace(f, interface_uuid=item.uuid) for f in cached[1]], item.file_offset)
            elif budget.types <= 0 or budget.procs <= 0:
                over_budget += 1
            else:
                start = len(acc.findings)
                proc_count = _analyze_interface(item, pe.is64, options, acc, tick, warnings, budget)
                if item.chain:
                    chains[item.chain] = (proc_count, list(acc.findings[start:]))
            procs_total += proc_count
        interfaces.append(Interface(uuid=item.uuid, version=item.version, syntax=item.syntax, va=item.va,
                                    file_offset=item.file_offset, decoded=item.decoded,
                                    proc_count=proc_count or item.proc_count, note=item.note,
                                    handlers=item.handlers))
    if over_budget:
        _note(warnings, f"the per-analysis work budget ({MAX_TOTAL_TYPES} type records, {MAX_TOTAL_PROCS} "
                        f"procedures) was reached; at least {over_budget} interfaces were not decoded")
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
