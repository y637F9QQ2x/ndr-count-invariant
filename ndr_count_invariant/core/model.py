"""Immutable data the core produces: correlation descriptors, type records, procedures and findings.

Every class here is a frozen dataclass of plain values (ints, strings, tuples),
so the model carries no mutable module-level state and is safe to share.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Tuple

__all__ = [
    "CORR_TYPE_PAIRS", "corr_type_name", "Correlation", "ArrayType", "StructType", "SimpleType", "ProcParam",
    "Procedure", "Interface", "Finding", "Report",
]

#: Correlation-type names as ``(high nibble of the first descriptor byte, name)`` pairs (FC_*_CONFORMANCE).
CORR_TYPE_PAIRS = ((0x00, "normal"), (0x10, "pointer"), (0x20, "top-level"), (0x40, "constant"),
                   (0x80, "top-level-multid"))
#: The correlation types whose value is read from a field on the wire (everything but ``constant``/unknown).
_FIELD_DRIVEN_KINDS = ("normal", "pointer", "top-level", "top-level-multid")


def corr_type_name(high_nibble: int) -> str:
    """The correlation-type name for the high nibble of a correlation descriptor's first byte."""
    for value, name in CORR_TYPE_PAIRS:
        if value == high_nibble:
            return name
    return f"unknown-{high_nibble:#x}"


@dataclass(frozen=True)
class Correlation:
    """A conformance, variance or switch correlation descriptor from a format string.

    ``kind`` is the correlation type (``normal``, ``pointer``, ``top-level``,
    ``constant``, ``top-level-multid``); ``value_fc`` is the format character of
    the describing field; ``operator`` is the arithmetic applied (``none``,
    ``FC_DIV_2`` ...); ``offset`` is the signed relative offset to the describing
    field, or, for a constant correlation, the constant itself; ``robust`` tells
    whether it was read in the 6-byte new-correlation layout (or the 16-byte
    layout with a range).  ``range_min``/``range_max`` hold a valid range from a
    16-byte descriptor (``None`` when there is none).
    """

    kind: str
    value_fc: str
    operator: str
    offset: int
    robust: bool = False
    range_min: Optional[int] = None
    range_max: Optional[int] = None

    @property
    def is_constant(self) -> bool:
        return self.kind == "constant"

    @property
    def client_settable(self) -> bool:
        """A field-driven (not constant) correlation: its value comes from the wire, so the client sets it.

        Only the known field-driven kinds count; an ``unknown-*`` kind (for example an all-0xFF "none"
        descriptor) is not treated as client-settable.
        """
        return self.kind in _FIELD_DRIVEN_KINDS

    @property
    def is_top_level(self) -> bool:
        """The describing field is a procedure parameter (its offset is a stack offset)."""
        return self.kind in ("top-level", "top-level-multid")

    def describe(self, param: Optional[int] = None) -> str:
        """A one-line description; ``param`` names the procedure parameter a top-level correlation reads."""
        if self.is_constant:
            return f"constant {self.offset}"
        op = "" if self.operator == "none" else f" {self.operator}"
        where = f" (param {param})" if param is not None else ""
        bound = "" if self.range_min is None else f" (range {self.range_min} to {self.range_max})"
        return f"{self.kind} field {self.value_fc} at offset {self.offset}{where}{op}{bound}"


@dataclass(frozen=True)
class SimpleType:
    """A base type or any non-array, non-struct type record, kept only for its name and size."""

    fc: str
    offset: int
    size: int = 0


@dataclass(frozen=True)
class ArrayType:
    """A conformant, varying or complex array record.

    ``conformance`` sizes the element count; ``variance`` sizes the transmitted
    length (``None`` when the array is not varying); ``element_size`` is the
    size of one element in bytes (0 when unknown).
    """

    fc: str
    offset: int
    element_size: int
    conformance: Optional[Correlation]
    variance: Optional[Correlation]
    element_fc: str = ""


@dataclass(frozen=True)
class StructType:
    """A conformant or complex structure record that embeds a sized array.

    ``conformance`` and ``variance`` are the correlations that drive the
    embedded conformant (and varying) array, when the record carries them.
    """

    fc: str
    offset: int
    memory_size: int
    conformance: Optional[Correlation]
    variance: Optional[Correlation]
    element_size: int = 0
    #: Type offset of the embedded conformant/varying array description (-1 when there is none).
    array_offset: int = -1


@dataclass(frozen=True)
class ProcParam:
    """One parameter of a procedure (as described by the proc format string)."""

    index: int
    is_in: bool
    is_out: bool
    is_basetype: bool
    is_simple_ref: bool
    type_offset: int
    type_fc: str = ""
    #: The parameter's stack offset (what a top-level correlation's offset refers to); -1 when unknown.
    stack_offset: int = -1


@dataclass(frozen=True)
class Procedure:
    """A procedure described by the proc format string of an interface."""

    index: int
    proc_num: int
    offset: int
    params: Tuple[ProcParam, ...] = ()
    has_new_corr: bool = False
    #: INTERPRETER_OPT_FLAGS2 HasRangeOnConformance: with ``has_new_corr``, descriptors are 16 bytes.
    has_range_on_conformance: bool = False


@dataclass(frozen=True)
class Interface:
    """An RPC/COM interface located in the binary.

    ``uuid`` is the interface UUID, ``version`` its ``major.minor``, ``syntax``
    is ``NDR20`` or ``NDR64``; ``decoded`` says whether its format strings were
    interpreted (NDR64 is detected but not decoded).
    """

    uuid: str
    version: str
    syntax: str
    va: int
    file_offset: int
    decoded: bool
    proc_count: int = 0
    note: str = ""
    #: Server routine address per procedure number from MIDL_SERVER_INFO.DispatchTable (0 when unreadable).
    handlers: Tuple[int, ...] = ()


@dataclass(frozen=True)
class Finding:
    """One NDR count/size safety invariant that a type record violates."""

    invariant: str
    severity: str
    interface_uuid: str
    proc_num: int
    param_index: int
    type_fc: str
    type_offset: int
    element_size: int
    detail: str
    #: File offset of the exact located interface the finding came from (-1 when not tied to one).
    interface_offset: int = -1

    def sort_key(self) -> Tuple[int, int, int, int, int]:
        """Findings reached from a procedure parameter first, then by severity and element size.

        A type-string scan finding (``param_index`` -1) has no proven reachability, so it ranks after
        every reached finding whatever its severity.
        """
        order = {"high": 0, "medium": 1, "low": 2}.get(self.severity, 3)
        return (1 if self.param_index < 0 else 0, order, -self.element_size, self.proc_num, self.type_offset)


@dataclass(frozen=True)
class Report:
    """The result of analysing one binary."""

    format: str
    bits: int
    interfaces: Tuple[Interface, ...] = ()
    findings: Tuple[Finding, ...] = ()
    warnings: Tuple[str, ...] = ()
    truncated: bool = False
    stats: dict = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not self.interfaces and not self.findings
