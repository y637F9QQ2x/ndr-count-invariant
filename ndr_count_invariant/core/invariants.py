"""The NDR count and size safety invariants, applied to decoded array and struct records.

Each check reports a *potential* violation of a memory-safety invariant that the
NDR unmarshalling count/size bug class turns on (for example CVE-2012-1182, where
an array is sized from a wire count while a different field is bounds-checked, and
the ``NdrConformantArrayUnmarshall`` family that allocates from a client-supplied
conformance count).  A flag is evidence to review, not proof of a bug.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .model import ArrayType, Correlation, Finding, StructType

__all__ = ["INVARIANTS", "OFFSET_MISMATCH", "SIZE_MULTIPLY_WRAP", "CLIENT_LENGTH_BOUND",
           "array_findings", "struct_findings"]

OFFSET_MISMATCH = "offset-mismatch"
SIZE_MULTIPLY_WRAP = "size-multiply-wrap"
CLIENT_LENGTH_BOUND = "client-length-bound"
INVARIANTS = (
    (OFFSET_MISMATCH, "allocation count and transmitted length are driven by different client-settable fields"),
    (SIZE_MULTIPLY_WRAP, "element_size * client count can overflow a 32-bit size computation"),
    (CLIENT_LENGTH_BOUND, "a client-settable length_is value is used as the transmitted-length copy bound"),
)
#: Below this element size an element_size*count product cannot exceed 32 bits before the count itself does.
_WRAP_MIN_ELEMENT = 2
#: Element size at or above which a 32-bit product overflows for a modest client count (high severity).
_WRAP_HIGH_ELEMENT = 8


def _corr_wrappable(corr: Optional[Correlation]) -> bool:
    return corr is not None and corr.client_settable


def _severity_for_wrap(element_size: int) -> str:
    return "high" if element_size >= _WRAP_HIGH_ELEMENT else "medium"


def _emit(invariant: str, severity: str, uuid: str, proc_num: int, param_index: int, fc: str, offset: int,
          element_size: int, detail: str) -> Finding:
    return Finding(invariant=invariant, severity=severity, interface_uuid=uuid, proc_num=proc_num,
                   param_index=param_index, type_fc=fc, type_offset=offset, element_size=element_size, detail=detail)


def _describe(corr: Correlation, stack_params: Optional[Dict[int, int]]) -> str:
    """The correlation's description; a top-level one also names the parameter at its stack offset."""
    param = stack_params.get(corr.offset) if stack_params and corr.is_top_level else None
    return corr.describe(param)


def _count_and_length(conformance: Optional[Correlation], variance: Optional[Correlation], fc: str, offset: int,
                      element_size: int, uuid: str, proc_num: int, param_index: int,
                      stack_params: Optional[Dict[int, int]] = None) -> List[Finding]:
    findings: List[Finding] = []
    conf_text = _describe(conformance, stack_params) if conformance is not None else ""
    var_text = _describe(variance, stack_params) if variance is not None else ""
    if (conformance is not None and variance is not None and conformance.client_settable
            and variance.client_settable
            and (conformance.offset != variance.offset or conformance.value_fc != variance.value_fc)):
        findings.append(_emit(OFFSET_MISMATCH, "medium", uuid, proc_num, param_index, fc, offset, element_size,
                              f"conformance ({conf_text}) and variance ({var_text}) "
                              "point at different describing fields"))
    if _corr_wrappable(conformance) and element_size >= _WRAP_MIN_ELEMENT:
        findings.append(_emit(SIZE_MULTIPLY_WRAP, _severity_for_wrap(element_size), uuid, proc_num, param_index,
                              fc, offset, element_size,
                              f"element_size {element_size} times the client count ({conf_text}) "
                              "can exceed 32 bits"))
    if _corr_wrappable(variance):
        findings.append(_emit(CLIENT_LENGTH_BOUND, "medium", uuid, proc_num, param_index, fc, offset, element_size,
                              f"transmitted length is client-settable ({var_text})"))
    return findings


def array_findings(array: ArrayType, uuid: str = "", proc_num: int = 0, param_index: int = -1, *,
                   stack_params: Optional[Dict[int, int]] = None) -> List[Finding]:
    """Invariant violations an array record raises (empty for a fixed array with no correlations).

    ``stack_params`` maps a procedure's parameter stack offsets to their indexes, so a top-level
    correlation names the parameter it reads.
    """
    return _count_and_length(array.conformance, array.variance, array.fc, array.offset, array.element_size,
                             uuid, proc_num, param_index, stack_params)


def struct_findings(struct: StructType, uuid: str = "", proc_num: int = 0, param_index: int = -1, *,
                    stack_params: Optional[Dict[int, int]] = None) -> List[Finding]:
    """Invariant violations a conformant or complex struct raises through its embedded sized array."""
    return _count_and_length(struct.conformance, struct.variance, struct.fc, struct.offset, struct.element_size,
                             uuid, proc_num, param_index, stack_params)
