"""The NDR count/size safety invariants."""

from __future__ import annotations

from ndr_count_invariant.core.invariants import (CLIENT_LENGTH_BOUND, INVARIANTS, OFFSET_MISMATCH, SIZE_MULTIPLY_WRAP,
                                                 array_findings, struct_findings)
from ndr_count_invariant.core.model import ArrayType, Correlation, StructType


def _field(offset, fc="FC_ULONG"):
    return Correlation("normal", fc, "none", offset)


def _invariants(findings):
    return {f.invariant for f in findings}


def test_conformant_array_size_wrap_only():
    array = ArrayType("FC_CARRAY", 0, 8, _field(0), None, "FC_HYPER")
    findings = array_findings(array, "uuid", 1, 0)
    assert _invariants(findings) == {SIZE_MULTIPLY_WRAP}
    assert findings[0].severity == "high" and findings[0].interface_uuid == "uuid"


def test_varying_array_raises_all_three():
    array = ArrayType("FC_CVARRAY", 4, 4, _field(0), _field(8), "FC_ULONG")
    assert _invariants(array_findings(array)) == {OFFSET_MISMATCH, SIZE_MULTIPLY_WRAP, CLIENT_LENGTH_BOUND}


def test_matching_offsets_do_not_raise_offset_mismatch():
    array = ArrayType("FC_CVARRAY", 2, 4, _field(4), _field(4), "FC_ULONG")
    invs = _invariants(array_findings(array))
    assert OFFSET_MISMATCH not in invs and CLIENT_LENGTH_BOUND in invs and SIZE_MULTIPLY_WRAP in invs


def test_single_byte_element_is_not_a_wrap():
    array = ArrayType("FC_CARRAY", 0, 1, _field(0), None, "FC_CHAR")
    assert array_findings(array) == []


def test_fixed_array_raises_nothing():
    assert array_findings(ArrayType("FC_SMFARRAY", 0, 0, None, None, "FC_ULONG")) == []


def test_constant_conformance_is_not_client_settable():
    const = Correlation("constant", "FC_ZERO", "none", 16)
    array = ArrayType("FC_CARRAY", 0, 8, const, None, "FC_HYPER")
    assert array_findings(array) == []


def test_medium_severity_for_small_elements():
    array = ArrayType("FC_CARRAY", 0, 4, _field(0), None, "FC_LONG")
    findings = array_findings(array)
    assert findings[0].severity == "medium"


def test_struct_findings_use_the_embedded_array():
    struct = StructType("FC_CSTRUCT", 5, 0x20, _field(0), _field(4), 4)
    assert _invariants(struct_findings(struct, "u", 2, 1)) == {OFFSET_MISMATCH, SIZE_MULTIPLY_WRAP,
                                                               CLIENT_LENGTH_BOUND}
    assert struct_findings(StructType("FC_STRUCT", 0, 0x10, None, None, 0)) == []


def test_invariants_table_is_documented():
    names = {name for name, _title in INVARIANTS}
    assert names == {OFFSET_MISMATCH, SIZE_MULTIPLY_WRAP, CLIENT_LENGTH_BOUND}
