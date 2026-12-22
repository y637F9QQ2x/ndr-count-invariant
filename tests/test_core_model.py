"""The immutable data model."""

from __future__ import annotations

from ndr_count_invariant.core.model import (ArrayType, Correlation, Finding, Interface, Procedure, ProcParam,
                                            Report, SimpleType, StructType, corr_type_name)


def test_corr_type_name_known_and_unknown():
    assert corr_type_name(0x00) == "normal"
    assert corr_type_name(0x10) == "pointer"
    assert corr_type_name(0x40) == "constant"
    assert corr_type_name(0x80) == "top-level-multid"
    assert corr_type_name(0x30).startswith("unknown-")


def test_correlation_field_vs_constant():
    field = Correlation("normal", "FC_ULONG", "none", 4)
    assert field.client_settable and not field.is_constant
    assert "field FC_ULONG at offset 4" in field.describe()
    scaled = Correlation("normal", "FC_ULONG", "FC_DIV_2", 8)
    assert "FC_DIV_2" in scaled.describe()
    const = Correlation("constant", "FC_ZERO", "none", 7)
    assert const.is_constant and not const.client_settable
    assert const.describe() == "constant 7"


def test_simple_array_and_struct_records():
    assert SimpleType("FC_LONG", 3, 4).size == 4
    array = ArrayType("FC_CARRAY", 0, 8, Correlation("normal", "FC_ULONG", "none", 0), None, "FC_ULONG")
    assert array.element_size == 8 and array.variance is None
    struct = StructType("FC_CSTRUCT", 5, 0x20, None, None, 2)
    assert struct.memory_size == 0x20 and struct.element_size == 2


def test_finding_sort_key_orders_by_severity_then_size():
    high = Finding("size-multiply-wrap", "high", "u", 1, 0, "FC_CARRAY", 0, 8, "d")
    medium = Finding("offset-mismatch", "medium", "u", 1, 0, "FC_CVARRAY", 4, 4, "d")
    low = Finding("x", "low", "u", 1, 0, "FC_CARRAY", 8, 1, "d")
    other = Finding("x", "unknown", "u", 1, 0, "FC_CARRAY", 8, 1, "d")
    order = sorted([low, high, medium, other], key=lambda f: f.sort_key())
    assert [f.severity for f in order] == ["high", "medium", "low", "unknown"]


def test_report_empty_and_populated():
    assert Report("pe", 64).empty
    assert Report("unknown", 0, warnings=("x",)).empty
    report = Report("pe", 64, interfaces=(Interface("u", "1.0", "NDR20", 0x1000, 0, True, 3, ""),))
    assert not report.empty and report.stats == {}


def test_proc_and_param_defaults():
    param = ProcParam(0, True, False, False, True, 12, "")
    proc = Procedure(0, 0, 0, (param,), False)
    assert proc.params[0].is_in and proc.params[0].type_offset == 12


def test_unknown_correlation_kinds_are_not_client_settable():
    """A-A2: only the known field-driven kinds are client-settable (an all-0xFF descriptor is not)."""
    from ndr_count_invariant.core.model import Correlation

    for kind in ("normal", "pointer", "top-level", "top-level-multid"):
        assert Correlation(kind, "FC_ULONG", "none", 0).client_settable
    for kind in ("constant", "unknown-0xf0", "unknown-0x30"):
        assert not Correlation(kind, "FC_ULONG", "none", 0).client_settable



def test_correlation_describe_names_a_parameter_and_a_range():
    from ndr_count_invariant.core.model import Correlation

    corr = Correlation("top-level", "FC_ULONG", "FC_DIV_2", 16)
    assert corr.is_top_level and corr.describe() == "top-level field FC_ULONG at offset 16 FC_DIV_2"
    assert corr.describe(2) == "top-level field FC_ULONG at offset 16 (param 2) FC_DIV_2"
    ranged = Correlation("normal", "FC_ULONG", "none", 4, True, 0, 1000)
    assert not ranged.is_top_level and ranged.describe() == "normal field FC_ULONG at offset 4 (range 0 to 1000)"
