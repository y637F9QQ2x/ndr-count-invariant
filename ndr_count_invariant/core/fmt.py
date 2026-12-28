"""A bounded interpreter for Microsoft NDR (MIDL -Oicf) format strings.

The procedure format string (``__MIDL_ProcFormatString``) and the type format
string (``TypeFormatString``) are byte programs the RPC/NDR engine runs to
marshal parameters.  This module decodes the subset that describes counts and
sizes: procedure headers and parameter descriptors, conformant and varying
arrays, conformant and complex structures, and the correlation descriptors that
drive their element counts and transmitted lengths.  The walk also follows the
pointees and members a counted array can hide behind: complex-struct member and
pointer layouts, ``FC_PP`` pointer layouts of pointer structs and arrays, and
union arms.

Everything here is bounded: every read is range-checked over a ``memoryview``,
the type-graph walk keeps a visited set and a depth limit, and a malformed byte
sequence only ever raises :class:`~.errors.ParseError`.  The format-character
values are the public SDK ABI (``ndrtypes.h``), re-derived here, not copied.
"""

from __future__ import annotations

from typing import Callable, Dict, Iterator, List, Optional, Tuple

from .errors import MAX_DEPTH, MAX_PARAMS, MAX_TYPES, LimitError, ParseError
from .model import ArrayType, Correlation, Procedure, ProcParam, SimpleType, StructType, corr_type_name

__all__ = [
    "CORR_SIZES", "ByteReader", "TypeDecoder", "array_fcs", "base_size", "corr_size_for", "decode_proc", "fc_name", "is_array_fc", "is_base_fc",
    "is_struct_fc", "plausible_correlation", "plausible_record", "read_correlation", "scan_records", "struct_fcs",
]

#: Format characters 0x00..0x5c in order (ndrtypes.h FORMAT_CHARACTER enum, contiguous run).
_FC_NAMES_LOW = (
    "FC_ZERO", "FC_BYTE", "FC_CHAR", "FC_SMALL", "FC_USMALL", "FC_WCHAR", "FC_SHORT", "FC_USHORT", "FC_LONG",
    "FC_ULONG", "FC_FLOAT", "FC_HYPER", "FC_DOUBLE", "FC_ENUM16", "FC_ENUM32", "FC_IGNORE", "FC_ERROR_STATUS_T",
    "FC_RP", "FC_UP", "FC_OP", "FC_FP", "FC_STRUCT", "FC_PSTRUCT", "FC_CSTRUCT", "FC_CPSTRUCT", "FC_CVSTRUCT",
    "FC_BOGUS_STRUCT", "FC_CARRAY", "FC_CVARRAY", "FC_SMFARRAY", "FC_LGFARRAY", "FC_SMVARRAY", "FC_LGVARRAY",
    "FC_BOGUS_ARRAY", "FC_C_CSTRING", "FC_C_BSTRING", "FC_C_SSTRING", "FC_C_WSTRING", "FC_CSTRING", "FC_BSTRING",
    "FC_SSTRING", "FC_WSTRING", "FC_ENCAPSULATED_UNION", "FC_NON_ENCAPSULATED_UNION", "FC_BYTE_COUNT_POINTER",
    "FC_TRANSMIT_AS", "FC_REPRESENT_AS", "FC_IP", "FC_BIND_CONTEXT", "FC_BIND_GENERIC", "FC_BIND_PRIMITIVE",
    "FC_AUTO_HANDLE", "FC_CALLBACK_HANDLE", "FC_UNUSED1", "FC_POINTER", "FC_ALIGNM2", "FC_ALIGNM4", "FC_ALIGNM8",
    "FC_UNUSED2", "FC_UNUSED3", "FC_UNUSED4", "FC_STRUCTPAD1", "FC_STRUCTPAD2", "FC_STRUCTPAD3", "FC_STRUCTPAD4",
    "FC_STRUCTPAD5", "FC_STRUCTPAD6", "FC_STRUCTPAD7", "FC_STRING_SIZED", "FC_UNUSED5", "FC_NO_REPEAT",
    "FC_FIXED_REPEAT", "FC_VARIABLE_REPEAT", "FC_FIXED_OFFSET", "FC_VARIABLE_OFFSET", "FC_PP", "FC_EMBEDDED_COMPLEX",
    "FC_IN_PARAM", "FC_IN_PARAM_BASETYPE", "FC_IN_PARAM_NO_FREE_INST", "FC_IN_OUT_PARAM", "FC_OUT_PARAM",
    "FC_RETURN_PARAM", "FC_RETURN_PARAM_BASETYPE", "FC_DEREFERENCE", "FC_DIV_2", "FC_MULT_2", "FC_ADD_1", "FC_SUB_1",
    "FC_CALLBACK", "FC_CONSTANT_IID", "FC_END", "FC_PAD",
)
#: The sparse high-value format characters (ndrtypes.h), as ``(code, name)`` pairs.
_FC_NAMES_HIGH = (
    (0x74, "FC_SPLIT_DEREFERENCE"), (0x75, "FC_SPLIT_DIV_2"), (0x76, "FC_SPLIT_MULT_2"), (0x77, "FC_SPLIT_ADD_1"),
    (0x78, "FC_SPLIT_SUB_1"), (0x79, "FC_SPLIT_CALLBACK"), (0xb1, "FC_HARD_STRUCT"), (0xb2, "FC_TRANSMIT_AS_PTR"),
    (0xb3, "FC_REPRESENT_AS_PTR"), (0xb4, "FC_USER_MARSHAL"), (0xb5, "FC_PIPE"), (0xb6, "FC_BLKHOLE"),
    (0xb7, "FC_RANGE"), (0xb8, "FC_INT3264"), (0xb9, "FC_UINT3264"), (0xba, "FC_END_OF_UNIVERSE"),
)
#: ``(name, bytes per element)`` for the base types whose size is fixed.
_BASE_SIZES = (
    ("FC_BYTE", 1), ("FC_CHAR", 1), ("FC_SMALL", 1), ("FC_USMALL", 1), ("FC_WCHAR", 2), ("FC_SHORT", 2),
    ("FC_USHORT", 2), ("FC_ENUM16", 2), ("FC_LONG", 4), ("FC_ULONG", 4), ("FC_FLOAT", 4), ("FC_ENUM32", 4),
    ("FC_ERROR_STATUS_T", 4), ("FC_INT3264", 4), ("FC_UINT3264", 4), ("FC_HYPER", 8), ("FC_DOUBLE", 8),
)
_ARRAY_FCS = ("FC_CARRAY", "FC_CVARRAY", "FC_SMFARRAY", "FC_LGFARRAY", "FC_SMVARRAY", "FC_LGVARRAY", "FC_BOGUS_ARRAY")
_STRUCT_FCS = ("FC_STRUCT", "FC_PSTRUCT", "FC_CSTRUCT", "FC_CPSTRUCT", "FC_CVSTRUCT", "FC_BOGUS_STRUCT",
               "FC_HARD_STRUCT")
#: Correlation operators that scale the describing field's value.
_OPERATOR_FCS = ("FC_DEREFERENCE", "FC_DIV_2", "FC_MULT_2", "FC_ADD_1", "FC_SUB_1", "FC_CALLBACK",
                 "FC_SPLIT_DEREFERENCE", "FC_SPLIT_DIV_2", "FC_SPLIT_MULT_2", "FC_SPLIT_ADD_1", "FC_SPLIT_SUB_1",
                 "FC_SPLIT_CALLBACK")

FC_END = 0x5b
FC_PAD = 0x5c
FC_EMBEDDED_COMPLEX = 0x4c
FC_POINTER = 0x36
FC_PP = 0x4b
FC_NO_REPEAT = 0x46
FC_FIXED_REPEAT = 0x47
FC_VARIABLE_REPEAT = 0x48
FC_STRING_SIZED = 0x44
#: Pointer format characters (FC_RP, FC_UP, FC_OP, FC_FP): a 4-byte pointer description starts with one.
_POINTER_CODES = (0x11, 0x12, 0x13, 0x14)
#: Struct member-layout codes that occupy one byte: base types, FC_POINTER, alignment and padding marks.
_SINGLE_MEMBER_CODES = frozenset(list(range(0x01, 0x11)) + [FC_POINTER, 0x37, 0x38, 0x39]
                                 + list(range(0x3d, 0x44)) + [FC_PAD, 0xb8, 0xb9])
#: Sized conformant strings (``[string, size_is(n)]``): ``(format character, element name, element size)``.
_SIZED_STRINGS = ((0x22, "FC_CHAR", 1), (0x25, "FC_WCHAR", 2))
#: Valid correlation-descriptor lengths: classic, new-correlation (robust), and robust with a range.
CORR_SIZES = (4, 6, 16)
FC_BIND_PRIMITIVE = 0x32
FC_BIND_GENERIC = 0x31
FC_BIND_CONTEXT = 0x30
#: Pointer-descriptor flag: the pointee is an inline base type (``FC_xP flags base_type FC_PAD``), not an offset.
_FC_SIMPLE_POINTER = 0x08
#: How often (in type records) the type-graph walk polls the cancel callback.
_DECODE_TICK = 1024
#: Proc header interpreter flags / optional flags that change the header length.
_OI_HAS_RPCFLAGS = 0x08
_OI2_HAS_EXTENSIONS = 0x40
_OI2_HAS_RETURN = 0x04
_OI2FLAGS2_HAS_NEW_CORR = 0x01
_OI2FLAGS2_HAS_RANGE_ON_CONFORMANCE = 0x40
#: Parameter-attribute bits (PARAM_ATTRIBUTES, LSB first in ndrtypes.h).
_PARAM_IS_IN = 0x0008
_PARAM_IS_OUT = 0x0010
_PARAM_IS_BASETYPE = 0x0040
_PARAM_IS_SIMPLE_REF = 0x0100


def fc_name(code: int) -> str:
    """The symbolic name of a format character (``FC_UNKNOWN_xx`` for an unassigned value)."""
    code &= 0xFF
    if code < len(_FC_NAMES_LOW):
        return _FC_NAMES_LOW[code]
    for value, name in _FC_NAMES_HIGH:
        if value == code:
            return name
    return f"FC_UNKNOWN_{code:02x}"


def array_fcs() -> Tuple[str, ...]:
    return _ARRAY_FCS


def struct_fcs() -> Tuple[str, ...]:
    return _STRUCT_FCS


def is_array_fc(name: str) -> bool:
    return name in _ARRAY_FCS


def is_struct_fc(name: str) -> bool:
    return name in _STRUCT_FCS


def is_base_fc(name: str) -> bool:
    return any(name == base for base, _size in _BASE_SIZES)


def base_size(name: str) -> int:
    """Bytes per element of a base format character, or 0 when it is not a fixed-size base type."""
    for base, size in _BASE_SIZES:
        if base == name:
            return size
    return 0


class ByteReader:
    """A cursor over a slice of a ``memoryview``; every read is range-checked."""

    __slots__ = ("data", "pos", "end")

    def __init__(self, data, pos: int = 0, end: Optional[int] = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else min(end, len(data))
        if pos < 0 or pos > self.end:
            raise ParseError("start out of range", pos)

    def _need(self, count: int) -> int:
        at = self.pos
        if count < 0 or at + count > self.end:
            raise ParseError("read past the end of the format string", at)
        self.pos = at + count
        return at

    def u8(self) -> int:
        at = self._need(1)
        return self.data[at]

    def u16(self) -> int:
        at = self._need(2)
        return self.data[at] | (self.data[at + 1] << 8)

    def i16(self) -> int:
        value = self.u16()
        return value - 0x10000 if value & 0x8000 else value

    def u32(self) -> int:
        at = self._need(4)
        return int.from_bytes(bytes(self.data[at:at + 4]), "little")

    def skip(self, count: int) -> None:
        self._need(count)


def corr_size_for(robust: bool, has_range: bool = False) -> int:
    """The correlation-descriptor length: 4 classic, 6 new-correlation, 16 new-correlation with a range."""
    if not robust:
        return 4
    return 16 if has_range else 6


def read_correlation(reader: ByteReader, robust: bool, size: Optional[int] = None) -> Correlation:
    """Read one correlation descriptor.

    4 bytes classic, 6 with the new-correlation layout (``robust``), or 16 when the
    procedures also carry INTERPRETER_OPT_FLAGS2 HasRangeOnConformance: the 6 bytes
    followed by a range (valid byte, reserved byte, u32 minimum, u32 maximum).
    ``size`` overrides the length derived from ``robust``.
    """
    if size is None:
        size = corr_size_for(robust)
    b0 = reader.u8()
    op = reader.u8()
    offset = reader.i16()
    kind = corr_type_name(b0 & 0xF0)
    value_fc = fc_name(b0 & 0x0F)
    operator = "none" if op == 0 else fc_name(op)
    range_min = range_max = None
    if size >= 6:
        reader.skip(2)  # NDR_CORRELATION_FLAGS and a reserved byte
    if size >= 16:
        valid = reader.u8()
        reader.u8()  # reserved
        low = reader.u32()
        high = reader.u32()
        if valid == 1:
            range_min, range_max = low, high
    return Correlation(kind, value_fc, operator, offset, size > 4, range_min, range_max)


class TypeDecoder:
    """Walks the type-graph of a type format string from a set of root offsets.

    ``decode(offset)`` returns the model record at ``offset`` (an
    :class:`~.model.ArrayType`, :class:`~.model.StructType` or
    :class:`~.model.SimpleType`), following embedded-complex references,
    conformant-array descriptions and pointers.  A visited map breaks cycles and
    memoizes; the depth limit and the record cap bound a crafted input.
    """

    def __init__(self, data, robust: bool, limit: Optional[int] = None,
                 tick: Optional[Callable[[], None]] = None, corr_size: Optional[int] = None,
                 pointer_size: int = 0) -> None:
        self.data = data
        self.robust = robust
        #: Bytes of a pointer (and of ``__int3264``) in the image's memory layout: 8 in a 64-bit image, 4 in a
        #: 32-bit one, 0 when unknown.  An array of pointers allocates this many bytes per element.
        self.pointer_size = pointer_size if pointer_size in (4, 8) else 0
        #: Correlation-descriptor length in bytes (4, 6 or 16); derived from ``robust`` unless given.
        self.corr_size = corr_size if corr_size in CORR_SIZES else corr_size_for(robust)
        self._seen: Dict[int, object] = {}
        self._count = 0
        #: An optional record budget below :data:`MAX_TYPES` (a per-analysis budget shared by several decoders).
        self._limit = limit
        self._tick = tick
        #: Every ArrayType / StructType record created, in the order they were decoded.
        self.counted: List[object] = []
        #: Offsets of structs whose conformant/varying array description could not be decoded.
        self.incomplete_structs: List[int] = []
        #: Offsets of structs, arrays and unions whose member, pointer layout or arm descriptions could not
        #: all be decoded (the types those reach were not checked).
        self.incomplete_pointees: List[int] = []
        #: Array offset -> ``(fc, offset)`` of the first counted struct that embeds that array description.
        self.enclosing: Dict[int, Tuple[str, int]] = {}

    @property
    def cap(self) -> int:
        """The most type records this decoder creates before it raises :class:`~.errors.LimitError`."""
        return MAX_TYPES if self._limit is None else max(0, min(self._limit, MAX_TYPES))

    @property
    def exhausted(self) -> bool:
        """True once the record cap is reached: every later new root raises at once."""
        return self._count >= self.cap

    @property
    def records(self) -> int:
        return self._count

    def decode(self, offset: int, depth: int = 0):
        if offset < 0 or offset >= len(self.data):
            raise ParseError("type offset out of range", offset)
        if offset in self._seen:
            return self._seen[offset]
        if depth > MAX_DEPTH:
            raise LimitError("type nesting too deep", offset)
        if self._count >= self.cap:
            raise LimitError("too many type records", offset)
        self._count += 1
        if self._tick is not None and self._count % _DECODE_TICK == 0:
            self._tick()
        # A placeholder guards against infinite recursion on a self-referential type while it is decoded.
        self._seen[offset] = SimpleType(fc_name(self.data[offset]), offset)
        try:
            result = self._decode_at(offset, depth)
        except Exception:
            # Never leave the placeholder behind on failure: a later (shallower) root must be able to
            # decode this offset again instead of silently getting an empty SimpleType.
            del self._seen[offset]
            raise
        self._seen[offset] = result
        if isinstance(result, (ArrayType, StructType)):
            self.counted.append(result)
        return result

    def _decode_at(self, offset: int, depth: int):
        reader = ByteReader(self.data, offset)
        code = reader.u8()
        name = fc_name(code)
        if name in _ARRAY_FCS:
            return self._array(name, offset, reader, depth)
        if name in _STRUCT_FCS:
            return self._struct(name, offset, reader, depth)
        if name == "FC_EMBEDDED_COMPLEX":
            reader.u8()  # padding / alignment
            target = offset + 2 + reader.i16()
            return self.decode(target, depth + 1)
        if name in ("FC_RP", "FC_UP", "FC_OP", "FC_FP"):
            return self._pointer(name, offset, reader, depth)
        if name in ("FC_ENCAPSULATED_UNION", "FC_NON_ENCAPSULATED_UNION"):
            self._guarded(lambda: self._union(name, reader, depth), offset)
            return SimpleType(name, offset, 0)
        for string_code, element_fc, element_size in _SIZED_STRINGS:
            if code == string_code and reader.pos < len(self.data) and self.data[reader.pos] == FC_STRING_SIZED:
                reader.u8()  # FC_STRING_SIZED
                conformance = read_correlation(reader, self.robust, self.corr_size)
                return ArrayType(name, offset, element_size, conformance, None, element_fc)
        return SimpleType(name, offset, base_size(name))

    # -- embedded pointees ---------------------------------------------------------------------------------
    def _guarded(self, walk: Callable[[], None], origin: int) -> None:
        """Run an embedded-pointee walk; a malformed layout is recorded, never fatal to the enclosing type.

        A work cap (:class:`~.errors.LimitError`) still propagates so the caller reports it.
        """
        try:
            walk()
        except LimitError:
            raise
        except ParseError:
            self.incomplete_pointees.append(origin)

    def _follow(self, target: int, depth: int, origin: int) -> None:
        """Decode the type at ``target`` for its counted records; a failure is recorded against ``origin``."""
        self._guarded(lambda: self.decode(target, depth + 1), origin)

    def _follow_pointer(self, at: int, depth: int, origin: int) -> bool:
        """Follow the 4-byte pointer description at ``at``; False (and recorded) when it is not one."""
        if not 0 <= at < len(self.data) or self.data[at] not in _POINTER_CODES:
            self.incomplete_pointees.append(origin)
            return False
        self._follow(at, depth, origin)
        return True

    def _pp_layout(self, reader: ByteReader, depth: int, origin: int) -> None:
        """Walk an ``FC_PP FC_PAD {pointer instance} FC_END`` pointer layout, following every pointer."""
        reader.u8()  # FC_PP
        reader.u8()  # FC_PAD
        while True:
            kind = reader.u8()
            if kind == FC_END:
                return
            if kind == FC_NO_REPEAT:
                reader.u8()  # FC_PAD
                count = 1
                pairs = False
            elif kind == FC_FIXED_REPEAT:
                reader.u8()  # FC_PAD
                reader.u16()  # iterations
                reader.u16()  # increment
                reader.u16()  # offset to the array
                count = reader.u16()
                pairs = True
            elif kind == FC_VARIABLE_REPEAT:
                reader.u8()  # FC_FIXED_OFFSET or FC_VARIABLE_OFFSET
                reader.u16()  # increment
                reader.u16()  # offset to the array
                count = reader.u16()
                pairs = True
            else:
                raise ParseError("unknown pointer-layout entry", reader.pos - 1)
            if not pairs:
                reader.u16()  # offset to the pointer in memory
                reader.u16()  # offset to the pointer in the buffer
            for index in range(count):
                if pairs:
                    reader.u16()
                    reader.u16()
                at = reader.pos
                reader.skip(4)  # every read is bounded, so ``count`` cannot run past the format string
                self._follow_pointer(at, depth, origin)

    def _bogus_members(self, offset: int, members: int, pointer_layout: Optional[int], depth: int) -> None:
        """Walk an FC_BOGUS_STRUCT member layout; follow embedded-complex members and each FC_POINTER's pointee."""
        reader = ByteReader(self.data, members)
        pointers = 0
        while True:
            code = reader.u8()
            if code == FC_END:
                break
            if code == FC_EMBEDDED_COMPLEX:
                at = reader.pos - 1
                reader.skip(3)  # memory pad and the offset (decoded by the record at ``at``)
                self._follow(at, depth, offset)
            elif code == FC_POINTER:
                pointers += 1
            elif code not in _SINGLE_MEMBER_CODES:
                raise ParseError("unknown struct member", reader.pos - 1)
        if pointer_layout is None:
            if pointers:  # pointer members but no pointer layout: their pointees cannot be reached
                self.incomplete_pointees.append(offset)
            return
        for index in range(pointers):  # one 4-byte pointer description per FC_POINTER member, in order
            if not self._follow_pointer(pointer_layout + 4 * index, depth, offset):
                return  # a misaligned layout: the later entries cannot be trusted

    def _union(self, name: str, reader: ByteReader, depth: int) -> None:
        """Walk the arms of an encapsulated or non-encapsulated union and follow each arm type."""
        origin = reader.pos - 1
        reader.u8()  # switch type
        if name == "FC_NON_ENCAPSULATED_UNION":
            read_correlation(reader, self.robust, self.corr_size)  # switch_is
            at = reader.pos
            arms = ByteReader(self.data, at + reader.i16())
        else:
            arms = reader
        arms.u16()  # memory size
        count = arms.u16() & 0x0FFF
        for index in range(count):
            arms.u32()  # case value
            self._arm(arms, depth, origin)
        self._arm(arms, depth, origin)  # the default arm

    def _arm(self, reader: ByteReader, depth: int, origin: int) -> None:
        at = reader.pos
        value = reader.u16()
        if value in (0, 0xFFFF) or (value & 0xFF00) == 0x8000:  # empty / no default / inline simple type
            return
        delta = value - 0x10000 if value & 0x8000 else value
        self._follow(at + delta, depth, origin)

    def _element(self, reader: ByteReader, offset: int, depth: int) -> Tuple[str, int]:
        """Decode the element description that follows an array header; return its ``(fc, size)``."""
        if reader.pos >= len(self.data):
            return "", 0
        code = self.data[reader.pos]
        name = fc_name(code)
        if name == "FC_EMBEDDED_COMPLEX":
            inner = self.decode(reader.pos, depth + 1)
            if isinstance(inner, StructType):
                return inner.fc, inner.memory_size  # one element is the whole struct, not its embedded array
            if isinstance(inner, ArrayType):
                return inner.fc, inner.element_size
            return getattr(inner, "fc", name), getattr(inner, "size", 0)
        if name in ("FC_RP", "FC_UP", "FC_OP", "FC_FP"):
            self._follow(reader.pos, depth, offset)  # an array of pointers: the pointees can hold counted types
            return name, self.pointer_size  # one element is one pointer in memory (0 when the bitness is unknown)
        if name == "FC_POINTER":
            return name, 0
        if name in ("FC_INT3264", "FC_UINT3264") and self.pointer_size:
            return name, self.pointer_size  # __int3264 is pointer-sized in memory
        return name, base_size(name)

    def _pointer(self, name: str, offset: int, reader: ByteReader, depth: int):
        flags = reader.u8()
        if flags & _FC_SIMPLE_POINTER:
            # ``FC_xP flags base_type FC_PAD``: the pointee is an inline base type, nothing to follow.
            return SimpleType(name, offset, 0)
        # ``FC_xP flags offset<2>``: the offset is relative to its own field.
        at = reader.pos
        target = at + reader.i16()
        if 0 <= target < len(self.data):
            self.decode(target, depth + 1)
        return SimpleType(name, offset, 0)

    def _complex_correlation(self, reader: ByteReader) -> Optional[Correlation]:
        """A bogus-array correlation; an all-0xFF descriptor means "none" (not conformant / not varying)."""
        at = reader.pos
        if bytes(self.data[at:at + 4]) == b"\xff\xff\xff\xff":
            reader.skip(self.corr_size)
            return None
        return read_correlation(reader, self.robust, self.corr_size)

    def _array(self, name: str, offset: int, reader: ByteReader, depth: int) -> ArrayType:
        reader.u8()  # alignment
        conformance: Optional[Correlation] = None
        variance: Optional[Correlation] = None
        element_size = 0
        if name == "FC_CARRAY":
            element_size = reader.u16()
            conformance = read_correlation(reader, self.robust, self.corr_size)
        elif name == "FC_CVARRAY":
            element_size = reader.u16()
            conformance = read_correlation(reader, self.robust, self.corr_size)
            variance = read_correlation(reader, self.robust, self.corr_size)
        elif name == "FC_SMFARRAY":
            reader.u16()  # total byte size
        elif name == "FC_LGFARRAY":
            reader.u32()
        elif name == "FC_SMVARRAY":
            reader.u16()  # total size
            reader.u16()  # number of elements
            element_size = reader.u16()
            variance = read_correlation(reader, self.robust, self.corr_size)
        elif name == "FC_LGVARRAY":
            reader.u32()
            reader.u32()
            element_size = reader.u16()
            variance = read_correlation(reader, self.robust, self.corr_size)
        elif name == "FC_BOGUS_ARRAY":
            reader.u16()  # number of fixed elements
            conformance = self._complex_correlation(reader)
            variance = self._complex_correlation(reader)
        element_fc, element_bytes = "", 0
        if reader.pos < len(self.data) and self.data[reader.pos] == FC_PP and name != "FC_BOGUS_ARRAY":
            layout_ok = [False]

            def walk() -> None:
                self._pp_layout(reader, depth, offset)
                layout_ok[0] = True

            self._guarded(walk, offset)
            if layout_ok[0]:
                element_fc, element_bytes = self._element(reader, offset, depth)
        else:
            element_fc, element_bytes = self._element(reader, offset, depth)
        if not element_size:
            element_size = element_bytes
        return ArrayType(name, offset, element_size, conformance, variance, element_fc)

    def _struct(self, name: str, offset: int, reader: ByteReader, depth: int) -> StructType:
        reader.u8()  # alignment
        memory_size = reader.u16()
        conformance: Optional[Correlation] = None
        variance: Optional[Correlation] = None
        element_size = 0
        array_target: Optional[int] = None
        pointer_layout: Optional[int] = None
        members: Optional[int] = None
        if name in ("FC_CSTRUCT", "FC_CVSTRUCT", "FC_CPSTRUCT"):
            at = reader.pos
            array_target = at + reader.i16()
        elif name == "FC_BOGUS_STRUCT":
            # -Oicf ABI: the first short after memory_size is the offset to the conformant/varying
            # array description (0 when there is none); the second is the offset to the pointer
            # layout (one 4-byte pointer description per FC_POINTER member).  Both are relative to
            # their own field.
            at = reader.pos
            delta = reader.i16()  # offset to the conformant/varying array description, or 0
            array_target = at + delta if delta else None
            at = reader.pos
            ptr_delta = reader.i16()  # offset to the pointer layout, or 0
            pointer_layout = at + ptr_delta if ptr_delta else None
            members = reader.pos  # the member layout follows the two offsets
        if array_target is not None and 0 <= array_target < len(self.data):
            try:
                inner = self.decode(array_target, depth + 1)
            except LimitError:
                raise  # a work cap is reported by the caller, never hidden as "no conformance"
            except ParseError:
                inner = None
                self.incomplete_structs.append(offset)
            if isinstance(inner, ArrayType):
                conformance = inner.conformance
                variance = inner.variance
                element_size = inner.element_size
                self.enclosing.setdefault(array_target, (name, offset))
            else:
                array_target = None
        else:
            array_target = None
        if name in ("FC_PSTRUCT", "FC_CPSTRUCT", "FC_CVSTRUCT"):
            if reader.pos < len(self.data) and self.data[reader.pos] == FC_PP:
                self._guarded(lambda: self._pp_layout(reader, depth, offset), offset)
        elif members is not None:
            self._guarded(lambda: self._bogus_members(offset, members, pointer_layout, depth), offset)
        return StructType(name, offset, memory_size, conformance, variance, element_size,
                          -1 if array_target is None else array_target)


def _handle_length(data, pos: int) -> int:
    """Bytes the inline explicit-handle descriptor at ``pos`` occupies (0 when there is no explicit handle)."""
    if pos >= len(data):
        return 0
    code = data[pos]
    if code == FC_BIND_PRIMITIVE:
        return 4
    if code in (FC_BIND_GENERIC, FC_BIND_CONTEXT):
        return 6
    raise ParseError("unknown explicit binding handle", pos)


def decode_proc(data, offset: int, is64: bool) -> Procedure:
    """Decode one procedure description at ``offset`` in the proc format string.

    Raises :class:`~.errors.ParseError` when the bytes do not form a plausible
    ``-Oicf`` procedure header; the caller skips such a procedure.
    """
    reader = ByteReader(data, offset)
    handle_type = reader.u8()
    oi_flags = reader.u8()
    if oi_flags & _OI_HAS_RPCFLAGS:
        reader.skip(4)
    reader.u16()  # proc number in the header is the dispatch slot; the caller passes the table index
    reader.u16()  # stack size
    if handle_type == 0:
        reader.skip(_handle_length(data, reader.pos))
    client_buffer = reader.u16()
    server_buffer = reader.u16()
    if client_buffer > 0xFFFF or server_buffer > 0xFFFF:  # pragma: no cover - u16 cannot exceed this
        raise ParseError("implausible buffer size", offset)
    oi2_flags = reader.u8()
    number_params = reader.u8()
    if number_params > MAX_PARAMS:
        raise LimitError("too many parameters", offset)
    has_new_corr = has_range = False
    if oi2_flags & _OI2_HAS_EXTENSIONS:
        ext_size = reader.u8()
        if ext_size < 2:
            raise ParseError("short procedure extension", offset)
        flags2 = reader.u8()
        has_new_corr = bool(flags2 & _OI2FLAGS2_HAS_NEW_CORR)
        has_range = bool(flags2 & _OI2FLAGS2_HAS_RANGE_ON_CONFORMANCE)
        reader.skip(ext_size - 2)
    params: List[ProcParam] = []
    for index in range(number_params):
        attrs = reader.u16()
        stack_offset = reader.u16()
        type_field = reader.u16()
        is_basetype = bool(attrs & _PARAM_IS_BASETYPE)
        type_fc = fc_name(type_field & 0xFF) if is_basetype else ""
        params.append(ProcParam(index=index, is_in=bool(attrs & _PARAM_IS_IN),
                                is_out=bool(attrs & _PARAM_IS_OUT), is_basetype=is_basetype,
                                is_simple_ref=bool(attrs & _PARAM_IS_SIMPLE_REF),
                                type_offset=0 if is_basetype else type_field, type_fc=type_fc,
                                stack_offset=stack_offset))
    return Procedure(index=0, proc_num=0, offset=offset, params=tuple(params), has_new_corr=has_new_corr,
                     has_range_on_conformance=has_range)


def scan_records(data, robust: bool) -> Iterator[int]:
    """Offsets in a type format string where an array or conformant/complex struct opcode begins.

    A best-effort secondary source used when no procedure of an interface decodes: it
    yields every offset whose format character is an array or counted-struct opcode
    and whose next byte is a valid alignment (0, 1, 3 or 7: every array and struct
    record carries one there).  A byte that fails that test cannot start a record.
    The caller decodes and validates each candidate before trusting it.
    """
    limit = min(len(data), MAX_TYPES)
    for pos in range(limit):
        name = fc_name(data[pos])
        if name in _ARRAY_FCS or name in _STRUCT_FCS:
            if pos + 1 < len(data) and data[pos + 1] in _RECORD_ALIGNMENTS:
                yield pos


#: The alignment byte of an array or struct record: the alignment minus one (1, 2, 4 or 8 bytes).
_RECORD_ALIGNMENTS = (0, 1, 3, 7)


def plausible_correlation(corr: Optional[Correlation]) -> bool:
    """True when a decoded correlation descriptor could have been written by MIDL.

    A known correlation kind is required; a field-driven one must read an integer base type
    (``FC_BYTE`` .. ``FC_ULONG``, ``FC_HYPER``, ``FC_ENUM16``/``FC_ENUM32``).
    Used to reject byte-scan candidates; ``None`` (no descriptor) is plausible.
    """
    if corr is None:
        return True
    if corr.kind.startswith("unknown"):
        return False
    if corr.kind == "constant":
        return True
    return corr.value_fc in _CORR_VALUE_FCS


def plausible_record(data, record) -> bool:
    """True when a decoded array/struct record passes the structural checks MIDL output always meets.

    The byte after the opcode is a valid alignment (sized strings carry ``FC_STRING_SIZED`` there
    instead) and every correlation descriptor is :func:`plausible_correlation`.  Used to reject
    byte-scan candidates that are not record starts; it cannot prove a candidate is a real record.
    """
    if not isinstance(record, (ArrayType, StructType)):
        return False
    offset = record.offset
    if not 0 <= offset < len(data) - 1:
        return False
    second = data[offset + 1]
    if record.fc in _ARRAY_FCS or record.fc in _STRUCT_FCS:
        if second not in _RECORD_ALIGNMENTS:
            return False
    elif second != FC_STRING_SIZED:
        return False
    return plausible_correlation(record.conformance) and plausible_correlation(record.variance)


#: Format characters a field-driven correlation can read: the integer base types its 4-bit field can name.
_CORR_VALUE_FCS = ("FC_BYTE", "FC_CHAR", "FC_SMALL", "FC_USMALL", "FC_WCHAR", "FC_SHORT", "FC_USHORT", "FC_LONG",
                   "FC_ULONG", "FC_HYPER", "FC_ENUM16", "FC_ENUM32")
