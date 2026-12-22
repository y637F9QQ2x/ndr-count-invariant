"""A bounded interpreter for Microsoft NDR (MIDL -Oicf) format strings.

The procedure format string (``__MIDL_ProcFormatString``) and the type format
string (``TypeFormatString``) are byte programs the RPC/NDR engine runs to
marshal parameters.  This module decodes the subset that describes counts and
sizes: procedure headers and parameter descriptors, conformant and varying
arrays, conformant and complex structures, and the correlation descriptors that
drive their element counts and transmitted lengths.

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
    "ByteReader", "TypeDecoder", "array_fcs", "base_size", "decode_proc", "fc_name", "is_array_fc", "is_base_fc",
    "is_struct_fc", "read_correlation", "scan_records", "struct_fcs",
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


def read_correlation(reader: ByteReader, robust: bool) -> Correlation:
    """Read one correlation descriptor (4 bytes, or 6 with the new-correlation layout)."""
    b0 = reader.u8()
    op = reader.u8()
    offset = reader.i16()
    kind = corr_type_name(b0 & 0xF0)
    value_fc = fc_name(b0 & 0x0F)
    operator = "none" if op == 0 else fc_name(op)
    if robust:
        reader.skip(2)  # NDR_CORRELATION_FLAGS and a reserved byte
    return Correlation(kind, value_fc, operator, offset, robust)


class TypeDecoder:
    """Walks the type-graph of a type format string from a set of root offsets.

    ``decode(offset)`` returns the model record at ``offset`` (an
    :class:`~.model.ArrayType`, :class:`~.model.StructType` or
    :class:`~.model.SimpleType`), following embedded-complex references,
    conformant-array descriptions and pointers.  A visited map breaks cycles and
    memoizes; the depth limit and the record cap bound a crafted input.
    """

    def __init__(self, data, robust: bool, limit: Optional[int] = None,
                 tick: Optional[Callable[[], None]] = None) -> None:
        self.data = data
        self.robust = robust
        self._seen: Dict[int, object] = {}
        self._count = 0
        #: An optional record budget below :data:`MAX_TYPES` (a per-analysis budget shared by several decoders).
        self._limit = limit
        self._tick = tick
        #: Every ArrayType / StructType record created, in the order they were decoded.
        self.counted: List[object] = []
        #: Offsets of structs whose conformant/varying array description could not be decoded.
        self.incomplete_structs: List[int] = []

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
        return SimpleType(name, offset, base_size(name))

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
        if name in ("FC_RP", "FC_UP", "FC_OP", "FC_FP", "FC_POINTER"):
            return name, 0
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
            reader.skip(6 if self.robust else 4)
            return None
        return read_correlation(reader, self.robust)

    def _array(self, name: str, offset: int, reader: ByteReader, depth: int) -> ArrayType:
        reader.u8()  # alignment
        conformance: Optional[Correlation] = None
        variance: Optional[Correlation] = None
        element_size = 0
        if name == "FC_CARRAY":
            element_size = reader.u16()
            conformance = read_correlation(reader, self.robust)
        elif name == "FC_CVARRAY":
            element_size = reader.u16()
            conformance = read_correlation(reader, self.robust)
            variance = read_correlation(reader, self.robust)
        elif name == "FC_SMFARRAY":
            reader.u16()  # total byte size
        elif name == "FC_LGFARRAY":
            reader.u32()
        elif name == "FC_SMVARRAY":
            reader.u16()  # total size
            reader.u16()  # number of elements
            element_size = reader.u16()
            variance = read_correlation(reader, self.robust)
        elif name == "FC_LGVARRAY":
            reader.u32()
            reader.u32()
            element_size = reader.u16()
            variance = read_correlation(reader, self.robust)
        elif name == "FC_BOGUS_ARRAY":
            reader.u16()  # number of fixed elements
            conformance = self._complex_correlation(reader)
            variance = self._complex_correlation(reader)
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
        if name in ("FC_CSTRUCT", "FC_CVSTRUCT", "FC_CPSTRUCT"):
            at = reader.pos
            array_target = at + reader.i16()
        elif name == "FC_BOGUS_STRUCT":
            # -Oicf ABI: the FIRST short after memory_size is the offset to the conformant/varying
            # array description (0 when there is none); the SECOND is the offset to the pointer
            # layout, which the count/size invariants do not need.  Both are relative to their own
            # field.  (Earlier code read these in the reverse order.)
            at = reader.pos
            delta = reader.i16()  # offset to the conformant/varying array description, or 0
            array_target = at + delta if delta else None
            reader.i16()  # offset to the pointer layout, or 0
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
        return StructType(name, offset, memory_size, conformance, variance, element_size)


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
    has_new_corr = False
    if oi2_flags & _OI2_HAS_EXTENSIONS:
        ext_size = reader.u8()
        if ext_size < 2:
            raise ParseError("short procedure extension", offset)
        flags2 = reader.u8()
        has_new_corr = bool(flags2 & _OI2FLAGS2_HAS_NEW_CORR)
        reader.skip(ext_size - 2)
    params: List[ProcParam] = []
    for index in range(number_params):
        attrs = reader.u16()
        reader.u16()  # stack offset
        type_field = reader.u16()
        is_basetype = bool(attrs & _PARAM_IS_BASETYPE)
        type_fc = fc_name(type_field & 0xFF) if is_basetype else ""
        params.append(ProcParam(index=index, is_in=bool(attrs & _PARAM_IS_IN),
                                is_out=bool(attrs & _PARAM_IS_OUT), is_basetype=is_basetype,
                                is_simple_ref=bool(attrs & _PARAM_IS_SIMPLE_REF),
                                type_offset=0 if is_basetype else type_field, type_fc=type_fc))
    return Procedure(index=0, proc_num=0, offset=offset, params=tuple(params), has_new_corr=has_new_corr)


def scan_records(data, robust: bool) -> Iterator[int]:
    """Offsets in a type format string where an array or conformant/complex struct opcode begins.

    A best-effort secondary source used when no procedure roots decode: it yields
    every offset whose format character is an array or counted-struct opcode.  The
    caller decodes and validates each before trusting it.
    """
    limit = min(len(data), MAX_TYPES)
    for pos in range(limit):
        name = fc_name(data[pos])
        if name in _ARRAY_FCS or name in _STRUCT_FCS:
            yield pos
