"""Build synthetic PE images with a complete, documented NDR format-string chain.

The builder lays out, in one read-only data section, the type and procedure
format strings, the per-procedure offset array, the dispatch table, the
``MIDL_STUB_DESC`` and ``MIDL_SERVER_INFO`` structures and the
``RPC_SERVER_INTERFACE`` with its NDR transfer-syntax identifier, then wraps a
minimal PE around it.  Pointers are preferred-base virtual addresses, exactly as
a linked image stores them, so the plugin's locator and interpreter run the full
pipeline.  Nothing here is copied from any binary; the layouts are the public SDK
ABI, re-derived.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Sequence, Tuple

# Format characters used by the fixtures (ndrtypes.h values).
FC_LONG = 0x08
FC_ULONG = 0x09
FC_SHORT = 0x06
FC_HYPER = 0x0B
FC_CARRAY = 0x1B
FC_CVARRAY = 0x1C
FC_BOGUS_ARRAY = 0x21
FC_CSTRUCT = 0x17
FC_BOGUS_STRUCT = 0x1A
FC_END = 0x5B
FC_PAD = 0x5C
FC_POINTER = 0x36

IMAGE_BASE_64 = 0x140000000
IMAGE_BASE_32 = 0x00400000
SECTION_RVA = 0x1000

# Transfer-syntax identifiers (GUID little-endian + MajorVersion/MinorVersion u16 pair).
NDR20_SYNTAX = (b"\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60" + struct.pack("<HH", 2, 0))
NDR64_SYNTAX = (b"\x33\x05\x71\x71\xba\xbe\x37\x49\x83\x19\xb5\xdb\xef\x9c\xcc\x36" + struct.pack("<HH", 1, 0))
SAMPLE_UUID = bytes(range(16))


def correlation(value_fc: int = FC_ULONG, offset: int = 0, corr_type: int = 0x00, operator: int = 0x00,
                robust: bool = False) -> bytes:
    """A 4-byte correlation descriptor (6 bytes with the new-correlation layout)."""
    out = bytes([(corr_type & 0xF0) | (value_fc & 0x0F), operator & 0xFF]) + struct.pack("<h", offset)
    return out + (b"\x00\x00" if robust else b"")


def correlation16(value_fc: int = FC_ULONG, offset: int = 0, corr_type: int = 0x00, operator: int = 0x00,
                  valid: int = 0, low: int = 0, high: int = 0, flags: int = 0x01) -> bytes:
    """A 16-byte correlation descriptor (new-correlation layout plus a range: valid, reserved, min, max)."""
    head = bytes([(corr_type & 0xF0) | (value_fc & 0x0F), operator & 0xFF]) + struct.pack("<h", offset)
    return head + bytes([flags, 0x00, valid, 0x00]) + struct.pack("<II", low, high)


def carray(element_size: int, conf_offset: int = 0, element_fc: int = FC_ULONG, align: int = 3,
           robust: bool = False, corr_type: int = 0x00) -> bytes:
    return (bytes([FC_CARRAY, align]) + struct.pack("<H", element_size)
            + correlation(FC_ULONG, conf_offset, corr_type, robust=robust) + bytes([element_fc]))


def cvarray(element_size: int, conf_offset: int, var_offset: int, element_fc: int = FC_ULONG, align: int = 3,
            robust: bool = False) -> bytes:
    return (bytes([FC_CVARRAY, align]) + struct.pack("<H", element_size)
            + correlation(FC_ULONG, conf_offset, robust=robust)
            + correlation(FC_ULONG, var_offset, robust=robust) + bytes([element_fc]))


def bogus_array(element_fc: int = FC_HYPER, conf_offset: int = 0, var_offset: int = 4, align: int = 7,
                robust: bool = False) -> bytes:
    return (bytes([FC_BOGUS_ARRAY, align]) + struct.pack("<H", 0)
            + correlation(FC_ULONG, conf_offset, robust=robust)
            + correlation(FC_ULONG, var_offset, robust=robust) + bytes([element_fc]))


def fixed_then_carray(element_size: int = 4) -> bytes:
    """A conformant array preceded by a base type, so the array is not at offset 0."""
    return bytes([FC_ULONG]) + carray(element_size)


def conformant_struct(array_record: bytes, memory_size: int = 0x10, robust: bool = False) -> bytes:
    """An FC_CSTRUCT whose offset field points forward to ``array_record`` (appended after the header)."""
    header = bytes([FC_CSTRUCT, 0x07]) + struct.pack("<H", memory_size)
    member = bytes([FC_END])  # a trivial member layout between the offset field and the array
    # The offset is relative to the start of the offset field itself.
    target_delta = 2 + len(member)  # size of the i16 offset field plus the member layout
    return header + struct.pack("<h", target_delta) + member + array_record


def bogus_struct(array_record: bytes, memory_size: int = 0x10, pointer_layout: bytes = b"") -> bytes:
    """An FC_BOGUS_STRUCT in the real -Oicf ABI.

    The FIRST short after ``memory_size`` is the offset to the conformant/varying
    array description (``array_record``, appended after the member layout); the
    SECOND short is the offset to the pointer layout, 0 unless ``pointer_layout``
    is given.  Both offsets are relative to their own field.
    """
    header = bytes([FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", memory_size)
    member = bytes([FC_END])  # a trivial member layout between the offset fields and the array
    array_delta = 4 + len(member)  # from the first short: past both shorts and the member layout
    ptr_delta = (2 + len(member) + len(array_record)) if pointer_layout else 0  # from the second short
    return (header + struct.pack("<h", array_delta) + struct.pack("<h", ptr_delta)
            + member + array_record + pointer_layout)


def _proc(params: Sequence[Tuple[int, int, int]], handle_type: int = 0x33, has_rpc_flags: bool = False,
          extensions: Optional[bytes] = None, explicit_handle: Optional[bytes] = None) -> bytes:
    """A single -Oicf procedure description.

    ``params`` is a sequence of ``(attributes, stack_offset, type_field)``.  When
    ``extensions`` is given it is the bytes after the extension-size byte (its
    first byte is the INTERPRETER_OPT_FLAGS2 value).
    """
    out = bytearray([handle_type, 0x08 if has_rpc_flags else 0x00])
    if has_rpc_flags:
        out += struct.pack("<I", 0)
    out += struct.pack("<HH", 0, 0x20)  # proc number, stack size
    if handle_type == 0 and explicit_handle is not None:
        out += explicit_handle
    oi2_flags = 0x40 if extensions is not None else 0x00
    out += struct.pack("<HH", 0, 0)  # client and server buffer sizes
    out += bytes([oi2_flags, len(params)])
    if extensions is not None:
        out += bytes([len(extensions) + 1]) + extensions
    for attrs, stack_offset, type_field in params:
        out += struct.pack("<HHH", attrs, stack_offset, type_field)
    return bytes(out)


IN_PARAM = 0x0008
OUT_PARAM = 0x0010
SIMPLE_REF = 0x0100
BASETYPE = 0x0040


def proc(type_offsets: Sequence[int], **kwargs) -> bytes:
    """A procedure whose parameters are [in] simple-ref pointers to the given type offsets."""
    params = [(IN_PARAM | SIMPLE_REF, 8 * (i + 1), off) for i, off in enumerate(type_offsets)]
    return _proc(params, **kwargs)


def _align(value: int, to: int) -> int:
    return (value + to - 1) // to * to


class _Blob:
    """Accumulates the data-section content and hands out the VA of each appended piece."""

    def __init__(self, image_base: int) -> None:
        self.image_base = image_base
        self.buf = bytearray()

    def va(self, offset: int) -> int:
        return self.image_base + SECTION_RVA + offset

    def add(self, data: bytes, align: int = 4) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        at = len(self.buf)
        self.buf += data
        return self.va(at)


def build_interface(blob: _Blob, type_fs: bytes, proc_fs_list: Sequence[bytes], is64: bool,
                    uuid: bytes = SAMPLE_UUID, syntax: bytes = NDR20_SYNTAX,
                    routines: Optional[Sequence[int]] = None) -> int:
    """Append one interface and its chain to ``blob``; return the interface VA.

    ``routines`` fills MIDL_SERVER_INFO.DispatchTable with those server routine addresses.
    """
    ptr = 8 if is64 else 4
    type_fs_va = blob.add(type_fs)
    proc_fs = bytearray()
    offsets: List[int] = []
    for piece in proc_fs_list:
        offsets.append(len(proc_fs))
        proc_fs += piece
    proc_fs_va = blob.add(bytes(proc_fs))
    fmt_off_va = blob.add(b"".join(struct.pack("<H", o) for o in offsets))
    dispatch = struct.pack("<I", len(proc_fs_list)) + bytes(ptr + 4)  # count + padding + (null) routine table
    dispatch_va = blob.add(dispatch, align=ptr)
    stub = bytearray(0x50 if is64 else 0x30)
    struct.pack_into("<Q" if is64 else "<I", stub, 0x40 if is64 else 0x20, type_fs_va)
    stub_va = blob.add(bytes(stub), align=ptr)
    server = bytearray(0x28 if is64 else 0x18)
    pack = "<Q" if is64 else "<I"
    struct.pack_into(pack, server, 0x00, stub_va)
    struct.pack_into(pack, server, 0x10 if is64 else 0x08, proc_fs_va)
    struct.pack_into(pack, server, 0x18 if is64 else 0x0C, fmt_off_va)
    if routines is not None:
        table_va = blob.add(b"".join(struct.pack(pack, r) for r in routines), align=ptr)
        struct.pack_into(pack, server, ptr, table_va)
    server_va = blob.add(bytes(server), align=ptr)
    iface = bytearray(0x60 if is64 else 0x44)
    struct.pack_into("<I", iface, 0, 0x60 if is64 else 0x44)
    iface[4:24] = uuid + struct.pack("<HH", 1, 0)
    iface[24:44] = syntax
    struct.pack_into(pack, iface, 0x30 if is64 else 0x2C, dispatch_va)
    struct.pack_into(pack, iface, 0x50 if is64 else 0x3C, server_va)
    return blob.add(bytes(iface), align=ptr)


def _dos_and_headers(is64: bool, section_bytes: bytes) -> bytes:
    machine = 0x8664 if is64 else 0x14C
    magic = 0x20B if is64 else 0x10B
    image_base = IMAGE_BASE_64 if is64 else IMAGE_BASE_32
    opt_size = 0xF0 if is64 else 0xE0
    optional = bytearray(opt_size)
    struct.pack_into("<H", optional, 0, magic)
    if is64:
        struct.pack_into("<Q", optional, 24, image_base)
    else:
        struct.pack_into("<I", optional, 28, image_base)
    pe_off = 0x40
    coff = struct.pack("<IHHIIIHH", 0x00004550, machine, 1, 0, 0, 0, opt_size, 0x22)[4:]
    dos = bytearray(pe_off)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_off)
    headers = bytes(dos) + struct.pack("<I", 0x00004550) + coff + bytes(optional)
    raw_off = _align(len(headers) + 40, 0x200)
    raw_size = _align(len(section_bytes), 0x200)
    section = (b".rdata\x00\x00" + struct.pack("<IIII", max(len(section_bytes), 0x100), SECTION_RVA, raw_size,
                                               raw_off) + bytes(12) + struct.pack("<I", 0x40000040))
    image = bytearray(headers + section)
    image += bytes(raw_off - len(image))
    image += section_bytes + bytes(raw_size - len(section_bytes))
    return bytes(image)


def build_pe(interfaces: Sequence[Tuple[bytes, Sequence[bytes]]], is64: bool = True,
             syntaxes: Optional[Sequence[bytes]] = None) -> bytes:
    """A PE whose data section holds the given ``(type_fs, [proc_fs, ...])`` interfaces."""
    blob = _Blob(IMAGE_BASE_64 if is64 else IMAGE_BASE_32)
    syntaxes = syntaxes or [NDR20_SYNTAX] * len(interfaces)
    for (type_fs, proc_list), syntax in zip(interfaces, syntaxes):
        build_interface(blob, type_fs, proc_list, is64, syntax=syntax)
    return _dos_and_headers(is64, bytes(blob.buf))


def simple_image(is64: bool = True, robust: bool = False) -> bytes:
    """A PE with one interface: a procedure taking a conformant array, a CV array and a conformant struct."""
    conf_array = carray(element_size=8, conf_offset=0, robust=robust)                 # offset 0
    type_fs = bytearray()
    off_carray = len(type_fs)
    type_fs += conf_array
    off_cvarray = len(type_fs)
    type_fs += cvarray(element_size=4, conf_offset=0, var_offset=4, robust=robust)
    off_struct = len(type_fs)
    type_fs += conformant_struct(carray(element_size=2, conf_offset=0, robust=robust), robust=robust)
    extensions = bytes([0x01 if robust else 0x00]) + bytes(7 if is64 else 5)  # flags2 (HasNewCorrDesc) + the rest
    one = proc([off_carray, off_cvarray, off_struct], extensions=extensions)
    return build_pe([(bytes(type_fs), [one])], is64=is64)


def pe_segments(image: bytes, base: Optional[int] = None) -> List[Tuple[int, int, int, int]]:
    """``(start, length, data_offset, data_length)`` per section, as a PE loader maps ``image`` at ``base``.

    ``base`` defaults to the header ImageBase; another value models a view opened at a custom base or
    rebased.  Parsed straight from the headers the builder above writes.
    """
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    count = struct.unpack_from("<H", image, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", image, pe_off + 20)[0]
    optional = pe_off + 24
    magic = struct.unpack_from("<H", image, optional)[0]
    header_base = (struct.unpack_from("<Q", image, optional + 24)[0] if magic == 0x20B
                   else struct.unpack_from("<I", image, optional + 28)[0])
    base = header_base if base is None else base
    out = []
    for index in range(count):
        entry = optional + opt_size + 40 * index
        vsize, rva, raw_size, raw_off = struct.unpack_from("<IIII", image, entry + 8)
        out.append((base + rva, max(vsize, raw_size), raw_off, raw_size))
    return out


def spoolsv_like_bogus_array() -> bytes:
    """The shape measured in spoolsv: FC_BOGUS_ARRAY, a 16-byte conformance, an all-0xFF 16-byte variance."""
    none16 = b"\xff\xff\xff\xff" + bytes(12)
    head = bytes([FC_BOGUS_ARRAY, 0x03]) + struct.pack("<H", 0) + correlation16(FC_ULONG, -8) + none16
    return head + bytes([0x4C, 0x00]) + struct.pack("<h", 2) + bytes([FC_HYPER])


FC_USHORT = 0x07
FC_WCHAR = 0x05
FC_DIV_2 = 0x55


def unicode_string_type() -> bytes:
    """An RPC_UNICODE_STRING-like FC_BOGUS_STRUCT: two shorts and a pointer to a size_is/length_is CVARRAY."""
    members = bytes([0x06, 0x06, 0x39, FC_POINTER, FC_END, FC_PAD])  # SHORT SHORT ALIGNM8 POINTER END PAD
    header_len = 8
    layout_at = header_len + len(members)
    cv_at = layout_at + 4
    header = bytes([FC_BOGUS_STRUCT, 0x07]) + struct.pack("<H", 0x10) + struct.pack("<h", 0)
    header += struct.pack("<h", layout_at - 6)  # the second short (at 6) -> the pointer layout
    pointer = bytes([0x12, 0x20]) + struct.pack("<h", cv_at - (layout_at + 2))  # FC_UP -> the CVARRAY
    cvarray = (bytes([FC_CVARRAY, 0x01]) + struct.pack("<H", 2)
               + correlation(FC_USHORT, 2, corr_type=0x10, operator=FC_DIV_2)
               + correlation(FC_USHORT, 0, corr_type=0x10, operator=FC_DIV_2) + bytes([FC_WCHAR, FC_END]))
    return header + members + pointer + cvarray
