"""Locate RPC/COM interfaces in a PE and resolve their NDR format-string chain.

The anchor is the DCE/RPC transfer-syntax identifier that every
``RPC_SERVER_INTERFACE`` / ``RPC_CLIENT_INTERFACE`` carries: the NDR20 syntax
GUID ``8a885d04-1ceb-11c9-9fe8-08002b104860`` v2.0 (or the NDR64 syntax
``71710533-beba-4937-8319-b5dbef9ccc36`` v1.0).  From an interface the chain is
``InterpreterInfo -> MIDL_SERVER_INFO -> {pStubDesc -> pFormatTypes, ProcString,
FmtStringOffset, DispatchTable count}``.  Every pointer is a preferred-base
virtual address, validated against the section table before it is followed;
nothing read from the file is trusted.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .errors import MAX_INTERFACES, MAX_PROCS, MAX_SCAN_BYTES
from .pe import PeFile

__all__ = ["CLIENT_INTERFACE_NOTE", "NDR20_SIGNATURE", "NDR64_SIGNATURE", "UNRESOLVED_NOTE", "LocatedInterface", "format_guid", "iter_signatures", "locate"]

#: ``RPC_SYNTAX_IDENTIFIER`` bytes (GUID little-endian + ``MajorVersion``/``MinorVersion`` u16 pair).
NDR20_SIGNATURE = (b"\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60"
                   b"\x02\x00\x00\x00")
NDR64_SIGNATURE = (b"\x33\x05\x71\x71\xba\xbe\x37\x49\x83\x19\xb5\xdb\xef\x9c\xcc\x36"
                   b"\x01\x00\x00\x00")
#: The transfer-syntax field sits after Length (u32) and the interface id (RPC_IF_ID, 20 bytes).
_TRANSFER_SYNTAX_OFFSET = 24
#: Byte windows one search covers (a find over a whole large section holds the GIL for ~0.5 s per 32 MiB).
_SEARCH_WINDOW = 1 << 20
#: sizeof(RPC_SERVER_INTERFACE) == sizeof(RPC_CLIENT_INTERFACE): the exact Length field value per word size.
_INTERFACE_LENGTH_64 = 0x60
_INTERFACE_LENGTH_32 = 0x44
CLIENT_INTERFACE_NOTE = "RPC client interface (no server dispatch table); not a server-side unmarshalling surface"
UNRESOLVED_NOTE = "NDR20 interface detected; its format-string chain could not be resolved"
#: How often the per-procedure offset loop polls the cancel callback (the poll is itself time-throttled).
_LOOP_TICK = 1024


@dataclass(frozen=True)
class LocatedInterface:
    """An interface found in the PE, with the byte buffers its format strings live in.

    For an NDR20 interface, ``proc_string`` and ``type_string`` are section-bounded
    views (offset 0 is each format string's start) and ``fmt_offsets`` are the
    per-procedure offsets into ``proc_string``; an entry that could not be read is
    kept as ``-1`` and one past the proc string is kept as read, so the index stays the
    procedure number (``unread_offsets`` counts both).  ``chain`` is the
    ``(InterpreterInfo, DispatchTable)`` address pair the format strings were reached
    through: interfaces with the same chain share the same format strings.  An NDR64
    interface is reported with ``decoded`` False and those fields empty.
    """

    uuid: str
    version: str
    syntax: str
    va: int
    file_offset: int
    decoded: bool
    proc_count: int
    fmt_offsets: Tuple[int, ...]
    proc_string: Optional[memoryview]
    type_string: Optional[memoryview]
    note: str = ""
    unread_offsets: int = 0
    chain: Tuple[int, ...] = ()
    #: Server routine address per procedure (MIDL_SERVER_INFO.DispatchTable); 0 where unreadable.
    handlers: Tuple[int, ...] = ()


def format_guid(raw: bytes) -> str:
    """Format 16 raw GUID bytes (little-endian Data1/2/3) as the canonical dashed hex string."""
    if len(raw) < 16:
        return ""
    d1 = int.from_bytes(raw[0:4], "little")
    d2 = int.from_bytes(raw[4:6], "little")
    d3 = int.from_bytes(raw[6:8], "little")
    tail = raw[8:16]
    return (f"{d1:08x}-{d2:04x}-{d3:04x}-{tail[0]:02x}{tail[1]:02x}-"
            f"{tail[2]:02x}{tail[3]:02x}{tail[4]:02x}{tail[5]:02x}{tail[6]:02x}{tail[7]:02x}")


def _backing_bytes(data):
    """``data`` as a searchable bytes-like object, without copying a whole-buffer ``memoryview``."""
    if isinstance(data, (bytes, bytearray)):
        return data
    if isinstance(data, memoryview):
        owner = data.obj
        if isinstance(owner, (bytes, bytearray)) and data.nbytes == len(owner) and data.c_contiguous:
            return owner
    return bytes(data)


def iter_signatures(data, signature: bytes, tick: Optional[Callable[[], None]] = None,
                    start: int = 0, end: Optional[int] = None):
    """Yield every offset in ``data`` where ``signature`` occurs within ``[start, end)``.

    The search runs in overlapping windows; a ``bytes`` buffer (or a ``memoryview``
    over a whole one) is searched in place, so a caller passes the whole image with
    bounds instead of copying each section.
    """
    raw = _backing_bytes(data)
    total = len(raw) if end is None else max(0, min(end, len(raw)))
    overlap = max(0, len(signature) - 1)
    pos = max(0, start)
    while pos < total:
        limit = min(total, pos + _SEARCH_WINDOW)
        hit = raw.find(signature, pos, min(total, limit + overlap))
        if hit < 0:
            pos = limit
            if tick is not None and pos < total:
                tick()
            continue
        yield hit
        pos = hit + 1


def _server_info_fields(pe: PeFile) -> Tuple[int, int, int]:
    """Field offsets inside MIDL_SERVER_INFO: ``(pStubDesc, ProcString, FmtStringOffset)``."""
    if pe.is64:
        return 0x00, 0x10, 0x18
    return 0x00, 0x08, 0x0C


def _interface_fields(pe: PeFile) -> Tuple[int, int]:
    """Field offsets inside the interface struct: ``(DispatchTable, InterpreterInfo)``."""
    return (0x30, 0x50) if pe.is64 else (0x2C, 0x3C)


def _format_types_offset(pe: PeFile) -> int:
    return 0x40 if pe.is64 else 0x20


def _resolve_ndr20(pe: PeFile, interface_va: int,
                   tick: Optional[Callable[[], None]] = None
                   ) -> Optional[Tuple[int, Tuple[int, ...], memoryview, memoryview, int, Tuple[int, int],
                                       Tuple[int, ...]]]:
    """Follow the chain from an NDR20 interface.

    Returns ``(proc_count, fmt_offsets, proc_bytes, type_bytes, unread, (interp, dispatch_table), handlers)``;
    ``handlers`` holds the server routine address per procedure (empty when the
    MIDL_SERVER_INFO DispatchTable is NULL or unreadable).
    A FmtStringOffset entry that cannot be read (``-1``) or that points past the proc
    format string is kept in place and counted in ``unread``, never silently dropped
    together with every procedure after it.
    """
    dispatch_field, interp_field = _interface_fields(pe)
    interp = pe.read_pointer(interface_va + interp_field)
    dispatch_table = pe.read_pointer(interface_va + dispatch_field)
    if not interp or not dispatch_table:
        return None
    routines = pe.read_pointer(interp + pe.pointer_size)  # MIDL_SERVER_INFO.DispatchTable (SERVER_ROUTINE[])
    stub_field, proc_field, fmt_field = _server_info_fields(pe)
    stub_desc = pe.read_pointer(interp + stub_field)
    proc_string_va = pe.read_pointer(interp + proc_field)
    fmt_offsets_va = pe.read_pointer(interp + fmt_field)
    if not stub_desc or not proc_string_va or not fmt_offsets_va:
        return None
    type_string_va = pe.read_pointer(stub_desc + _format_types_offset(pe))
    if not type_string_va:
        return None
    proc_bytes = pe.bytes_from_va(proc_string_va)
    type_bytes = pe.bytes_from_va(type_string_va)
    if proc_bytes is None or type_bytes is None:
        return None
    count = pe.read_u32_va(dispatch_table)
    if count is None or count == 0 or count > MAX_PROCS:
        return None
    offsets: List[int] = []
    handlers: List[int] = []
    unread = 0
    for index in range(count):
        if tick is not None and index % _LOOP_TICK == 0:
            tick()
        if routines:
            handlers.append(pe.read_pointer(routines + pe.pointer_size * index) or 0)
        entry = pe.read_va(fmt_offsets_va + 2 * index, 2)
        if entry is None:
            offsets.append(-1)
            unread += 1
            continue
        value = entry[0] | (entry[1] << 8)
        if value >= len(proc_bytes):  # the entries index the PROC format string only
            unread += 1
        offsets.append(value)
    if unread >= len(offsets):  # not one usable entry: the chain was not really resolved
        return None
    return count, tuple(offsets), proc_bytes, type_bytes, unread, (interp, dispatch_table), tuple(handlers)


def _located(pe: PeFile, hit: int, syntax: str,
             tick: Optional[Callable[[], None]] = None) -> Optional[LocatedInterface]:
    interface_offset = hit - _TRANSFER_SYNTAX_OFFSET
    if interface_offset < 0:
        return None
    interface_va = pe.offset_to_va(interface_offset)
    if interface_va is None:
        return None
    length = pe.read_u32_va(interface_va)
    if length != (_INTERFACE_LENGTH_64 if pe.is64 else _INTERFACE_LENGTH_32):  # the exact struct size
        return None
    uuid_raw = pe.read_va(interface_va + 4, 20)
    if uuid_raw is None:
        return None
    uuid = format_guid(uuid_raw[:16])
    version = f"{int.from_bytes(uuid_raw[16:18], 'little')}.{int.from_bytes(uuid_raw[18:20], 'little')}"
    if syntax == "NDR64":
        return LocatedInterface(uuid, version, syntax, interface_va, interface_offset, False, 0, (), None, None,
                                note="NDR64 interface detected; NDR64 format tables are not publicly documented")
    resolved = _resolve_ndr20(pe, interface_va, tick)
    if resolved is None:
        return LocatedInterface(uuid, version, syntax, interface_va, interface_offset, False, 0, (), None, None,
                                note=_unresolved_note(pe, interface_va))
    count, offsets, proc_bytes, type_bytes, unread, chain, handlers = resolved
    return LocatedInterface(uuid, version, syntax, interface_va, interface_offset, True, count, offsets,
                            proc_bytes, type_bytes, unread_offsets=unread, chain=chain, handlers=handlers)


def _unresolved_note(pe: PeFile, interface_va: int) -> str:
    """Why an NDR20 interface was not decoded: a client interface (NULL DispatchTable) or a broken chain."""
    dispatch_field, interp_field = _interface_fields(pe)
    interp = pe.read_pointer(interface_va + interp_field)
    dispatch_table = pe.read_pointer(interface_va + dispatch_field)
    if interp and dispatch_table == 0 and pe.va_to_offset(interp) is not None:
        return CLIENT_INTERFACE_NOTE
    return UNRESOLVED_NOTE


def locate(pe: PeFile, tick: Optional[Callable[[], None]] = None,
           warnings: Optional[List[str]] = None) -> List[LocatedInterface]:
    """Every RPC/COM interface found in ``pe``'s data sections (NDR20 resolved, NDR64 detected only).

    When ``warnings`` is given, a hit of the per-section scan cap or the interface
    cap appends an explanatory, non-silent note to it (the caps never drop data
    without a record): see the suite no-silent-truncation rule.
    """
    found: List[LocatedInterface] = []
    seen = set()
    raw = _backing_bytes(pe.data)  # searched in place with per-section bounds: no per-section copy
    for section in pe.data_sections():
        base = section.raw_offset
        scan_size = section.raw_size
        if scan_size > MAX_SCAN_BYTES:
            if warnings is not None:
                warnings.append(f"section {section.name!r} is larger than the {MAX_SCAN_BYTES}-byte scan cap; "
                                f"scanning its first {MAX_SCAN_BYTES} bytes only")
            scan_size = MAX_SCAN_BYTES
        for syntax, signature in (("NDR20", NDR20_SIGNATURE), ("NDR64", NDR64_SIGNATURE)):
            for hit in iter_signatures(raw, signature, tick, base, base + scan_size):
                if hit in seen:
                    continue
                seen.add(hit)
                interface = _located(pe, hit, syntax, tick)
                if interface is not None:
                    found.append(interface)
                    if len(found) >= MAX_INTERFACES:
                        if warnings is not None:
                            warnings.append(f"interface scan stopped at the {MAX_INTERFACES}-interface cap; "
                                            f"at least {MAX_INTERFACES} interfaces are present")
                        return found
    return found
