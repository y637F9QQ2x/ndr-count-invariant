"""A bounded, read-only Windows PE reader over a ``memoryview``.

Only what the NDR locator needs: the machine word size, the preferred image
base, the section table, and address translation between file offsets, relative
virtual addresses and virtual addresses.  Nothing is trusted from the file: every
size and offset is range-checked, and a malformed header only ever raises
:class:`~.errors.ParseError`.
"""

from __future__ import annotations

import bisect
import heapq
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import ParseError

__all__ = ["MAX_SECTIONS", "PeSection", "PeFile", "parse_pe"]

_DOS_MAGIC = 0x5A4D  # 'MZ'
_PE_SIGNATURE = 0x00004550  # 'PE\0\0'
_MAGIC_PE32 = 0x10B
_MAGIC_PE32_PLUS = 0x20B
#: NumberOfSections is a 16-bit field; a real PE never has this many, so a larger value is rejected as junk.
MAX_SECTIONS = 4096
_SECTION_ENTRY = 40


@dataclass(frozen=True)
class PeSection:
    """One section: its name and its placement in virtual memory and in the file."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)  # IMAGE_SCN_MEM_EXECUTE

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & 0x40000000) or not self.executable  # IMAGE_SCN_MEM_READ

    @property
    def mapped_size(self) -> int:
        return max(self.virtual_size, self.raw_size)


def _rva_index(sections: Tuple[PeSection, ...]) -> Tuple[List[int], List[int], List[Optional[PeSection]]]:
    """Disjoint ``[start, end)`` RVA intervals, each owned by the FIRST section (table order) covering it.

    Built with one sweep (O(n log n)), so a lookup is a bisect instead of a scan over every section,
    with exactly the first-match semantics of a linear scan even when crafted sections overlap.
    """
    points = sorted({s.virtual_address for s in sections} | {s.virtual_address + s.mapped_size for s in sections})
    by_start = sorted(range(len(sections)), key=lambda i: sections[i].virtual_address)
    heap: List[Tuple[int, int]] = []  # (table index, end): the smallest active index owns the interval
    starts: List[int] = []
    ends: List[int] = []
    owners: List[Optional[PeSection]] = []
    nxt = 0
    for here, there in zip(points, points[1:]):
        while nxt < len(by_start) and sections[by_start[nxt]].virtual_address <= here:
            index = by_start[nxt]
            heapq.heappush(heap, (index, sections[index].virtual_address + sections[index].mapped_size))
            nxt += 1
        while heap and heap[0][1] <= here:
            heapq.heappop(heap)
        starts.append(here)
        ends.append(there)
        owners.append(sections[heap[0][0]] if heap else None)
    return starts, ends, owners


class PeFile:
    """A parsed PE image.  Address translation is clamped to each section's raw bytes."""

    __slots__ = ("data", "is64", "image_base", "sections", "pointer_size", "_starts", "_ends", "_owners")

    def __init__(self, data, is64: bool, image_base: int, sections: Tuple[PeSection, ...]) -> None:
        self.data = data
        self.is64 = is64
        self.image_base = image_base
        self.sections = sections
        self.pointer_size = 8 if is64 else 4
        self._starts, self._ends, self._owners = _rva_index(tuple(sections))

    # -- address translation ------------------------------------------------
    def section_at_rva(self, rva: int) -> Optional[PeSection]:
        at = bisect.bisect_right(self._starts, rva) - 1
        if at < 0 or rva >= self._ends[at]:
            return None
        return self._owners[at]

    def rva_to_offset(self, rva: int) -> Optional[int]:
        section = self.section_at_rva(rva)
        if section is None:
            return None
        delta = rva - section.virtual_address
        if delta >= section.raw_size:  # in the zero-filled tail; no file bytes back it
            return None
        offset = section.raw_offset + delta
        return offset if 0 <= offset < len(self.data) else None

    def va_to_offset(self, va: int) -> Optional[int]:
        if va < self.image_base:
            return None
        return self.rva_to_offset(va - self.image_base)

    def offset_to_va(self, offset: int) -> Optional[int]:
        for section in self.sections:
            start = section.raw_offset
            if start <= offset < start + section.raw_size:
                return self.image_base + section.virtual_address + (offset - start)
        return None

    # -- bounded reads ------------------------------------------------------
    def read_offset(self, offset: int, size: int) -> Optional[bytes]:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            return None
        return bytes(self.data[offset:offset + size])

    def read_va(self, va: int, size: int) -> Optional[bytes]:
        offset = self.va_to_offset(va)
        if offset is None:
            return None
        return self.read_offset(offset, size)

    def read_pointer(self, va: int) -> Optional[int]:
        raw = self.read_va(va, self.pointer_size)
        return None if raw is None else int.from_bytes(raw, "little")

    def bytes_from_va(self, va: int) -> Optional[memoryview]:
        """A ``memoryview`` of the file bytes from ``va`` to the end of its section's raw data (offset 0 = ``va``)."""
        if va < self.image_base:
            return None
        rva = va - self.image_base
        section = self.section_at_rva(rva)
        if section is None:
            return None
        delta = rva - section.virtual_address
        if delta >= section.raw_size:
            return None
        start = section.raw_offset + delta
        stop = min(section.raw_offset + section.raw_size, len(self.data))
        if start >= stop:
            return None
        return self.data[start:stop]

    def read_u32_va(self, va: int) -> Optional[int]:
        raw = self.read_va(va, 4)
        return None if raw is None else int.from_bytes(raw, "little")

    def data_sections(self) -> List[PeSection]:
        return [s for s in self.sections if s.raw_size > 0 and not s.executable]


def _u16(data, at: int) -> int:
    if at + 2 > len(data):
        raise ParseError("truncated PE header", at)
    return data[at] | (data[at + 1] << 8)


def _u32(data, at: int) -> int:
    if at + 4 > len(data):
        raise ParseError("truncated PE header", at)
    return int.from_bytes(bytes(data[at:at + 4]), "little")


def _u64(data, at: int) -> int:
    if at + 8 > len(data):
        raise ParseError("truncated PE header", at)
    return int.from_bytes(bytes(data[at:at + 8]), "little")


def parse_pe(raw: bytes) -> PeFile:
    """Parse ``raw`` as a PE image (raises :class:`~.errors.ParseError` when it is not one)."""
    data = memoryview(raw)
    if len(data) < 0x40 or _u16(data, 0) != _DOS_MAGIC:
        raise ParseError("not a PE file (no MZ header)")
    pe_off = _u32(data, 0x3C)
    if pe_off + 24 > len(data) or _u32(data, pe_off) != _PE_SIGNATURE:
        raise ParseError("not a PE file (no PE signature)", pe_off)
    coff = pe_off + 4
    section_count = _u16(data, coff + 2)
    optional_size = _u16(data, coff + 16)
    if section_count > MAX_SECTIONS:
        raise ParseError("implausible section count", coff)
    optional = coff + 20
    magic = _u16(data, optional)
    if magic == _MAGIC_PE32:
        is64 = False
        image_base = _u32(data, optional + 28)
    elif magic == _MAGIC_PE32_PLUS:
        is64 = True
        image_base = _u64(data, optional + 24)
    else:
        raise ParseError("unknown optional-header magic", optional)
    table = optional + optional_size
    if table + section_count * _SECTION_ENTRY > len(data):
        raise ParseError("section table past the end of the file", table)
    sections: List[PeSection] = []
    for index in range(section_count):
        base = table + index * _SECTION_ENTRY
        name = bytes(data[base:base + 8]).rstrip(b"\x00").decode("latin-1", "replace")
        sections.append(PeSection(
            name=name,
            virtual_size=_u32(data, base + 8),
            virtual_address=_u32(data, base + 12),
            raw_size=_u32(data, base + 16),
            raw_offset=_u32(data, base + 20),
            characteristics=_u32(data, base + 36),
        ))
    return PeFile(data, is64, image_base, tuple(sections))
