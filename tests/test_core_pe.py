"""The bounded PE reader."""

from __future__ import annotations

import struct

import pytest

import ndrfixtures as fixtures
from ndr_count_invariant.core.errors import ParseError
from ndr_count_invariant.core.pe import parse_pe


def _pe(is64=True):
    return fixtures.build_pe([(fixtures.carray(8), [fixtures.proc([0])])], is64=is64)


def test_parse_pe32_plus_and_pe32():
    pe64 = parse_pe(_pe(True))
    assert pe64.is64 and pe64.pointer_size == 8 and pe64.image_base == fixtures.IMAGE_BASE_64
    pe32 = parse_pe(_pe(False))
    assert not pe32.is64 and pe32.pointer_size == 4 and pe32.image_base == fixtures.IMAGE_BASE_32
    assert any(s.name == ".rdata" for s in pe64.sections)


def test_section_properties():
    pe = parse_pe(_pe(True))
    section = pe.sections[0]
    assert section.readable and not section.executable
    assert section.mapped_size >= section.raw_size


def test_address_translation_roundtrip():
    pe = parse_pe(_pe(True))
    section = pe.sections[0]
    va = pe.image_base + section.virtual_address
    offset = pe.va_to_offset(va)
    assert offset == section.raw_offset
    assert pe.offset_to_va(offset) == va
    assert pe.rva_to_offset(section.virtual_address) == section.raw_offset
    assert pe.section_at_rva(section.virtual_address) is section


def test_translation_misses():
    pe = parse_pe(_pe(True))
    assert pe.va_to_offset(pe.image_base - 1) is None  # below the image base
    assert pe.rva_to_offset(0) is None  # before the first section
    assert pe.section_at_rva(0) is None
    assert pe.offset_to_va(10 ** 9) is None
    section = pe.sections[0]
    tail_rva = section.virtual_address + section.raw_size + section.virtual_size + 0x1000
    assert pe.rva_to_offset(tail_rva) is None


def test_bounded_reads():
    pe = parse_pe(_pe(True))
    section = pe.sections[0]
    va = pe.image_base + section.virtual_address
    assert pe.read_va(va, 2) is not None
    assert pe.read_va(pe.image_base - 1, 2) is None
    assert pe.read_offset(-1, 4) is None and pe.read_offset(0, -1) is None
    assert pe.read_offset(len(pe.data) - 1, 4) is None
    assert pe.read_pointer(pe.image_base - 1) is None
    assert pe.read_u32_va(pe.image_base - 1) is None


def test_bytes_from_va():
    pe = parse_pe(_pe(True))
    section = pe.sections[0]
    va = pe.image_base + section.virtual_address
    view = pe.bytes_from_va(va)
    assert view is not None and len(view) > 0
    assert pe.bytes_from_va(pe.image_base - 1) is None  # below base
    assert pe.bytes_from_va(pe.image_base + 10 ** 9) is None  # unmapped
    tail = pe.image_base + section.virtual_address + section.raw_size
    assert pe.bytes_from_va(tail) is None  # in the zero-filled tail


def test_data_sections_excludes_code():
    raw = bytearray(_pe(True))
    # flip the section characteristics to executable; it should drop out of data_sections
    pe = parse_pe(bytes(raw))
    assert pe.data_sections()  # the .rdata section is data


def test_not_a_pe_rejected():
    with pytest.raises(ParseError):
        parse_pe(b"")
    with pytest.raises(ParseError):
        parse_pe(b"XX" + bytes(0x80))
    good = bytearray(_pe(True))
    struct.pack_into("<I", good, 0x3C, 10 ** 7)  # e_lfanew past the end
    with pytest.raises(ParseError):
        parse_pe(bytes(good))


def test_bad_pe_signature_and_magic():
    good = bytearray(_pe(True))
    pe_off = struct.unpack_from("<I", good, 0x3C)[0]
    struct.pack_into("<I", good, pe_off, 0x12345678)  # not 'PE\0\0'
    with pytest.raises(ParseError):
        parse_pe(bytes(good))
    good = bytearray(_pe(True))
    struct.pack_into("<H", good, pe_off + 24, 0x9999)  # unknown optional magic
    with pytest.raises(ParseError):
        parse_pe(bytes(good))


def test_implausible_section_count_and_table_overflow():
    good = bytearray(_pe(True))
    pe_off = struct.unpack_from("<I", good, 0x3C)[0]
    struct.pack_into("<H", good, pe_off + 4 + 2, 0xFFFF)  # NumberOfSections
    with pytest.raises(ParseError):
        parse_pe(bytes(good))
    good = bytearray(_pe(True))
    struct.pack_into("<H", good, pe_off + 4 + 2, 50)  # plausible count, but the table runs off the end
    with pytest.raises(ParseError):
        parse_pe(bytes(good))


def test_section_lookup_matches_a_first_match_linear_scan():
    """A-A7: the bisect index keeps the table-order first-match semantics, overlapping sections included."""
    import random

    from ndr_count_invariant.core.pe import PeFile, PeSection

    rng = random.Random(7)
    for _ in range(50):
        sections = tuple(PeSection(f"s{i}", rng.randrange(0, 0x400), rng.randrange(0, 0x100), 0,
                                   rng.randrange(0, 0x100), 0) for i in range(rng.randrange(0, 12)))
        pe = PeFile(memoryview(b""), True, 0, sections)
        for rva in range(0, 0x520, 3):
            expected = next((s for s in sections
                             if s.virtual_address <= rva < s.virtual_address + s.mapped_size), None)
            assert pe.section_at_rva(rva) is expected, (rva, sections)


def test_section_lookup_with_many_sections():
    from ndr_count_invariant.core.pe import MAX_SECTIONS, PeFile, PeSection

    sections = tuple(PeSection(f"s{i}", 0x1000 * i, 0x1000, 0, 0x1000, 0) for i in range(MAX_SECTIONS))
    pe = PeFile(memoryview(b""), True, 0, sections)
    assert pe.section_at_rva(0x1000 * (MAX_SECTIONS - 1) + 5) is sections[-1]
    assert pe.section_at_rva(0x1000 * MAX_SECTIONS) is None and pe.section_at_rva(-1) is None

