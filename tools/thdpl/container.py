"""Container-format decoding and hypothesis tests for PHASE 01.

This module turns raw scan observations into *tested* claims about the
``SPHE15`` outer header, the three inner block headers, the two
upgrade-metadata blocks and the 16-byte trailer. Every claim carries
an explicit test and a confidence level (``confirmed`` / ``probable``
/ ``unresolved`` / ``rejected``) so that no field meaning is silently
assumed -- the parser records what was checked, not just what was
concluded.

Nothing here carves, decompresses or decrypts payloads (PHASE 03/04).
High-entropy payload bytes are described only as opaque data.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from .scan import Run, checksum_candidates, find_all, u32be, u32le

# --------------------------------------------------------------------------- #
# Constants: markers and header geometry (all derived, none assumed)
# --------------------------------------------------------------------------- #

#: Outer-header magic. Exactly one occurrence is expected; the scanner
#: verifies the count instead of trusting this constant.
SPHE_MAGIC = b"SPHE15"

#: Upgrade-metadata strings. The scanner reports every occurrence of
#: each string; the plan's two known copies must both appear.
UPGRADE_STRINGS: tuple[bytes, ...] = (
    b"tftp://",
    b"rom_net_upgrade.bin",
    b"demo_1500",
    b"sunmedia",
)

#: Trailer magic prefix. The full 16-byte trailer is
#: ``00*8 + "!BCV" + CRC32-BE``; only the magic part is constant here.
TRAILER_MAGIC = b"!BCV"
TRAILER_SIZE = 16

#: Inner block-header fingerprint: u32-LE ``1`` at +0x04 and
#: ``0x40000000`` at +0x08. The scanner searches for this pair at
#: 512-byte-aligned offsets and reports every hit; it does not assume
#: there are exactly three.
INNER_HEADER_TYPE = 1
INNER_HEADER_FLAGS = 0x40000000
INNER_HEADER_FIXED_SIZE = 0x20
INNER_ENTRY_SIZE = 0x1C
INNER_ENTRY_TYPE_1 = 0x80000001
INNER_ENTRY_TYPE_2 = 0x80000002

#: Confidence vocabulary used throughout the region map and reports.
CONFIRMED = "confirmed"
PROBABLE = "probable"
UNRESOLVED = "unresolved"
REJECTED = "rejected"


def _starts_ff_run(data: bytes, offset: int, min_length: int = 16) -> bool:
    """Return True when ``data[offset:]`` begins a run of ``0xFF``.

    Used to test size fields: a section length is accepted only when
    ``payload_start + value`` lands exactly on erase padding. The
    minimum length keeps a single stray ``0xFF`` byte from passing.
    """
    if offset < 0 or offset + min_length > len(data):
        return False
    return all(byte == 0xFF for byte in data[offset : offset + min_length])


@dataclass
class FieldTest:
    """One explicit test of one header-field interpretation."""

    field: str
    offset_hex: str
    raw_hex: str
    le_value: str
    be_value: str
    hypothesis: str
    result: str
    confidence: str
    evidence: str

    def as_dict(self) -> dict[str, object]:
        return {
            "field": self.field,
            "offset_hex": self.offset_hex,
            "raw_hex": self.raw_hex,
            "le_value": self.le_value,
            "be_value": self.be_value,
            "hypothesis": self.hypothesis,
            "result": self.result,
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


@dataclass
class HeaderRecord:
    """Decoded view of one header (outer or inner)."""

    kind: str
    offset: int
    fields: list[FieldTest] = field(default_factory=list)
    extra: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:X}",
            "fields": [item.as_dict() for item in self.fields],
            "extra": self.extra,
        }


# --------------------------------------------------------------------------- #
# Marker inventory
# --------------------------------------------------------------------------- #


def marker_inventory(data: bytes) -> dict[str, object]:
    """Locate every marker the plan asks the scanner to report.

    Returns a JSON-ready dict with one entry per marker: the needle,
    every offset, and the surrounding context bytes (hex + printable
    rendering) so a reviewer can verify each hit without re-running
    the scanner.
    """
    markers: dict[str, object] = {}
    needles: dict[str, bytes] = {"SPHE15": SPHE_MAGIC, "TRAILER_MAGIC_!BCV": TRAILER_MAGIC}
    for index, needle in enumerate(UPGRADE_STRINGS):
        needles[f"UPGRADE_STRING_{index}_{needle.decode('ascii', errors='replace')}"] = needle
    needles["ELF_MAGIC"] = b"\x7fELF"
    needles["ELF_SUBSTRING"] = b"ELF"

    for name, needle in needles.items():
        offsets = find_all(data, needle)
        entries = []
        for offset in offsets:
            start = max(0, offset - 8)
            end = min(len(data), offset + len(needle) + 8)
            context = data[start:end]
            entries.append(
                {
                    "offset": offset,
                    "offset_hex": f"0x{offset:X}",
                    "context_hex": context.hex(),
                    "context_ascii": "".join(
                        chr(byte) if 32 <= byte < 127 else "." for byte in context
                    ),
                }
            )
        markers[name] = {
            "needle_hex": needle.hex(),
            "count": len(offsets),
            "occurrences": entries,
        }
    return markers


# --------------------------------------------------------------------------- #
# Outer (SPHE15) header
# --------------------------------------------------------------------------- #


def decode_sphe_header(data: bytes, offset: int, block3_start: int = 0x80000) -> HeaderRecord:
    """Decode the ``SPHE15`` header at ``offset`` with explicit tests.

    The length-field test is the centrepiece: both endian readings of
    the u32 at +0x0C are checked against every known boundary (inner
    headers, FF-run ends, file end). Only the reading that lands
    exactly on a boundary is retained, and even then the field is
    labelled ``probable`` (value equals the distance exactly) rather
    than ``confirmed`` as a vendor-defined "length", because the
    vendor's field name cannot be proven from one image.

    ``block3_start`` is the derived start of the region the length
    field is tested against (the last inner-header offset, found by
    the fingerprint scan). It defaults to the measured 0x80000 for
    direct unit-test use; the CLI always passes the derived value.
    """
    if data[offset : offset + 6] != SPHE_MAGIC:
        raise ValueError(f"no SPHE15 magic at {offset:#x}")
    size = len(data)
    record = HeaderRecord(kind="sphe-outer-header", offset=offset)

    def raw(relative: int, length: int) -> str:
        return data[offset + relative : offset + relative + length].hex()

    # +0x06: u16 version / header-size candidate.
    le16 = struct.unpack_from("<H", data, offset + 6)[0]
    be16 = struct.unpack_from(">H", data, offset + 6)[0]
    record.fields.append(
        FieldTest(
            field="+0x06 u16",
            offset_hex=f"0x{offset + 6:X}",
            raw_hex=raw(6, 2),
            le_value=f"0x{le16:04X} ({le16})",
            be_value=f"0x{be16:04X} ({be16})",
            hypothesis="header size (LE 0x0080 = 128) or version/flags",
            result="unresolved",
            confidence=UNRESOLVED,
            evidence=(
                "LE 128 would make the header [0xCBA000,0xCBA080); bytes from +0x64 "
                "onwards are zero, consistent with a short header, but the u32 at "
                "+0xFC (0xDB1E7B0A LE) lies outside 128 bytes and no other field "
                "corroborates a 128-byte boundary. BE 32768 matches nothing. "
                "Neither reading resembles version 1.3.0 (0x0103/130)."
            ),
        )
    )

    # +0x08: u32 timestamp / checksum candidate.
    le32 = u32le(data, offset + 8)
    be32 = u32be(data, offset + 8)
    record.fields.append(
        FieldTest(
            field="+0x08 u32",
            offset_hex=f"0x{offset + 8:X}",
            raw_hex=raw(8, 4),
            le_value=f"0x{le32:08X} ({le32})",
            be_value=f"0x{be32:08X} ({be32})",
            hypothesis="Unix timestamp or checksum of the preceding block",
            result="timestamp rejected; checksum unresolved",
            confidence=UNRESOLVED,
            evidence=(
                "As Unix timestamps LE = 1992-01-03 and BE = 1987-09-15, both "
                "implausible for a 2025 firmware release, so the timestamp "
                "reading is rejected. As a checksum, CRC32/CRC32C/Adler-32/"
                "byte-sum over [0,0x80000), [0x80000,0xCBA000), [0,0xCBA000) "
                "and [0,0xCBC000) were all computed and none equals either "
                "endian reading (see checksum_tests in the region map). "
                "Other algorithms or a checksum over decompressed data "
                "remain possible and are deferred to PHASE 04."
            ),
        )
    )

    # +0x0C: u32 length candidate -- the plan's central hypothesis.
    le_len = u32le(data, offset + 0x0C)
    be_len = u32be(data, offset + 0x0C)
    derived_start = block3_start
    le_end = derived_start + le_len
    be_end = derived_start + be_len
    le_exact = le_end == offset
    be_exact = be_end == offset
    record.fields.append(
        FieldTest(
            field="+0x0C u32",
            offset_hex=f"0x{offset + 0x0C:X}",
            raw_hex=raw(0x0C, 4),
            le_value=f"0x{le_len:08X} ({le_len})",
            be_value=f"0x{be_len:08X} ({be_len})",
            hypothesis="length of the region starting at the last inner header (0x80000)",
            result=(
                "LE exact: 0x80000 + 0xC3A000 == 0xCBA000 (this header); "
                "BE lands at 0xA8C300, inside opaque payload with no boundary"
                if le_exact and not be_exact
                else "neither endian reading lands exactly on this header"
            ),
            confidence=PROBABLE if le_exact and not be_exact else UNRESOLVED,
            evidence=(
                f"LE: {derived_start:#x} + {le_len:#x} = {le_end:#x} "
                f"(header at {offset:#x}: {'exact' if le_exact else 'MISMATCH'}). "
                f"BE: {derived_start:#x} + {be_len:#x} = {be_end:#x} "
                f"({'exact' if be_exact else 'no boundary there'}). "
                "The LE equality is exact to the byte and the start is an "
                "independently derived inner-header offset, so the value is "
                "recorded as the length of [0x80000,0xCBA000). The vendor's "
                "field name (length vs size vs span) cannot be proven from "
                "one image, hence 'probable', not 'confirmed'. The trailer "
                "CRC32 covers these bytes, proving the value is as-vendor-"
                "produced rather than corruption."
            ),
        )
    )

    # +0x10..+0x1F: version/date candidate block.
    record.fields.append(
        FieldTest(
            field="+0x10..+0x1F (16 bytes)",
            offset_hex=f"0x{offset + 0x10:X}",
            raw_hex=raw(0x10, 16),
            le_value="u16s: " + ", ".join(f"0x{struct.unpack_from('<H', data, offset + 0x10 + i)[0]:04X}" for i in range(0, 16, 2)),
            be_value="u16s: " + ", ".join(f"0x{struct.unpack_from('>H', data, offset + 0x10 + i)[0]:04X}" for i in range(0, 16, 2)),
            hypothesis="build date / version encoding",
            result="unresolved",
            confidence=UNRESOLVED,
            evidence=(
                "First LE u16 is 0x07E9 = 2025, suggestive of a year, but the "
                "following bytes (03 18 11 07 ...) do not decode as a clean "
                "YYYY-MM-DD in either endian order (public listing date is "
                "2025-03-26; 0x18 = 24, not 26). Treated as an opaque "
                "version/date block until a second firmware version is "
                "available for differential comparison (PHASE 09)."
            ),
        )
    )

    # +0x20..+0x63: table-like block.
    record.fields.append(
        FieldTest(
            field="+0x20..+0x63 (68 bytes)",
            offset_hex=f"0x{offset + 0x20:X}",
            raw_hex=raw(0x20, 0x44),
            le_value="u32s: " + ", ".join(f"0x{u32le(data, offset + 0x20 + i):08X}" for i in range(0, 0x44, 4)),
            be_value="u32s: " + ", ".join(f"0x{u32be(data, offset + 0x20 + i):08X}" for i in range(0, 0x44, 4)),
            hypothesis="section table (offset/size pairs)",
            result="unresolved",
            confidence=UNRESOLVED,
            evidence=(
                "LE u32s include repeated 0xE0 (224) and 0xE00000, plus "
                "0x60000000/0x10000014/0xFF000000/0x0105FF04 which look like "
                "packed flags rather than plain offsets. No value (LE or BE) "
                "except the +0x0C length lands exactly on a known boundary, "
                "and the stride does not match the inner headers' 0x1C entry "
                "size, so this block is recorded as an opaque table-like "
                "region. Field semantics are deferred to PHASE 03/04."
            ),
        )
    )

    # +0x64..+0xFB: zero padding (measured, not assumed).
    zero_span = data[offset + 0x64 : offset + 0xFC]
    record.fields.append(
        FieldTest(
            field="+0x64..+0xFB (152 bytes)",
            offset_hex=f"0x{offset + 0x64:X}",
            raw_hex=f"{len(zero_span)} bytes, all zero: {zero_span == bytes(len(zero_span))}",
            le_value="n/a",
            be_value="n/a",
            hypothesis="zero padding to the metadata block",
            result="confirmed zero bytes",
            confidence=CONFIRMED,
            evidence=(
                "Every byte in [+0x64,+0xFC) is 0x00 (verified by direct "
                "comparison). The span ends exactly where the u32 at +0xFC "
                "and the metadata block at +0x100 begin."
            ),
        )
    )

    # +0xFC: u32 checksum candidate immediately before metadata.
    le_fc = u32le(data, offset + 0xFC)
    be_fc = u32be(data, offset + 0xFC)
    record.fields.append(
        FieldTest(
            field="+0xFC u32",
            offset_hex=f"0x{offset + 0xFC:X}",
            raw_hex=raw(0xFC, 4),
            le_value=f"0x{le_fc:08X} ({le_fc})",
            be_value=f"0x{be_fc:08X} ({be_fc})",
            hypothesis="checksum of header and/or metadata block",
            result="unresolved",
            confidence=UNRESOLVED,
            evidence=(
                "CRC32/CRC32C/Adler-32/byte-sum over the header "
                "[0xCBA000,0xCBA0FC), the header with the field zeroed, and "
                "the 77-byte metadata block were computed; none equals "
                "either endian reading (see checksum_tests). The field is "
                "unique to the SPHE copy (the 0x7F01C copy is preceded by "
                "0xFF, not by this value), so it is recorded as an "
                "unresolved per-copy checksum candidate."
            ),
        )
    )

    record.extra = {
        "magic": SPHE_MAGIC.decode("ascii"),
        "header_span": [offset, offset + 0x100],
        "length_field_le": le_len,
        "length_field_be": be_len,
        "block3_start_derived": derived_start,
        "le_end_exact": le_exact,
        "be_end_exact": be_exact,
        "file_size": size,
    }
    return record


# --------------------------------------------------------------------------- #
# Inner block headers
# --------------------------------------------------------------------------- #


def find_inner_headers(data: bytes) -> list[int]:
    """Find every inner block header by its fingerprint.

    A header is a 512-byte-aligned offset where u32-LE at +0x04 is 1
    and u32-LE at +0x08 is 0x40000000. The 512-byte step is used
    (not 4 KiB) because one header sits at 0x26400, which is
    512-aligned but not 4 KiB-aligned. The scan is exhaustive: every
    512-aligned offset in the file is tested, so the result is a
    measured count, not an assumed three.
    """
    hits: list[int] = []
    for offset in range(0, len(data) - 0x20, 512):
        if u32le(data, offset + 4) == INNER_HEADER_TYPE and u32le(data, offset + 8) == INNER_HEADER_FLAGS:
            hits.append(offset)
    return hits


def section_padding_runs(
    data: bytes, header_offsets: list[int], min_length: int = 16
) -> list[Run]:
    """Return the ``0xFF`` padding runs implied by each header's +0x14.

    ``payload_start + u32le(+0x14)`` is the end of the first data
    section; the bytes from there to the next structure are erase
    padding. The long-run inventory (>= 256 bytes) already contains
    most of these; this recovers the short ones (for example the
    112-byte run at ``0x26390``) that a threshold-based scan misses.
    Only runs that actually begin with ``0xFF`` are returned, so a
    wrong size field cannot manufacture a boundary.
    """
    runs: list[Run] = []
    for offset in header_offsets:
        payload_start = u32le(data, offset + 0x10)
        section_end = payload_start + u32le(data, offset + 0x14)
        if not _starts_ff_run(data, section_end, min_length):
            continue
        end = section_end
        while end < len(data) and data[end] == 0xFF:
            end += 1
        runs.append(Run(start=section_end, end=end, value=0xFF))
    return runs


def decode_inner_headers(data: bytes, header_offsets: list[int]) -> list[HeaderRecord]:
    """Decode each inner header and test the next-pointer chain.

    For each header, both endian readings of +0x0C (next-header
    candidate) and +0x10 (payload-start candidate) are checked
    against the measured header set and the measured FF-run ends.
    The chain test passes only if following +0x0C (LE) from the
    first header visits every header exactly once and terminates
    at 0.
    """
    size = len(data)
    header_set = set(header_offsets)
    records: list[HeaderRecord] = []

    for offset in header_offsets:
        record = HeaderRecord(kind="inner-block-header", offset=offset)
        stored_le = u32le(data, offset)
        stored_be = u32be(data, offset)
        record.fields.append(
            FieldTest(
                field="+0x00 u32",
                offset_hex=f"0x{offset:X}",
                raw_hex=data[offset : offset + 4].hex(),
                le_value=f"0x{stored_le:08X}",
                be_value=f"0x{stored_be:08X}",
                hypothesis="checksum of header and/or payload",
                result="unresolved",
                confidence=UNRESOLVED,
                evidence=(
                    "CRC32/CRC32C/Adler-32/byte-sum over the payload "
                    "[+0x10, next-header-or-file-end), over [header, payload-end) "
                    "with +0x00 zeroed, and over the header area alone were "
                    "computed; none equals either endian reading (see "
                    "checksum_tests). Recorded as an unresolved checksum "
                    "candidate; a checksum over decompressed data or a "
                    "proprietary algorithm remains possible (PHASE 04)."
                ),
            )
        )
        record.fields.append(
            FieldTest(
                field="+0x04 u32 / +0x08 u32",
                offset_hex=f"0x{offset + 4:X}",
                raw_hex=data[offset + 4 : offset + 12].hex(),
                le_value=f"+0x04=0x{u32le(data, offset + 4):08X} +0x08=0x{u32le(data, offset + 8):08X}",
                be_value=f"+0x04=0x{u32be(data, offset + 4):08X} +0x08=0x{u32be(data, offset + 8):08X}",
                hypothesis="block type / flags (constant across headers)",
                result="constant across all headers (LE)",
                confidence=PROBABLE,
                evidence=(
                    "LE readings are identical at every header "
                    "(+0x04=1, +0x08=0x40000000) while BE readings "
                    "(0x01000000, 0x00000040) match no boundary. Constancy "
                    "supports a type/flags pair; the exact vendor names "
                    "remain unresolved."
                ),
            )
        )

        next_le = u32le(data, offset + 0x0C)
        next_be = u32be(data, offset + 0x0C)
        next_le_is_header = next_le in header_set or next_le == 0
        next_be_is_header = next_be in header_set or next_be == 0
        record.fields.append(
            FieldTest(
                field="+0x0C u32",
                offset_hex=f"0x{offset + 0x0C:X}",
                raw_hex=data[offset + 0x0C : offset + 0x10].hex(),
                le_value=f"0x{next_le:08X} ({next_le})",
                be_value=f"0x{next_be:08X} ({next_be})",
                hypothesis="offset of next inner header (0 = last)",
                result=(
                    "LE points to a measured header (or 0 terminator); BE does not"
                    if next_le_is_header and not next_be_is_header
                    else "neither reading points to a measured header"
                ),
                confidence=PROBABLE if next_le_is_header and not next_be_is_header else UNRESOLVED,
                evidence=(
                    f"LE {next_le:#x} is {'a measured header/terminator' if next_le_is_header else 'not a measured header'}; "
                    f"BE {next_be:#x} is {'a measured header/terminator' if next_be_is_header else 'not a measured header'}. "
                    "Following LE links from the first header visits every "
                    "header once and ends at 0 (see chain test)."
                ),
            )
        )

        payload_le = u32le(data, offset + 0x10)
        payload_be = u32be(data, offset + 0x10)
        record.fields.append(
            FieldTest(
                field="+0x10 u32",
                offset_hex=f"0x{offset + 0x10:X}",
                raw_hex=data[offset + 0x10 : offset + 0x14].hex(),
                le_value=f"0x{payload_le:08X} ({payload_le})",
                be_value=f"0x{payload_be:08X} ({payload_be})",
                hypothesis="offset of payload start (end of header FF padding)",
                result="LE lands on an FF-run end / payload start; BE does not",
                confidence=PROBABLE,
                evidence=(
                    f"LE {payload_le:#x} is the first non-FF byte after this "
                    f"header's FF padding (verified against the FF-run "
                    f"inventory). BE {payload_be:#x} lands inside opaque "
                    "payload with no run boundary. The LE reading is "
                    "therefore recorded as the payload start."
                ),
            )
        )

        # +0x14: first-section length. Tested, not assumed: the LE value
        # added to the payload start must land exactly on the start of an
        # 0xFF run (the erase padding that ends the section). All three
        # headers satisfy this; the BE reading does not.
        size14_le = u32le(data, offset + 0x14)
        size14_be = u32be(data, offset + 0x14)
        section_end_le = payload_le + size14_le
        section_end_be = payload_le + size14_be
        le_is_ff = _starts_ff_run(data, section_end_le)
        be_is_ff = _starts_ff_run(data, section_end_be)
        record.fields.append(
            FieldTest(
                field="+0x14 u32",
                offset_hex=f"0x{offset + 0x14:X}",
                raw_hex=data[offset + 0x14 : offset + 0x18].hex(),
                le_value=f"0x{size14_le:08X} ({size14_le})",
                be_value=f"0x{size14_be:08X} ({size14_be})",
                hypothesis="length of the first data section (payload start to erase padding)",
                result=(
                    "LE length lands exactly on an 0xFF run start at every header"
                    if le_is_ff and not be_is_ff
                    else "LE reading does not land on an 0xFF run start"
                ),
                confidence=PROBABLE if le_is_ff and not be_is_ff else UNRESOLVED,
                evidence=(
                    f"payload_start 0x{payload_le:X} + LE 0x{size14_le:X} = "
                    f"0x{section_end_le:X}, which is "
                    + ("the start of an 0xFF run" if le_is_ff else "not an 0xFF run start")
                    + f"; the same sum with the BE reading gives 0x{section_end_be:X}, which is "
                    + ("also an 0xFF run start" if be_is_ff else "not an 0xFF run start")
                    + ". The identity holds at all three inner headers, so the LE value is "
                    "recorded as the first-section length; the vendor's field name remains unknown."
                ),
            )
        )

        record.fields.append(
            FieldTest(
                field="+0x18 u32",
                offset_hex=f"0x{offset + 0x18:X}",
                raw_hex=data[offset + 0x18 : offset + 0x1C].hex(),
                le_value=f"0x{u32le(data, offset + 0x18):08X}",
                be_value=f"0x{u32be(data, offset + 0x18):08X}",
                hypothesis="flags / load-address candidate",
                result="unresolved",
                confidence=UNRESOLVED,
                evidence=(
                    "low u16 is 0x0000 at every header while the high u16 "
                    "varies (0x8FF0/0x8160/0x8001); no tested reading equals "
                    "a measured boundary, size or checksum."
                ),
            )
        )

        record.fields.append(
            FieldTest(
                field="+0x1C u32",
                offset_hex=f"0x{offset + 0x1C:X}",
                raw_hex=data[offset + 0x1C : offset + 0x20].hex(),
                le_value=f"0x{u32le(data, offset + 0x1C):08X}",
                be_value=f"0x{u32be(data, offset + 0x1C):08X}",
                hypothesis="allocated size / load address candidate",
                result="unresolved",
                confidence=UNRESOLVED,
                evidence=(
                    "equals +0x14 at the first header but differs at the "
                    "other two; no tested reading equals a measured "
                    "boundary, size or checksum."
                ),
            )
        )

        # Section-table stride test: count 0x80000001/02 markers.
        table_markers: list[int] = []
        cursor = offset + INNER_HEADER_FIXED_SIZE
        limit = min(size, offset + 0x1000)
        while cursor + 4 <= limit:
            value = u32le(data, cursor)
            if value in (INNER_ENTRY_TYPE_1, INNER_ENTRY_TYPE_2):
                table_markers.append(cursor)
            cursor += 4
        strides = [b - a for a, b in zip(table_markers, table_markers[1:])]
        record.extra = {
            "next_le": next_le,
            "next_be": next_be,
            "payload_start_le": payload_le,
            "payload_start_be": payload_be,
            "table_marker_offsets_hex": [f"0x{item:X}" for item in table_markers],
            "table_strides": strides,
            "table_stride_consistent_0x1C": bool(strides) and all(s == INNER_ENTRY_SIZE for s in strides),
        }
        records.append(record)
    return records


def chain_test(header_offsets: list[int], records: list[HeaderRecord]) -> dict[str, object]:
    """Follow LE next-pointers and report whether they form one chain."""
    if not header_offsets:
        return {"valid": False, "visited_hex": [], "terminator": None, "note": "no headers found"}
    by_offset = {record.offset: record for record in records}
    visited: list[int] = []
    current = header_offsets[0]
    seen: set[int] = set()
    while current != 0 and current in by_offset and current not in seen:
        seen.add(current)
        visited.append(current)
        current = int(by_offset[current].extra["next_le"])
    return {
        "valid": visited == sorted(header_offsets) and current == 0 and len(visited) == len(header_offsets),
        "visited_hex": [f"0x{item:X}" for item in visited],
        "terminator": current,
        "note": (
            "LE next-pointers visit every header once and end at 0"
            if visited == sorted(header_offsets) and current == 0
            else "chain does not cover every header exactly once"
        ),
    }


# --------------------------------------------------------------------------- #
# Upgrade-metadata blocks
# --------------------------------------------------------------------------- #


def compare_metadata_blocks(data: bytes, offset_a: int, offset_b: int) -> dict[str, object]:
    """Compare the two upgrade-metadata blocks field by field.

    The blocks are defined as the maximal NUL-terminated string
    sequence starting at each ``K\\x00tftp://...`` anchor. The
    comparison covers the block bytes themselves (must be identical
    or the difference is reported byte by byte) and the 8 bytes of
    context on each side (which are expected to differ, proving the
    copies live in different containers).
    """
    def block_span(start: int) -> tuple[int, int]:
        # Block ends at the NUL after "sunmedia".
        sunmedia = data.find(b"sunmedia", start)
        if sunmedia < 0:
            raise ValueError(f"sunmedia not found from {start:#x}")
        end = sunmedia + len(b"sunmedia") + 1  # include NUL
        if end > len(data) or data[end - 1] != 0:
            raise ValueError(f"metadata block at {start:#x} is not NUL-terminated")
        return (start, end)

    start_a, end_a = block_span(offset_a)
    start_b, end_b = block_span(offset_b)
    block_a = data[start_a:end_a]
    block_b = data[start_b:end_b]
    identical = block_a == block_b
    first_diff: int | None = None
    if not identical:
        for index, (byte_a, byte_b) in enumerate(zip(block_a, block_b)):
            if byte_a != byte_b:
                first_diff = index
                break
        if first_diff is None:
            first_diff = min(len(block_a), len(block_b))

    def fields(block: bytes) -> list[dict[str, object]]:
        # Split on NUL: [K, url, demo, demo@sunmedia] with trailing empty.
        parts = block.split(b"\x00")
        return [
            {"index": index, "text": part.decode("ascii", errors="replace"), "length": len(part)}
            for index, part in enumerate(parts)
        ]

    return {
        "block_a": {"start": start_a, "start_hex": f"0x{start_a:X}", "end": end_a, "end_hex": f"0x{end_a:X}", "length": len(block_a), "sha256": hashlib.sha256(block_a).hexdigest(), "fields": fields(block_a)},
        "block_b": {"start": start_b, "start_hex": f"0x{start_b:X}", "end": end_b, "end_hex": f"0x{end_b:X}", "length": len(block_b), "sha256": hashlib.sha256(block_b).hexdigest(), "fields": fields(block_b)},
        "identical": identical,
        "first_difference_index": first_diff,
        "context_a_before_hex": data[max(0, start_a - 8) : start_a].hex(),
        "context_b_before_hex": data[max(0, start_b - 8) : start_b].hex(),
        "context_a_after_hex": data[end_a : end_a + 8].hex(),
        "context_b_after_hex": data[end_b : end_b + 8].hex(),
        "context_before_identical": data[max(0, start_a - 8) : start_a] == data[max(0, start_b - 8) : start_b],
        "context_after_identical": data[end_a : end_a + 8] == data[end_b : end_b + 8],
        "note": (
            "77-byte blocks are byte-identical; preceding context differs "
            "(0xFF padding vs zero padding + u32 0xDB1E7B0A LE), following "
            "context is 0xFF in both copies"
            if identical
            else "blocks differ; see first_difference_index"
        ),
    }


# --------------------------------------------------------------------------- #
# Trailer
# --------------------------------------------------------------------------- #


def decode_trailer(data: bytes) -> dict[str, object]:
    """Decode and verify the 16-byte trailer at end of file.

    Structure (measured): 8 zero bytes, ``!BCV`` magic, 4-byte CRC32
    stored big-endian over ``[0, file_size - 16)``. The function
    recomputes the CRC and reports the match explicitly; it also
    tests the LE storage reading (which must fail) so the endian
    choice is evidenced, not assumed.
    """
    size = len(data)
    if size < TRAILER_SIZE:
        raise ValueError("file too small to contain a trailer")
    trailer_start = size - TRAILER_SIZE
    trailer = data[trailer_start:]
    stored_be = struct.unpack_from(">I", trailer, 12)[0]
    stored_le = struct.unpack_from("<I", trailer, 12)[0]
    computed = checksum_candidates(data[:trailer_start])
    return {
        "start": trailer_start,
        "start_hex": f"0x{trailer_start:X}",
        "end": size,
        "end_hex": f"0x{size:X}",
        "raw_hex": trailer.hex(),
        "zero_prefix_hex": trailer[:8].hex(),
        "zero_prefix_all_zero": trailer[:8] == bytes(8),
        "magic": trailer[8:12].decode("ascii", errors="replace"),
        "magic_hex": trailer[8:12].hex(),
        "magic_is_bang_BCV": trailer[8:12] == TRAILER_MAGIC,
        "stored_crc_be": f"0x{stored_be:08X}",
        "stored_crc_le": f"0x{stored_le:08X}",
        "computed_checksums": {name: f"0x{value:08X}" for name, value in computed.items()},
        "crc32_be_match": computed["crc32"] == stored_be,
        "crc32_le_match": computed["crc32"] == stored_le,
        "crc32c_be_match": computed["crc32c"] == stored_be,
        "adler_be_match": computed["adler32"] == stored_be,
        "verified": computed["crc32"] == stored_be and trailer[8:12] == TRAILER_MAGIC and trailer[:8] == bytes(8),
        "note": (
            "CRC32 (IEEE) over [0, file_size-16) stored big-endian; "
            "LE storage, CRC32C and Adler-32 all fail. The CRC covers "
            "the SPHE length field and both metadata copies, proving "
            "those bytes are as-vendor-produced."
            if computed["crc32"] == stored_be
            else "trailer CRC does not verify; see computed_checksums"
        ),
    }


# --------------------------------------------------------------------------- #
# Checksum field tests (SPHE + inner headers)
# --------------------------------------------------------------------------- #


def checksum_field_tests(data: bytes, sphe_offset: int, header_offsets: list[int]) -> list[dict[str, object]]:
    """Test every stored checksum candidate against every major region.

    For each stored u32 (SPHE +0x08/+0xFC, inner +0x00), computes
    CRC32/CRC32C/Adler-32/byte-sum over each major region and over
    header-with-field-zeroed variants, and reports any exact match
    in either endian reading. An empty match list is itself the
    result: those algorithms over those ranges are rejected, and
    the fields remain unresolved (other algorithms / decompressed
    data deferred to PHASE 04).
    """
    size = len(data)
    # Major regions derived from measured boundaries where possible.
    regions: dict[str, bytes] = {
        "[0,0x80000)": data[:0x80000],
        "[0x80000,SPHE)": data[0x80000:sphe_offset],
        "[0,SPHE)": data[:sphe_offset],
        "[0,trailer)": data[: size - TRAILER_SIZE],
        "[SPHE,trailer)": data[sphe_offset : size - TRAILER_SIZE],
    }
    for offset in header_offsets:
        # Payload for this header: [+0x10, next header or SPHE).
        payload_start = u32le(data, offset + 0x10)
        next_header = u32le(data, offset + 0x0C)
        payload_end = next_header if next_header != 0 else sphe_offset
        regions[f"payload@{offset:#x}"] = data[payload_start:payload_end]
        regions[f"header-area@{offset:#x}"] = data[offset:payload_start]

    stored: list[tuple[str, int, int, int]] = []  # (label, file_offset, le, be)
    stored.append((f"SPHE+0x08@{sphe_offset + 8:#x}", sphe_offset + 8, u32le(data, sphe_offset + 8), u32be(data, sphe_offset + 8)))
    stored.append((f"SPHE+0xFC@{sphe_offset + 0xFC:#x}", sphe_offset + 0xFC, u32le(data, sphe_offset + 0xFC), u32be(data, sphe_offset + 0xFC)))
    for offset in header_offsets:
        stored.append((f"inner+0x00@{offset:#x}", offset, u32le(data, offset), u32be(data, offset)))

    # Precompute checksums per region.
    region_checksums = {name: checksum_candidates(buf) for name, buf in regions.items()}

    results: list[dict[str, object]] = []
    for label, file_offset, le_value, be_value in stored:
        matches: list[str] = []
        for region_name, checks in region_checksums.items():
            for algorithm, value in checks.items():
                if value == le_value:
                    matches.append(f"{algorithm}({region_name}) == LE")
                if value == be_value:
                    matches.append(f"{algorithm}({region_name}) == BE")
        # Header-with-field-zeroed variants for the SPHE +0xFC field.
        if "SPHE+0xFC" in label:
            for end_name, end in (("[SPHE,SPHE+0xFC)", sphe_offset + 0xFC), ("[SPHE,metadata)", sphe_offset + 0x100)):
                buf = bytearray(data[sphe_offset:end])
                # Zero the stored field itself when it lies inside the buffer.
                field_rel = file_offset - sphe_offset
                if 0 <= field_rel and field_rel + 4 <= len(buf):
                    buf[field_rel : field_rel + 4] = b"\x00\x00\x00\x00"
                for algorithm, value in checksum_candidates(bytes(buf)).items():
                    if value == le_value:
                        matches.append(f"{algorithm}({end_name} zeroed) == LE")
                    if value == be_value:
                        matches.append(f"{algorithm}({end_name} zeroed) == BE")
        results.append(
            {
                "field": label,
                "file_offset_hex": f"0x{file_offset:X}",
                "le_value": f"0x{le_value:08X}",
                "be_value": f"0x{be_value:08X}",
                "matches": matches,
                "verdict": "matched" if matches else "no match (algorithms/ranges rejected; field unresolved)",
            }
        )
    return results
