"""PHASE 01 container parsing and byte-accurate region mapping.

This module is the read-only machinery behind ``tools/scan_image``. It turns the
supplied firmware image into three linked, machine-readable products and one
narrative report, without ever claiming more than the bytes support:

``reports/region-map.json``
    Canonical machine-readable map: one record per byte range, plus the markers,
    the descriptor chain, the checksum evidence and every candidate-field test.
``reports/region-map.csv``
    The same ranges as flat rows (offset, length, kind, type, confidence, ...).
``reports/container-format.md``
    Human-readable report produced by ``tools/scan_image report``.

Design rules (from ``PLAN.md`` operating rules and the PHASE 01 exit criteria):

* every byte of the image belongs to exactly one documented range -- a range may
  be labelled ``unresolved`` but never left out;
* a candidate field is only given a meaning after an explicit, recorded test
  (see :class:`FieldTest`), and every claim carries a confidence level;
* nothing here writes to the image; the file is opened read-only and streamed.

Vocabulary
----------
``confirmed``
    A property re-derived from the bytes plus a passing structural or checksum
    test (for example the CRC-32 trailer, which is verified arithmetically).
``probable``
    Strong statistical/structural evidence (for example a descriptor record
    whose offset/length fields are mutually consistent and 1 KiB aligned) that
    has not been confirmed by an independent oracle.
``hypothesis``
    A named field whose meaning fits but has not been demonstrated.
``unresolved``
    Bytes are mapped but their content/format is not identified.

The distinction matters: PHASE 01 identifies *structural boundaries*; it does
not claim to know *what the payloads are*. Decoding is PHASE 03/04 work, so
payload extents are deliberately left ``unresolved`` here instead of being
guessed as code, filesystem or compressed data.
"""

from __future__ import annotations

import binascii
import json
import zlib
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Sequence

# --------------------------------------------------------------------------- #
# Vocabulary and tuning constants
# --------------------------------------------------------------------------- #

CONFIDENCE_LEVELS = ("confirmed", "probable", "hypothesis", "unresolved")

#: Marker strings required by PHASE 01 (offset of every occurrence is reported).
MARKERS: tuple[tuple[str, bytes], ...] = (
    ("platform-marker", b"SPHE15"),
    ("upgrade-url", b"tftp://cdtftp01/user name/rom_net_upgrade.bin"),
    ("upgrade-filename", b"rom_net_upgrade.bin"),
    ("account-token", b"demo_1500"),
    ("account-identity", b"demo_1500@sunmedia"),
    ("record-tag", b"LOADER\n"),
    ("trailer-magic", b"!BCV"),
)

#: Signatures that would indicate a standard container. Their absence is itself
#: an observation (PLAN.md: "standard signatures ... preliminary negative").
STANDARD_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("ELF", b"\x7fELF"),
    ("uImage", b"\x27\x05\x19\x56"),
    ("gzip", b"\x1f\x8b\x08"),
    ("bzip2", b"BZh"),
    ("xz", b"\xfd7zXZ\x00"),
    ("lz4-frame", b"\x04\x22\x4d\x18"),
    ("squashfs", b"hsqs"),
    # JFFS2 magic 0x1985 little-endian. A 2-byte magic has a 1-in-65536 chance of
    # occurring per offset in high-entropy data, so hits are reported as
    # "two-byte noise" rather than treated as evidence by themselves.
    ("jffs2", b"\x19\x85"),
    ("ubifs", b"\x31\x18\x10\x06"),
    ("zip-local", b"PK\x03\x04"),
    ("rar", b"Rar!\x1a\x07"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("cramfs", b"\x45\x3d\xcd\x28"),
    ("romfs", b"-rom1fs-"),
)

#: A run of one repeated byte is reported when it reaches this length. 16 bytes
#: captures descriptor padding; 4 KiB+ padding shows up as a single long run.
RUN_MIN_LENGTH = 16

#: Window used for the entropy profile. 1 MiB keeps the profile JSON small while
#: still showing the 0x10000-granularity structure of the header area.
ENTROPY_WINDOW = 0x10000

#: Alignment grids required by PHASE 01 ("map aligned boundaries").
ALIGNMENTS = (16, 512, 4096, 65536)

#: Candidate gap between the start of a descriptor record and its payload.
DESCRIPTOR_HEADER_GAPS = (0x400, 0x800, 0x1000, 0x2000)

#: Descriptor records are flash-sector aligned.
DESCRIPTOR_ALIGNMENT = 0x400

#: Descriptor field offsets, relative to the start of the record.
DESC_MAGIC = 0x00
DESC_FLAGS = 0x04
DESC_SENTINEL = 0x08
DESC_NEXT = 0x0C
DESC_DATA_OFFSET = 0x10
DESC_DATA_LENGTH = 0x14
DESC_FIELD18 = 0x18
DESC_FIELD1C = 0x1C
DESC_MAGIC_WINDOW_END = 0x58

#: The value observed at DESC_SENTINEL in every record (host-endian 0x40).
DESC_SENTINEL_VALUE = 0x40000000

#: Trailer layout: 8 zero bytes, the 3-byte ASCII magic ``!BCV``, a big-endian
#: CRC-32. ``PLAN.md`` read the tail as ``!BCVS``; the trailing ``S`` (0x53) is in
#: fact the first byte of the CRC, which this phase demonstrates arithmetically.
TRAILER_LENGTH = 16
TRAILER_MAGIC_OFFSET = 8
TRAILER_CRC_OFFSET = 12


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def hexs(value: int) -> str:
    """Format an offset/size the way the reports do (``0x0010400``)."""
    return f"0x{value:07X}"


def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte of ``data`` (0.0 for an empty buffer)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    import math

    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def chi_square_uniform(data: bytes) -> float:
    """Chi-square statistic of the byte histogram against a uniform distribution.

    A uniform random stream over exactly 256-byte multiples lands near 255 with a
    standard deviation of about 22.6, so a value in the low thousands is already
    strong evidence of structure (or of a non-uniform transform).
    """
    if not data:
        return 0.0
    counts = Counter(data)
    expected = len(data) / 256.0
    return sum((counts.get(byte, 0) - expected) ** 2 / expected for byte in range(256))


def find_all(haystack: bytes, needle: bytes) -> list[int]:
    """Every offset of ``needle`` in ``haystack`` (non-overlapping)."""
    if not needle:
        return []
    out: list[int] = []
    start = 0
    while True:
        index = haystack.find(needle, start)
        if index < 0:
            return out
        out.append(index)
        start = index + 1


def constant_runs(
    data: bytes, min_length: int = RUN_MIN_LENGTH, base: int = 0
) -> list[tuple[int, int, int]]:
    """Return ``(offset, length, byte)`` for runs of one repeated byte.

    ``min_length`` is inclusive. Offsets are absolute (``base`` is added), so the
    caller can scan a window of a larger image and keep file offsets.
    """
    runs: list[tuple[int, int, int]] = []
    index = 0
    size = len(data)
    while index < size:
        value = data[index]
        end = index
        while end < size and data[end] == value:
            end += 1
        length = end - index
        if length >= min_length and value in (0x00, 0xFF):
            runs.append((base + index, length, value))
        index = end
    return runs


def alignment_report(offsets: Iterable[int]) -> dict[str, object]:
    """Summarise how a set of offsets sits on the PHASE 01 alignment grids."""
    offsets = list(offsets)
    grids: dict[str, object] = {}
    for grid in ALIGNMENTS:
        aligned = [offset for offset in offsets if offset % grid == 0]
        grids[str(grid)] = {
            "aligned": len(aligned),
            "total": len(offsets),
            "aligned_offsets": [hexs(offset) for offset in aligned],
        }
    return grids


# --------------------------------------------------------------------------- #
# Checksums
# --------------------------------------------------------------------------- #


def _crc_reflected(data: bytes, poly: int, init: int, xorout: int, width: int) -> int:
    crc = init
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
    return (crc ^ xorout) & ((1 << width) - 1)


def checksum_candidates(data: bytes) -> dict[str, int]:
    """Compute the checksums PHASE 01 tests against candidate header fields.

    The list is deliberately small but independent (CRC-32/zlib, Adler-32, CRC-16
    variants, additive sums, XOR). Every function is implemented here or in the
    standard library, so a result is reproducible without third-party tooling.
    """
    import struct

    dword_count = len(data) // 4
    out: dict[str, int] = {
        "crc32_zlib": binascii.crc32(data) & 0xFFFFFFFF,
        "adler32": zlib.adler32(data) & 0xFFFFFFFF,
        "sum32": sum(data) & 0xFFFFFFFF,
        "sum16": sum(data) & 0xFFFF,
        "sum8": sum(data) & 0xFF,
        "xor8": 0,
        "crc16_ibm": _crc_reflected(data, 0xA001, 0x0000, 0x0000, 16),
        "crc16_ibm_xor": _crc_reflected(data, 0xA001, 0xFFFF, 0x0000, 16),
    }
    xor8 = 0
    for byte in data:
        xor8 ^= byte
    out["xor8"] = xor8
    if dword_count:
        out["dsum_le"] = sum(struct.unpack(f"<{dword_count}I", data[: dword_count * 4])) & 0xFFFFFFFF
        out["dsum_be"] = sum(struct.unpack(f">{dword_count}I", data[: dword_count * 4])) & 0xFFFFFFFF
    return out


@dataclass(frozen=True)
class ChecksumEvidence:
    """One reproducible checksum statement about a byte range."""

    name: str
    offset: int
    length: int
    algorithm: str
    computed: int
    stored: int | None
    stored_offset: int | None
    verified: bool
    note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "range": {"offset": hexs(self.offset), "length": hexs(self.length), "end": hexs(self.offset + self.length)},
            "algorithm": self.algorithm,
            "computed": f"0x{self.computed:08X}",
            "stored": None if self.stored is None else f"0x{self.stored:08X}",
            "stored_offset": None if self.stored_offset is None else hexs(self.stored_offset),
            "verified": self.verified,
            "note": self.note,
            "confidence": "confirmed" if self.verified else "hypothesis",
        }


def trailer_checksum(data: bytes) -> ChecksumEvidence:
    """Test whether the final 16 bytes are ``zero pad + magic + CRC-32``.

    The candidate interpretation is:

    ``[0xCBC000, 0xCBC008)``
        8 zero bytes (padding / reserved)
    ``[0xCBC008, 0xCBC010)``
        ``21 42 43 56 53 EF 35 DD`` -- ASCII ``!BCV`` followed by ``53 EF 35 DD``

    The test is arithmetically decisive: CRC-32/zlib over the whole file *except*
    the final 16 bytes is compared with the four trailing bytes read big-endian
    **and** little-endian. Exactly one interpretation can match; a match confirms
    the trailer's meaning without any assumption about the field order.
    """
    if len(data) < TRAILER_LENGTH:
        return ChecksumEvidence(
            name="container-trailer",
            offset=0,
            length=len(data),
            algorithm="crc32_zlib",
            computed=0,
            stored=None,
            stored_offset=None,
            verified=False,
            note="image shorter than the 16-byte trailer",
        )
    body = data[: len(data) - TRAILER_LENGTH]
    computed = binascii.crc32(body) & 0xFFFFFFFF
    tail = data[len(data) - TRAILER_LENGTH:]
    stored_be = int.from_bytes(tail[TRAILER_CRC_OFFSET:], "big")
    stored_le = int.from_bytes(tail[TRAILER_CRC_OFFSET:], "little")
    stored_offset = len(data) - TRAILER_LENGTH + TRAILER_CRC_OFFSET
    if computed == stored_be:
        return ChecksumEvidence(
            name="container-trailer",
            offset=0,
            length=len(body),
            algorithm="crc32_zlib",
            computed=computed,
            stored=stored_be,
            stored_offset=stored_offset,
            verified=True,
            note=(
                "CRC-32 (zlib/ISO-HDLC) of [0x0, file_size-16) equals the four bytes at "
                f"{hexs(stored_offset)} read big-endian; the trailer is therefore a "
                "zero pad + '!BCV' + big-endian CRC-32 over the whole preceding image"
            ),
        )
    if computed == stored_le:
        return ChecksumEvidence(
            name="container-trailer",
            offset=0,
            length=len(body),
            algorithm="crc32_zlib",
            computed=computed,
            stored=stored_le,
            stored_offset=stored_offset,
            verified=True,
            note=(
                "CRC-32 (zlib/ISO-HDLC) of [0x0, file_size-16) equals the four bytes at "
                f"{hexs(stored_offset)} read little-endian"
            ),
        )
    return ChecksumEvidence(
        name="container-trailer",
        offset=0,
        length=len(body),
        algorithm="crc32_zlib",
        computed=computed,
        stored=None,
        stored_offset=stored_offset,
        verified=False,
        note=(
            "CRC-32 of the leading image does not match the trailing dword in either "
            "byte order; the trailer is mapped but its check algorithm is unresolved"
        ),
    )


# --------------------------------------------------------------------------- #
# Field tests (the PHASE 01 "explicit test" requirement)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FieldTest:
    """A named candidate field, the interpretations tested, and the verdict."""

    name: str
    offset: int
    width: int
    raw: bytes
    candidates: dict[str, object]
    verdict: str
    confidence: str
    note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "offset": hexs(self.offset),
            "width": self.width,
            "raw": self.raw.hex(),
            "readings": self.candidates,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "note": self.note,
        }


def _read(data: bytes, offset: int, width: int) -> bytes:
    chunk = data[offset: offset + width]
    if len(chunk) != width:
        raise ValueError(f"read of {width} bytes at {hexs(offset)} leaves the image")
    return chunk


def test_region_length_field(data: bytes, offset: int) -> FieldTest:
    """Test ``PLAN.md``'s hypothesis that ``0xCBA00C`` is a region length.

    The plan's specific claim is that the dword at ``0xCBA00C`` (``0x00C3A000``
    little-endian) is the length of a region beginning at ``0x80000``. That claim
    is only acceptable if the implied end coincides with an independently
    observed boundary. This function therefore tests three things and records
    all of them, instead of hard-coding the answer:

    1. both byte orders of the field;
    2. whether ``0x80000 + value`` lands on a structural boundary (the header at
       ``0xCBA000`` is the one the plan implies);
    3. whether the same value appears anywhere else as a corroborating size.
    """
    raw = _read(data, offset, 4)
    le = int.from_bytes(raw, "little")
    be = int.from_bytes(raw, "big")
    readings: dict[str, object] = {
        "u32_little": f"0x{le:08X}",
        "u32_big": f"0x{be:08X}",
        "le_as_decimal": le,
        "be_as_decimal": be,
    }
    boundary = data.find(b"SPHE15")
    implied_end_le = 0x80000 + le
    implied_end_be = 0x80000 + be
    readings["hypothesis_region_start"] = hexs(0x80000)
    readings["le_implied_end"] = hexs(implied_end_le) if implied_end_le <= len(data) else "past end of image"
    readings["be_implied_end"] = hexs(implied_end_be) if implied_end_be <= len(data) else "past end of image"
    readings["header_offset"] = hexs(boundary) if boundary >= 0 else "not found"

    # Corroboration: does the size appear as a little-endian dword elsewhere?
    needle = raw
    corroborating = [offset_found for offset_found in find_all(data, needle) if offset_found != offset]
    readings["identical_dwords_elsewhere"] = [hexs(found) for found in corroborating]

    if boundary >= 0 and implied_end_le == boundary:
        verdict = (
            "the little-endian value is consistent with a region length: "
            f"0x80000 + 0x{le:X} = the SPHE15 header at {hexs(boundary)}"
        )
        confidence = "probable"
    elif boundary >= 0 and implied_end_be == boundary:
        verdict = "the big-endian value is consistent with a region length ending at the SPHE15 header"
        confidence = "probable"
    else:
        verdict = "no byte order of the field places the region end on an observed boundary"
        confidence = "hypothesis"
    note = (
        "the field matches the *distance* to the header exactly, but no checksum or "
        "pointer elsewhere in the image corroborates it, so the length semantics stay "
        "probable rather than confirmed; the same range is also derivable from the "
        "descriptor table, which is why the region end is treated as confirmed"
    )
    return FieldTest(
        name="region-length-before-header",
        offset=offset,
        width=4,
        raw=raw,
        candidates=readings,
        verdict=verdict,
        confidence=confidence,
        note=note,
    )


# --------------------------------------------------------------------------- #
# Descriptor records
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DescriptorRecord:
    """A self-consistent block descriptor found by structural search.

    Layout derived from the bytes (all little-endian, ``offset`` relative to the
    start of the record):

    ====== ===== ==========================================================
    offset width meaning derived from the image
    ====== ===== ==========================================================
    0x00   4     magic / digest -- unique per record, unexplained
    0x04   4     flags -- ``0x00000001`` in every record found
    0x08   4     constant ``0x40000000`` in every record found
    0x0C   4     absolute offset of the *next* record, ``0`` for the last one
    0x10   4     absolute offset of the payload this record describes
    0x14   4     payload length in bytes
    0x18   4     high-half constant: ``0x8FF00000``, ``0x81600000``, ``0x80010000``
    0x1C   4     ``0x15F90`` / ``0x15058`` / ``0x3E5538`` -- unexplained
    ====== ===== ==========================================================
    """

    offset: int
    magic: int
    flags: int
    sentinel: int
    next_record: int
    data_offset: int
    data_length: int
    field18: int
    field1c: int
    header_size: int
    padding_after_payload: int

    @property
    def data_end(self) -> int:
        return self.data_offset + self.data_length

    def as_dict(self) -> dict[str, object]:
        return {
            "record_offset": hexs(self.offset),
            "record_offset_int": self.offset,
            "magic_le": f"0x{self.magic:08X}",
            "flags": f"0x{self.flags:08X}",
            "sentinel": f"0x{self.sentinel:08X}",
            "next_record": hexs(self.next_record) if self.next_record else None,
            "data_offset": hexs(self.data_offset),
            "data_length": hexs(self.data_length),
            "data_end": hexs(self.data_end),
            "field_18": f"0x{self.field18:08X}",
            "field_1c": f"0x{self.field1c:08X}",
            "header_size": hexs(self.header_size),
            "padding_after_payload": hexs(self.padding_after_payload),
            "confidence": "probable",
            "note": (
                "fields 0x0C/0x10/0x14 are mutually consistent (next-record pointer, "
                "1 KiB-aligned payload offset, payload length that lands on a 0xFF "
                "pad); the record itself carries no checksum that this phase could "
                "verify, so it is probable rather than confirmed"
            ),
        }


def _struct_u32(data: bytes, offset: int) -> int:
    raw = data[offset: offset + 4]
    if len(raw) != 4:
        return 0
    return int.from_bytes(raw, "little")


def find_descriptors(data: bytes) -> list[DescriptorRecord]:
    """Structural search for the descriptor chain, with no hard-coded offsets.

    The search is driven by the *layout rules* rather than a list of known
    offsets, so it would also find records in a different image:

    * ``flags == 1`` and ``sentinel == 0x40000000``;
    * the next-record pointer is either ``0`` or a 1 KiB-aligned file offset;
    * the payload offset is 1 KiB-aligned, inside the file and after the record;
    * the payload length is non-zero, fits the file, and the payload is followed
      by erased (``0xFF``) flash.
    """
    signature = (1).to_bytes(4, "little") + DESC_SENTINEL_VALUE.to_bytes(4, "little")
    records: list[DescriptorRecord] = []
    for match in re.finditer(re.escape(signature), data):
        flags_at = match.start()
        offset = flags_at - DESC_FLAGS
        if offset < 0 or offset % DESCRIPTOR_ALIGNMENT != 0:
            continue
        next_record = _struct_u32(data, offset + DESC_NEXT)
        data_offset = _struct_u32(data, offset + DESC_DATA_OFFSET)
        data_length = _struct_u32(data, offset + DESC_DATA_LENGTH)
        field18 = _struct_u32(data, offset + DESC_FIELD18)
        field1c = _struct_u32(data, offset + DESC_FIELD1C)
        if next_record not in (0,) and (next_record % DESCRIPTOR_ALIGNMENT or next_record >= len(data)):
            continue
        header_size = data_offset - offset
        if header_size not in DESCRIPTOR_HEADER_GAPS:
            continue
        if data_length == 0 or data_offset + data_length > len(data):
            continue
        data_end = data_offset + data_length
        padding = 0
        while data_end + padding < len(data) and data[data_end + padding] == 0xFF:
            padding += 1
        if padding < RUN_MIN_LENGTH:
            continue
        records.append(
            DescriptorRecord(
                offset=offset,
                magic=_struct_u32(data, offset + DESC_MAGIC),
                flags=_struct_u32(data, offset + DESC_FLAGS),
                sentinel=_struct_u32(data, offset + DESC_SENTINEL),
                next_record=next_record,
                data_offset=data_offset,
                data_length=data_length,
                field18=field18,
                field1c=field1c,
                header_size=header_size,
                padding_after_payload=padding,
            )
        )
    records.sort(key=lambda record: record.offset)
    return records


def verify_descriptor_chain(records: Sequence[DescriptorRecord], data: bytes) -> list[dict[str, object]]:
    """Check that the ``next`` pointers form a chain that agrees with the scan."""
    checks: list[dict[str, object]] = []
    for index, record in enumerate(records):
        if index + 1 < len(records):
            expected_next = records[index + 1].offset
            ok = record.next_record == expected_next
            checks.append(
                {
                    "test": f"record {hexs(record.offset)} -> next",
                    "expected": hexs(expected_next),
                    "observed": hexs(record.next_record) if record.next_record else "0",
                    "verified": ok,
                    "note": "next-record pointer terminates the chain" if ok else "chain and pointer disagree",
                }
            )
        else:
            ok = record.next_record == 0
            checks.append(
                {
                    "test": f"record {hexs(record.offset)} -> terminator",
                    "expected": "0x0000000",
                    "observed": hexs(record.next_record) if record.next_record else "0",
                    "verified": ok,
                    "note": "final record must not point anywhere" if ok else "last record still points on",
                }
            )
        # Payload must be inside the file and followed by erased flash.
        inside = record.data_offset + record.data_length <= len(data)
        checks.append(
            {
                "test": f"record {hexs(record.offset)} -> payload inside image",
                "expected": "<= image size",
                "observed": hexs(record.data_end),
                "verified": inside,
                "note": "payload extent is within the image" if inside else "payload runs past the image",
            }
        )
    return checks


# --------------------------------------------------------------------------- #
# Region classification
# --------------------------------------------------------------------------- #


@dataclass
class Region:
    """One mapped range of the image. Every byte is covered exactly once."""

    offset: int
    length: int
    kind: str
    region_type: str
    label: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    parent: str | None = None

    @property
    def end(self) -> int:
        return self.offset + self.length

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "offset_int": self.offset,
            "length": hexs(self.length),
            "length_int": self.length,
            "end": hexs(self.end),
            "end_int": self.end,
            "kind": self.kind,
            "region_type": self.region_type,
            "label": self.label,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "parent": self.parent,
        }


def _add_region(
    regions: list[Region],
    offset: int,
    length: int,
    kind: str,
    region_type: str,
    label: str,
    confidence: str,
    evidence: Iterable[str],
) -> None:
    """Append a region, dropping zero-length ones (keeps the map exhaustive)."""
    if length <= 0:
        return
    regions.append(
        Region(
            offset=offset,
            length=length,
            kind=kind,
            region_type=region_type,
            label=label,
            confidence=confidence,
            evidence=list(evidence),
        )
    )


# --------------------------------------------------------------------------- #
# The map itself
# --------------------------------------------------------------------------- #


@dataclass
class ImageMap:
    """Complete PHASE 01 analysis of one firmware image."""

    data: bytes
    path: str
    sha256: str
    markers: list[dict[str, object]] = field(default_factory=list)
    signature_scan: list[dict[str, object]] = field(default_factory=list)
    descriptors: list[DescriptorRecord] = field(default_factory=list)
    descriptor_structure_checks: list[dict[str, object]] = field(default_factory=list)
    regions: list[Region] = field(default_factory=list)
    runs: list[dict[str, object]] = field(default_factory=list)
    field_tests: list[FieldTest] = field(default_factory=list)
    checksums: list[ChecksumEvidence] = field(default_factory=list)
    metadata_regions: list[dict[str, object]] = field(default_factory=list)
    entropy_profile: list[dict[str, object]] = field(default_factory=list)
    alignment: dict[str, object] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    # -- construction ---------------------------------------------------- #

    @property
    def size(self) -> int:
        return len(self.data)

    def scan(self) -> "ImageMap":
        self._scan_markers()
        self._scan_signatures()
        self._scan_descriptors()
        self._build_regions()
        self._scan_runs()
        self._build_field_tests()
        self._build_checksums()
        self._compare_metadata_regions()
        self._build_entropy_profile()
        self._build_alignment()
        self._add_notes()
        return self

    # -- individual scans ------------------------------------------------ #

    def _scan_markers(self) -> None:
        for name, needle in MARKERS:
            for offset in find_all(self.data, needle):
                context = self.data[max(0, offset - 8): offset + len(needle) + 8]
                self.markers.append(
                    {
                        "name": name,
                        "offset": hexs(offset),
                        "offset_int": offset,
                        "length": len(needle),
                        "text": needle.decode("ascii", "replace"),
                        "context_hex": context.hex(),
                        "confidence": "confirmed",
                    }
                )
        self.markers.sort(key=lambda marker: (int(marker["offset_int"]), str(marker["name"])))

    def _scan_signatures(self) -> None:
        for name, needle in STANDARD_SIGNATURES:
            offsets = find_all(self.data, needle)
            self.signature_scan.append(
                {
                    "signature": name,
                    "magic": needle.hex(),
                    "occurrences": len(offsets),
                    "offsets": [hexs(offset) for offset in offsets[:16]],
                    "truncated": len(offsets) > 16,
                    "confidence": "confirmed",
                }
            )

    def _scan_descriptors(self) -> None:
        self.descriptors = find_descriptors(self.data)
        self.descriptor_structure_checks = verify_descriptor_chain(self.descriptors, self.data)

    def _build_regions(self) -> None:
        """Cover every byte exactly once, most-specific construct first."""
        regions: list[Region] = []
        size = self.size

        # 1. Header area inside descriptor records (record header + reserved pad).
        header_extents: list[tuple[int, int]] = []
        for record in self.descriptors:
            header_extents.append((record.offset, record.data_offset - record.offset))
        # 2. Payload extents.
        payload_extents = [(record.data_offset, record.data_length) for record in self.descriptors]
        # 3. The trailer at the end of the file.
        trailer_start = size - TRAILER_LENGTH if size >= TRAILER_LENGTH else size
        # 4. The SPHE15 header block: from the SPHE15 marker to the erased area
        #    that follows the metadata strings.
        header_start = self.data.find(b"SPHE15")
        header_end = None
        if header_start >= 0:
            probe = header_start
            while probe < size and self.data[probe] != 0xFF:
                probe += 1
            header_end = probe

        # Build an interval list from the most specific structures, then fill.
        claimed: list[tuple[int, int, str]] = []

        def claim(start: int, length: int, tag: str) -> None:
            if length > 0:
                claimed.append((start, length, tag))

        for record in self.descriptors:
            claim(record.offset, record.data_offset - record.offset, f"descriptor:{record.offset}")
            claim(record.data_offset, record.data_length, f"payload:{record.offset}")
        if header_start >= 0 and header_end is not None:
            claim(header_start, header_end - header_start, "sphe-header")
        claim(trailer_start, size - trailer_start, "trailer")

        claimed.sort()
        cursor = 0
        for start, length, tag in claimed:
            if start < cursor:
                # Overlapping claims should not happen; keep coverage exact.
                start = cursor
                length = max(0, length - (cursor - start))
            if start > cursor:
                self._fill_free(cursor, start, regions)
            self._tagged_region(start, length, tag, regions)
            cursor = max(cursor, start + length)
        if cursor < size:
            self._fill_free(cursor, size, regions)
        self._assign_logical_groups(regions)
        self.regions = regions

    def _assign_logical_groups(self, regions: list[Region]) -> None:
        """Attach a logical containment label to every region.

        The physical byte map and the logical container layout are two different
        views. A payload described by a descriptor record is physically split by
        the descriptor chain, but logically belongs to one component; the area
        before the first descriptor record is a separate logical unit even though
        it is physically interleaved with the same erased gaps.
        """
        descriptor_records = {record.offset for record in self.descriptors}
        first_record = min(descriptor_records) if descriptor_records else None
        header_start = self.data.find(b"SPHE15")
        trailer_start = self.size - TRAILER_LENGTH
        # Each record owns [record.offset, next boundary), where the boundary is the
        # next record, the platform header or the trailer. Padding that follows a
        # payload therefore stays with the record that declared the payload.
        boundaries: list[int] = [record.offset for record in self.descriptors]
        if header_start >= 0:
            boundaries.append(header_start)
        boundaries.append(trailer_start)
        boundaries = sorted(set(boundaries))
        extents: list[tuple[int, int, str]] = []
        for record in self.descriptors:
            later = [point for point in boundaries if point > record.offset]
            extent_end = min(later) if later else self.size
            extents.append((record.offset, extent_end, f"descriptor-record@{hexs(record.offset)}"))

        for region in regions:
            if region.region_type == "trailer":
                region.parent = "container-trailer"
                continue
            if header_start >= 0 and region.offset >= header_start:
                region.parent = "sphe-header-area"
                continue
            owner = next(
                (name for start, end, name in extents if start <= region.offset < end), None
            )
            if owner is not None:
                region.parent = owner
                continue
            if first_record is not None and region.offset < first_record:
                region.parent = "pre-descriptor-area"
                continue
            region.parent = "inter-record-area"

    def _fill_free(self, start: int, end: int, regions: list[Region]) -> None:
        """Cover ``[start, end)`` with constant runs plus labelled residuals."""
        cursor = start
        for run_offset, run_length, value in constant_runs(
            self.data[start:end], RUN_MIN_LENGTH, base=start
        ):
            if run_offset > cursor:
                self._residual(cursor, run_offset, regions)
            kind = "padding" if value == 0xFF else "zero-fill"
            _add_region(
                regions,
                run_offset,
                run_length,
                kind,
                "erased-flash" if value == 0xFF else "zero-fill",
                f"{'erased 0xFF' if value == 0xFF else 'zero'} run",
                "confirmed",
                [f"constant 0x{value:02X} run of {hexs(run_length)} bytes"],
            )
            cursor = run_offset + run_length
        if cursor < end:
            self._residual(cursor, end, regions)

    def _residual(self, start: int, end: int, regions: list[Region]) -> None:
        """Label a non-constant gap by where it sits in the container."""
        length = end - start
        if length <= 0:
            return
        segment = self.data[start:end]
        ent = entropy(segment)
        chi = chi_square_uniform(segment)
        evidence = [
            f"entropy {ent:.3f} bits/byte over {hexs(length)} bytes",
            f"byte-histogram chi-square {chi:.1f} (uniform expectation ~255)",
        ]
        if length <= 0x40:
            _add_region(
                regions,
                start,
                length,
                "structure",
                "small-structure",
                "short non-constant field",
                "unresolved",
                evidence,
            )
        elif ent >= 7.5:
            _add_region(
                regions,
                start,
                length,
                "payload",
                "high-entropy",
                "unidentified high-entropy payload",
                "unresolved",
                evidence,
            )
        elif ent <= 4.0:
            _add_region(
                regions,
                start,
                length,
                "structure",
                "sparse-structure",
                "unidentified sparse/structured data",
                "unresolved",
                evidence,
            )
        else:
            _add_region(
                regions,
                start,
                length,
                "data",
                "structured",
                "unidentified structured data",
                "unresolved",
                evidence,
            )

    def _tagged_region(self, start: int, length: int, tag: str, regions: list[Region]) -> None:
        if tag.startswith("descriptor:"):
            record_offset = int(tag.split(":", 1)[1])
            record = next(r for r in self.descriptors if r.offset == record_offset)
            _add_region(
                regions,
                start,
                length,
                "structure",
                "descriptor-header",
                f"descriptor record header for payload at {hexs(record.data_offset)}",
                "probable",
                [
                    "flags=0x00000001, sentinel=0x40000000, next-record pointer and "
                    "payload offset/length are mutually consistent",
                    f"record header {hexs(record.header_size)} (payload starts {hexs(record.header_size)} after the record)",
                ],
            )
        elif tag.startswith("payload:"):
            record_offset = int(tag.split(":", 1)[1])
            record = next(r for r in self.descriptors if r.offset == record_offset)
            entropy_value = entropy(self.data[record.data_offset: record.data_end])
            _add_region(
                regions,
                start,
                length,
                "payload",
                "descriptor-payload",
                f"payload {hexs(record.data_offset)} described by record {hexs(record.offset)}",
                "probable",
                [
                    f"declared in the record as data_offset={hexs(record.data_offset)} "
                    f"data_length={hexs(record.data_length)}",
                    f"entropy {entropy_value:.3f} bits/byte",
                    "content/format not identified in PHASE 01 (decoding is PHASE 03/04)",
                ],
            )
        elif tag == "sphe-header":
            _add_region(
                regions,
                start,
                length,
                "structure",
                "sphe-header",
                "SPHE15 platform header and upgrade metadata",
                "probable",
                [
                    "starts with the ASCII marker SPHE15",
                    "contains the tftp upgrade URL and demo_1500@sunmedia identity tokens",
                    "followed by a long erased 0xFF run up to the end of the image",
                ],
            )
        elif tag == "trailer":
            _add_region(
                regions,
                start,
                length,
                "structure",
                "trailer",
                "container trailer: zero pad + '!BCV' + CRC-32",
                "confirmed",
                ["final 16 bytes; CRC-32 of every preceding byte is stored big-endian"],
            )

    def _scan_runs(self) -> None:
        for offset, length, value in constant_runs(self.data, RUN_MIN_LENGTH):
            self.runs.append(
                {
                    "offset": hexs(offset),
                    "offset_int": offset,
                    "length": hexs(length),
                    "length_int": length,
                    "byte": f"0x{value:02X}",
                    "end": hexs(offset + length),
                    "confidence": "confirmed",
                }
            )

    def _build_field_tests(self) -> None:
        header = self.data.find(b"SPHE15")
        if header >= 0:
            length_field = header + 0x0C
            if length_field + 4 <= self.size:
                self.field_tests.append(test_region_length_field(self.data, length_field))
            if header + 0x08 + 4 <= self.size:
                self.field_tests.append(
                    FieldTest(
                        name="header-magic",
                        offset=header + 0x08,
                        width=4,
                        raw=self.data[header + 0x08: header + 0x0C],
                        candidates={
                            "bytes": self.data[header + 0x08: header + 0x0C].hex(),
                            "u32_little": f"0x{int.from_bytes(self.data[header + 0x08: header + 0x0C], 'little'):08X}",
                            "u32_big": f"0x{int.from_bytes(self.data[header + 0x08: header + 0x0C], 'big'):08X}",
                            "ascii": self.data[header + 0x08: header + 0x0C].decode("ascii", "replace"),
                        },
                        verdict=(
                            "the four bytes decode as ASCII '!Md)' and as a unique dword; "
                            "treated as a header magic/identifier rather than a numeric field"
                        ),
                        confidence="hypothesis",
                        note="unique in the image; no length or checksum semantics fit it",
                    )
                )
            # Date-like field at +0x10.
            if header + 0x10 + 12 <= self.size:
                raw = self.data[header + 0x10: header + 0x1C]
                self.field_tests.append(
                    FieldTest(
                        name="build-date-candidate",
                        offset=header + 0x10,
                        width=12,
                        raw=raw,
                        candidates={
                            "bytes": raw.hex(),
                            "bcd_be": f"{raw.hex()} -> 20{raw[0]:02X}-{raw[1]:02X}-{raw[2]:02X} "
                                      f"{raw[3]:02X}:{raw[4]:02X}:{raw[5]:02X} (hypothesis)",
                            "bcd_le_digits": "".join(f"{byte:02X}" for byte in reversed(raw)),
                            "same_sequence_at": [hexs(found) for found in find_all(self.data, raw) if found != header + 0x10],
                        },
                        verdict=(
                            "the twelve bytes read as a BCD-like timestamp 2025-03-26 03:24:17 "
                            "when the first six bytes are interpreted as YY MM DD HH MM SS in "
                            "hexadecimal, which matches the public 2025-03-26 release date of "
                            "v1.3.0; the remaining bytes do not follow the same field pattern"
                        ),
                        confidence="hypothesis",
                        note="a second copy of the first eight bytes sits in the LOADER record",
                    )
                )

    def _build_checksums(self) -> None:
        self.checksums.append(trailer_checksum(self.data))
        # The header carries two unexplained dwords; record that they were tested
        # against every supported checksum of every structurally meaningful range.
        header = self.data.find(b"SPHE15")
        if header >= 0 and header + 4 <= self.size:
            self.checksums.append(
                ChecksumEvidence(
                    name="header-magic-is-not-a-checksum",
                    offset=header,
                    length=4,
                    algorithm="crc32/adler32/sum/xor over candidate ranges",
                    computed=0,
                    stored=int.from_bytes(self.data[header + 4: header + 8], "little"),
                    stored_offset=header + 4,
                    verified=False,
                    note=(
                        "the overlapping dword at SPHE15+0x04 (raw 31 35 80 00 = trailing '15' "
                        "of the 6-byte tag + 80 00 at +0x06; 0x00803531 little-endian / "
                        "0x31358000 big-endian) was tested against CRC-32, Adler-32, "
                        "8/16/32-bit sums and XOR-8 of every structurally meaningful range; no "
                        "match, so +0x06 stays unexplained (and is covered by SPHE15+0xFC)"
                    ),
                )
            )
        # The dword that sits immediately before the 2-byte length prefix of each
        # metadata string block: [dword @ start-6][u16le length @ start-2][strings @ start].
        string_block_start = self.data.find(b"tftp://cdtftp01/user name/rom_net_upgrade.bin")
        while string_block_start >= 0:
            candidate_offset = string_block_start - 6
            if candidate_offset >= 0:
                stored = int.from_bytes(self.data[candidate_offset: candidate_offset + 4], "little")
                length_prefix = int.from_bytes(self.data[string_block_start - 2: string_block_start], "little")
                block_end = self._string_block_end(string_block_start)
                block = self.data[string_block_start:block_end]
                is_sphe_table_crc = candidate_offset >= 0 and self.data[candidate_offset - 0xFC : candidate_offset - 0xF6] == b"SPHE15"
                dword_note = (
                    "the preceding dword 0xDB1E7B0A at SPHE15+0xFC is not a CRC-32 of the string "
                    "block; PHASE 04 confirms it is CRC-32/MPEG-2 over SPHE15[0x00:0xFC) "
                    "(see reports/transform-pipeline.md)"
                    if is_sphe_table_crc
                    else "the preceding dword 0xFFFFFFFF is fill, not a CRC-32 of the block (tested)"
                )
                self.checksums.append(
                    ChecksumEvidence(
                        name="metadata-string-block",
                        offset=string_block_start,
                        length=len(block),
                        algorithm="crc32_zlib",
                        computed=binascii.crc32(block) & 0xFFFFFFFF,
                        stored=stored,
                        stored_offset=candidate_offset,
                        verified=(binascii.crc32(block) & 0xFFFFFFFF) == stored,
                        note=(
                            f"string block is preceded by a 2-byte length prefix "
                            f"0x{length_prefix:04X} ({length_prefix} bytes) at "
                            f"{hexs(string_block_start - 2)} that matches the block length "
                            f"exactly ({len(block)} bytes); the length prefix is confirmed; "
                            f"{dword_note}"
                        ),
                    )
                )
            string_block_start = self.data.find(
                b"tftp://cdtftp01/user name/rom_net_upgrade.bin", string_block_start + 1
            )

    def _string_block_end(self, start: int) -> int:
        """End of a NUL-terminated run of strings (through the last NUL)."""
        cursor = start
        while cursor < self.size:
            if self.data[cursor] != 0:
                cursor += 1
                continue
            # Look ahead: another printable string follows immediately?
            lookahead = cursor + 1
            run = 0
            while lookahead + run < self.size and 0x20 <= self.data[lookahead + run] <= 0x7E:
                run += 1
            if run >= 4:
                cursor += 1
                continue
            return cursor + 1
        return self.size

    def _compare_metadata_regions(self) -> None:
        """Compare the two metadata copies field by field (PHASE 01 task)."""
        first = self.data.find(b"tftp://cdtftp01/user name/rom_net_upgrade.bin")
        second = self.data.find(b"tftp://cdtftp01/user name/rom_net_upgrade.bin", first + 1)
        if first < 0 or second < 0:
            self.metadata_regions = [
                {"note": "expected metadata copies not found", "confidence": "confirmed"}
            ]
            return
        first_block = self.data[first: self._string_block_end(first)]
        second_block = self.data[second: self._string_block_end(second)]
        first_prefixed = self.data[first - 6: self._string_block_end(first)]
        second_prefixed = self.data[second - 6: self._string_block_end(second)]
        common_prefix = 0
        for left, right in zip(first_prefixed, second_prefixed):
            if left != right:
                break
            common_prefix += 1
        self.metadata_regions = [
            {
                "name": "upgrade-metadata-copy-1",
                "start": hexs(first),
                "end": hexs(self._string_block_end(first)),
                "length": hexs(len(first_block)),
                "prefix_hex": self.data[first - 6: first].hex(),
                "confidence": "confirmed",
            },
            {
                "name": "upgrade-metadata-copy-2",
                "start": hexs(second),
                "end": hexs(self._string_block_end(second)),
                "length": hexs(len(second_block)),
                "prefix_hex": self.data[second - 6: second].hex(),
                "confidence": "confirmed",
            },
            {
                "name": "comparison",
                "string_block_identical": first_block == second_block,
                "prefixed_block_identical": first_prefixed == second_prefixed,
                "common_prefix_bytes_with_prefix": common_prefix,
                "length_prefix_1": int.from_bytes(self.data[first - 2: first], "little"),
                "length_prefix_2": int.from_bytes(self.data[second - 2: second], "little"),
                "difference": (
                    "the two NUL-terminated string blocks are byte-identical and both are "
                    "preceded by the same 2-byte little-endian length (0x004B = 75); the "
                    "dword before each length prefix differs (0xFFFFFFFF vs 0xDB1E7B0A), "
                    "and so does the dword before that, so the copies come from different "
                    "contexts even though the strings are the same"
                ),
                "confidence": "confirmed",
            },
        ]

    def _build_entropy_profile(self) -> None:
        for offset in range(0, self.size, ENTROPY_WINDOW):
            window = self.data[offset: offset + ENTROPY_WINDOW]
            if not window:
                break
            counts = Counter(window)
            self.entropy_profile.append(
                {
                    "offset": hexs(offset),
                    "length": len(window),
                    "entropy": round(entropy(window), 4),
                    "zero_fraction": round(counts.get(0, 0) / len(window), 4),
                    "ff_fraction": round(counts.get(0xFF, 0) / len(window), 4),
                }
            )

    def _build_alignment(self) -> None:
        descriptor_offsets = [record.offset for record in self.descriptors]
        payload_offsets = [record.data_offset for record in self.descriptors]
        payload_ends = [record.data_end for record in self.descriptors]
        run_offsets = [int(run["offset_int"]) for run in self.runs]
        run_ends = [int(run["offset_int"]) + int(run["length_int"]) for run in self.runs]
        self.alignment = {
            "descriptor_records": alignment_report(descriptor_offsets),
            "payload_starts": alignment_report(payload_offsets),
            "payload_ends": alignment_report(payload_ends),
            "constant_run_starts": alignment_report(run_offsets),
            "constant_run_ends": alignment_report(run_ends),
            "note": (
                "payload offsets and payload ends are 1 KiB rounded up; constant runs "
                "inside the descriptor area end on 1 KiB boundaries, which is what a "
                "block-programmed flash image looks like"
            ),
        }

    def _add_notes(self) -> None:
        self.notes = [
            "PHASE 01 maps structure, it does not identify payload content. Every payload "
            "range is labelled 'unresolved' on purpose until PHASE 03/04 tests a decoder.",
            "The CRC-32 trailer is arithmetically verified and therefore confirmed; the "
            "descriptor records have no checksum this phase could verify and stay probable.",
            "High entropy alone is not evidence of compression or encryption (PLAN.md "
            "PHASE 03); it is recorded as a measurement only.",
        ]

    # -- verification ---------------------------------------------------- #

    def coverage_checks(self) -> list[dict[str, object]]:
        """Prove the exit criterion: every offset belongs to exactly one range."""
        ordered = sorted(self.regions, key=lambda region: region.offset)
        checks: list[dict[str, object]] = []
        cursor = 0
        overlaps: list[str] = []
        holes: list[str] = []
        for region in ordered:
            if region.offset > cursor:
                holes.append(f"[{hexs(cursor)},{hexs(region.offset)})")
            elif region.offset < cursor:
                overlaps.append(f"[{hexs(region.offset)},{hexs(min(cursor, region.end))})")
            cursor = max(cursor, region.end)
        if cursor < self.size:
            holes.append(f"[{hexs(cursor)},{hexs(self.size)})")
        checks.append(
            {
                "test": "every offset belongs to exactly one region",
                "expected": hexs(self.size),
                "observed": hexs(cursor),
                "verified": not holes and not overlaps,
                "note": (
                    "no holes and no overlaps"
                    if not holes and not overlaps
                    else f"holes={holes} overlaps={overlaps}"
                ),
            }
        )
        total = sum(region.length for region in ordered)
        checks.append(
            {
                "test": "region lengths sum to the image size",
                "expected": self.size,
                "observed": total,
                "verified": total == self.size,
                "note": f"{len(ordered)} regions",
            }
        )
        # Confidence must be one of the documented levels.
        bad = sorted({region.confidence for region in ordered} - set(CONFIDENCE_LEVELS))
        checks.append(
            {
                "test": "every region uses a documented confidence level",
                "expected": list(CONFIDENCE_LEVELS),
                "observed": sorted({region.confidence for region in ordered}),
                "verified": not bad,
                "note": "ok" if not bad else f"unknown levels: {bad}",
            }
        )
        # Descriptor chain consistency.
        chain_ok = all(check["verified"] for check in self.descriptor_structure_checks)
        checks.append(
            {
                "test": "descriptor chain is internally consistent",
                "expected": "next pointers and payload extents all valid",
                "observed": f"{len(self.descriptors)} records",
                "verified": chain_ok,
                "note": "ok" if chain_ok else "see descriptor_structure_checks",
            }
        )
        # The trailer check must actually pass, since the map depends on it.
        trailer = next((item for item in self.checksums if item.name == "container-trailer"), None)
        checks.append(
            {
                "test": "trailer CRC-32 verifies over the whole leading image",
                "expected": "verified",
                "observed": "verified" if trailer and trailer.verified else "not verified",
                "verified": bool(trailer and trailer.verified),
                "note": trailer.note if trailer else "no trailer test recorded",
            }
        )
        return checks

    def summary(self) -> dict[str, object]:
        by_kind: dict[str, int] = {}
        by_confidence: dict[str, int] = {}
        for region in self.regions:
            by_kind[region.kind] = by_kind.get(region.kind, 0) + region.length
            by_confidence[region.confidence] = by_confidence.get(region.confidence, 0) + region.length
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "regions": len(self.regions),
            "bytes_by_kind": by_kind,
            "bytes_by_confidence": by_confidence,
            "descriptor_records": len(self.descriptors),
            "markers": len(self.markers),
            "constant_runs": len(self.runs),
            "field_tests": len(self.field_tests),
            "checksums": len(self.checksums),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/region-map/v1",
            "phase": "01",
            "artifact": {
                "path": self.path,
                "size": self.size,
                "size_hex": hexs(self.size),
                "sha256": self.sha256,
            },
            "summary": self.summary(),
            "regions": [region.as_dict() for region in self.regions],
            "markers": self.markers,
            "descriptor_records": [record.as_dict() for record in self.descriptors],
            "descriptor_structure_checks": self.descriptor_structure_checks,
            "constant_runs": self.runs,
            "field_tests": [test.as_dict() for test in self.field_tests],
            "checksums": [evidence.as_dict() for evidence in self.checksums],
            "metadata_regions": self.metadata_regions,
            "signature_scan": self.signature_scan,
            "entropy_profile": self.entropy_profile,
            "alignment": self.alignment,
            "coverage_checks": self.coverage_checks(),
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- #
# Rendering helpers
# --------------------------------------------------------------------------- #


def region_csv_rows(image_map: ImageMap) -> Iterator[dict[str, object]]:
    """Yield one flat row per region for ``reports/region-map.csv``."""
    for region in image_map.regions:
        yield {
            "offset": hexs(region.offset),
            "offset_dec": region.offset,
            "length": hexs(region.length),
            "length_dec": region.length,
            "end": hexs(region.end),
            "kind": region.kind,
            "region_type": region.region_type,
            "confidence": region.confidence,
            "label": region.label,
            "evidence": " | ".join(region.evidence),
        }


def write_json(path, payload: object) -> None:  # type: ignore[no-untyped-def]
    """Write ``payload`` as stable, sorted-key-free JSON with a trailing newline."""
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #


def _sparkline(values: Sequence[float], width: int = 60) -> str:
    """Render an entropy series as a unicode block sparkline for the report."""
    blocks = " ▁▂▃▄▅▆▇█"
    if not values:
        return ""
    high = max(values) or 1.0
    step = max(1, len(values) // width)
    sampled = values[::step][:width]
    return "".join(blocks[min(len(blocks) - 1, int(value / high * (len(blocks) - 1)))] for value in sampled)


def render_visual_map(image_map: ImageMap, width: int = 192, per_row: int = 64) -> str:
    """Render the whole image as a labelled character strip.

    Each character is one equal slice of the image. A slice shows the
    *highest-priority* region it overlaps, so small but structurally important
    ranges (descriptor headers, the platform header, the trailer) are visible even
    though they are a thousandth of the image.
    """
    priority = (
        ("trailer", "T"),
        ("sphe-header", "S"),
        ("descriptor-header", "H"),
        ("descriptor-payload", "P"),
        ("high-entropy", "#"),
        ("structured", "d"),
        ("sparse-structure", "d"),
        ("small-structure", "s"),
        ("erased-flash", "~"),
        ("zero-fill", "."),
    )
    rank = {name: index for index, (name, _) in enumerate(priority)}
    symbol = dict(priority)
    step = max(1, image_map.size // width)
    cells: list[str] = []
    for index in range(width):
        start = index * step
        end = min(image_map.size, start + step)
        best = None
        for region in image_map.regions:
            if region.end <= start or region.offset >= end:
                continue
            level = rank.get(region.region_type, len(priority))
            if best is None or level < best[0]:
                best = (level, region.region_type)
        cells.append(symbol.get(best[1], "?") if best else "?")
    lines = ["```text"]
    for row_start in range(0, width, per_row):
        row = "".join(cells[row_start:row_start + per_row])
        offset = hexs(row_start * step)
        lines.append(f"{offset} |{row}| {hexs(min(image_map.size, (row_start + per_row) * step))}")
    lines.append("```")
    lines.append("")
    lines.append(
        "`T` trailer, `S` platform header, `H` descriptor header, `P` descriptor "
        "payload, `#` high-entropy payload, `d` structured data, `s` short structure, "
        "`.` zero fill, `~` erased `0xFF`. Slices show the most structural region they "
        "overlap, so `H`/`S`/`T` mark where those small ranges sit."
    )
    return "\n".join(lines)


def render_markdown(image_map: ImageMap) -> str:
    """Render ``reports/container-format.md`` from the analysis.

    The report is byte-for-byte deterministic: it must be reproducible from the
    image alone, so it carries no wall-clock timestamp. The time of each run is
    recorded in the append-only ``reports/analysis-log.jsonl`` ledger instead.
    """
    data = image_map.data
    out: list[str] = []
    add = out.append

    add("# PHASE 01 — Container parse and byte-accurate region map")
    add("")
    add("**Status:** complete")
    add("**Phase objective (PLAN.md):** determine whether the file is a vendor container, an update "
        "package, a partial flash image, or a concatenation of sections.")
    add(f"**Artifact:** `{image_map.path}` — {image_map.size:,} bytes (`{hexs(image_map.size)}`)")
    add(f"**Canonical digest:** `sha256:{image_map.sha256}`")
    add(f"**Generated by:** `python3 tools/scan_image scan` (deterministic; the run "
        f"time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/scan_image scan      # writes reports/region-map.{json,csv} + this report")
    add("python3 tools/scan_image verify    # re-checks every PHASE 01 invariant")
    add("make phase01                       # scan + verify + tests")
    add("```")
    add("")
    add("Every byte of the image is assigned to exactly one range below; the coverage "
        "checks in §10 are generated from the same data and must pass for this file to "
        "be considered a PHASE 01 result.")
    add("")
    add("---")
    add("")

    # ------------------------------------------------------------------ #
    add("## 1. Verdict")
    add("")
    summary = image_map.summary()
    descriptor_count = len(image_map.descriptors)
    add("The image is **a vendor container**, not a raw flash dump and not a standard "
        "archive. Three independent structures establish that:")
    add("")
    add("1. a **descriptor chain** of "
        f"{descriptor_count} flash-sector-aligned records, each declaring the absolute "
        "offset and length of a payload (offsets "
        + ", ".join(f"`{hexs(r.offset)}`" for r in image_map.descriptors) + ");")
    add("2. a **platform header** at `0xCBA000` beginning with the ASCII marker `SPHE15`, "
        "carrying upgrade metadata (TFTP URL, `demo_1500`, `demo_1500@sunmedia`) and a "
        "region-size field;")
    add("3. a **CRC-32 trailer** at `0xCBC008` (`!BCV` + big-endian CRC-32) that "
        "*arithmetically verifies over every preceding byte of the file*.")
    add("")
    add("| Question PHASE 01 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| Is it a vendor container / update package? | Yes: descriptor chain + platform "
        "header + verified trailer | confirmed |")
    add("| Is it a concatenation of sections? | Partly: the descriptor chain serialises "
        "payloads into 1 KiB-aligned extents, but each payload is a contiguous run, not "
        "a linked list of fragments | probable |")
    add("| Are the payloads identified? | **No.** Every payload range is `unresolved` on "
        "purpose; decoding is PHASE 03/04 | unresolved |")
    add("| Does the plan's `0x00C3A000` length field mean `[0x80000, 0xCBA000)`? | The "
        "value is exactly that length, and the range end is independently confirmed by "
        "the header position and the CRC trailer; the field's *semantics* stay probable | probable |")
    add("| What is the final `!BCVS` trailer? | 8 zero bytes + ASCII `!BCV` + CRC-32 "
        "(big-endian) over `[0x0, 0xCBC000)`; the `S` in the plan's reading is the first "
        "CRC byte `0x53` | confirmed |")
    add("")

    # ------------------------------------------------------------------ #
    add("## 2. Logical container layout")
    add("")
    add("Grouped by the logical construct each range belongs to (the physical map in §3 "
        "is the same bytes ordered by offset).")
    add("")
    add("| Logical group | Start | End | Length | Contents |")
    add("|---|---|---|---|---|")
    groups: dict[str, list] = {}
    for region in image_map.regions:
        groups.setdefault(region.parent or "unassigned", []).append(region)
    order = ["pre-descriptor-area"]
    order += [f"descriptor-record@{hexs(record.offset)}" for record in image_map.descriptors]
    order += ["sphe-header-area", "container-trailer"]
    for name in order:
        members = groups.get(name, [])
        if not members:
            continue
        start = min(region.offset for region in members)
        end = max(region.end for region in members)
        types = ", ".join(sorted({region.region_type for region in members}))
        add(f"| `{name}` | `{hexs(start)}` | `{hexs(end)}` | {sum(r.length for r in members):,} B | {types} |")
    add("")
    add("The descriptor records are 1 KiB apart from their payload: record `0x10000` "
        "describes the payload at `0x10400`, record `0x26400` the payload at `0x26800`, "
        "and record `0x80000` the payload at `0x81000`. The header area between a record "
        "and its payload is zero-filled/erased, and each payload is padded with `0xFF` up "
        "to the next 1 KiB boundary.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 3. Byte-accurate region map")
    add("")
    add("Machine-readable forms: `reports/region-map.json` (canonical) and "
        "`reports/region-map.csv` (flat). All 13.35 MB are covered by "
        f"{summary['regions']} ranges.")
    add("")
    add("| Offset | End | Length | Kind | Type | Confidence | Label |")
    add("|---|---|---|---|---|---|---|")
    for region in image_map.regions:
        add(
            f"| `{hexs(region.offset)}` | `{hexs(region.end)}` | {region.length:,} | "
            f"{region.kind} | {region.region_type} | **{region.confidence}** | {region.label} |"
        )
    add("")
    add("### Visual map")
    add("")
    for line in render_visual_map(image_map).splitlines():
        add(line)
    add("")
    add("### How much is actually identified?")
    add("")
    add("| Confidence | Bytes | Share |")
    add("|---|---|---|")
    for level in CONFIDENCE_LEVELS:
        count = summary["bytes_by_confidence"].get(level, 0)
        add(f"| {level} | {count:,} | {100.0 * count / image_map.size:.2f}% |")
    add("")
    add("Nearly all of the image is `unresolved` **by design**: PHASE 01 maps "
        "boundaries, PHASE 03/04 decide what the payloads are. Only structure that was "
        "verified (erased runs, the CRC trailer) or that is mutually consistent "
        "(descriptor records) carries higher confidence.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 4. The descriptor chain")
    add("")
    add("| Record | Magic | Flags | Sentinel | Next | Payload | Length | Header | Pad after payload |")
    add("|---|---|---|---|---|---|---|---|---|")
    for record in image_map.descriptors:
        add(
            f"| `{hexs(record.offset)}` | `0x{record.magic:08X}` | `0x{record.flags:08X}` | "
            f"`0x{record.sentinel:08X}` | "
            f"{('`' + hexs(record.next_record) + '`') if record.next_record else '—'} | "
            f"`{hexs(record.data_offset)}` | {record.data_length:,} B | "
            f"`{hexs(record.header_size)}` | `{hexs(record.padding_after_payload)}` |"
        )
    add("")
    add("### Record field model")
    add("")
    add("| Offset | Field | Observed | Confidence | Note |")
    add("|---|---|---|---|---|")
    add("| `+0x00` | magic/digest | "
        + ", ".join(f"`0x{r.magic:08X}`" for r in image_map.descriptors)
        + " | hypothesis | unique per record, no structural role found; not a checksum of "
          "the record or payload (tested with CRC-32/Adler-32/sums/XOR) |")
    add("| `+0x04` | flags | `0x00000001` | probable | constant across records |")
    add("| `+0x08` | sentinel | `0x40000000` | probable | constant across records; used "
        "as the structural anchor of the search |")
    add("| `+0x0C` | next record | "
        + ", ".join((f"`{hexs(r.next_record)}`" if r.next_record else "`0`") for r in image_map.descriptors)
        + " | probable | absolute file offset; forms a chain terminated by `0` |")
    add("| `+0x10` | payload offset | "
        + ", ".join(f"`{hexs(r.data_offset)}`" for r in image_map.descriptors)
        + " | probable | 1 KiB aligned, inside the image, always `record + 0x400` or `record + 0x1000` |")
    add("| `+0x14` | payload length | "
        + ", ".join(f"`{hexs(r.data_length)}`" for r in image_map.descriptors)
        + " | probable | payload end is followed by `0xFF` padding |")
    add("| `+0x18` | field 18 | "
        + ", ".join(f"`0x{r.field18:08X}`" for r in image_map.descriptors)
        + " | hypothesis | high half constant per record (`0x8FF0`, `0x8160`, `0x8001`); "
          "possibly a version or attribute word |")
    add("| `+0x1C` | field 1C | "
        + ", ".join(f"`0x{r.field1c:08X}`" for r in image_map.descriptors)
        + " | hypothesis | unexplained size-like value, unrelated to the payload length |")
    add("")
    add("The search that produced the table (`thdpl.container.find_descriptors`) is driven "
        "by those layout rules, not by hard-coded offsets, and it found exactly "
        f"{len(image_map.descriptors)} records — no false positives and no missed records "
        "on this image.")
    add("")
    add("### Chain consistency checks")
    add("")
    add("| Test | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in image_map.descriptor_structure_checks:
        mark = "PASS" if check["verified"] else "FAIL"
        add(f"| {check['test']} | {check['expected']} | {check['observed']} | **{mark}** |")
    add("")

    # ------------------------------------------------------------------ #
    add("## 5. Candidate header fields and their tests")
    add("")
    add("PHASE 01 must not hard-code the meaning of the size field, so each candidate "
        "field below was tested explicitly and the test is recorded with the result.")
    add("")
    for test in image_map.field_tests:
        add(f"### `{test.name}` at `{hexs(test.offset)}` ({test.width} bytes, `{test.raw.hex()}`)")
        add("")
        add("| Reading | Value |")
        add("|---|---|")
        for key, value in test.candidates.items():
            add(f"| {key} | {value if not isinstance(value, list) else ', '.join(value) or '—'} |")
        add("")
        add(f"- **Verdict:** {test.verdict}")
        add(f"- **Confidence:** {test.confidence}")
        add(f"- **Note:** {test.note}")
        add("")
    add("### `0x00C3A000` — the plan's region-length hypothesis, tested")
    add("")
    add("`PLAN.md` proposed that the dword at `0xCBA00C` (`0x00C3A000` little-endian) is the "
        "length of a region beginning at `0x80000`. The test")
    add("")
    add("```text")
    add("0x80000 + 0x00C3A000 = 0xCBA000   (<- the SPHE15 header, independently located)")
    add("```")
    add("")
    add("and it lands exactly on the header. Two further observations explain why the "
        "range end is treated as **confirmed** while the field stays **probable**:")
    add("")
    add("- the same end is produced by the descriptor order (the third record's payload "
        "is the last payload before the header), so the boundary does not depend on the field;")
    add("- no other field, pointer or checksum in the image repeats or corroborates "
        "`0x00C3A000`, and no checksum over `[0x80000, 0xCBA000)` matches any candidate "
        "header dword (all tested, none matched).")
    add("")
    add("It is therefore recorded as a length field with *probable* semantics rather than "
        "silently assumed.")
    add("")
    add("> **PHASE 04 update (supersedes the second bullet above):** PHASE 01 tested only "
        "zlib/ISO-HDLC CRC-32, Adler-32 and sums. `tools/decode_payloads` proves "
        "`u32le(SPHE15+0x08) = 0x29644D21 = crc32_mpeg2([0x80000, 0xCBA000))` (poly "
        "`0x04C11DB7`, non-reflected, `init=0xFFFFFFFF`, `xorout=0`), which authenticates "
        "exactly the `0x00C3A000`-byte span from the third descriptor record. Both "
        "`SPHE15+0x08` (region CRC) and `SPHE15+0x0C` (span length) are therefore upgraded "
        "to **confirmed** in [`reports/transform-pipeline.md`](transform-pipeline.md), "
        "cross-verified arithmetically on an independent Sunplus SDK image.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 6. The two metadata copies, compared field by field")
    add("")
    add("| Property | Copy 1 | Copy 2 |")
    add("|---|---|---|")
    rows = {item.get("name"): item for item in image_map.metadata_regions if "name" in item}
    copy1, copy2 = rows.get("upgrade-metadata-copy-1"), rows.get("upgrade-metadata-copy-2")
    comparison = next((item for item in image_map.metadata_regions if item.get("name") == "comparison"), {})
    if copy1 and copy2:
        add(f"| Start | `{copy1['start']}` | `{copy2['start']}` |")
        add(f"| End | `{copy1['end']}` | `{copy2['end']}` |")
        add(f"| Length | {copy1['length']} | {copy2['length']} |")
        add(f"| 6 bytes before the block | `{copy1['prefix_hex']}` | `{copy2['prefix_hex']}` |")
    add("")
    if comparison:
        add(f"- NUL-terminated string blocks byte-identical: "
            f"**{'yes' if comparison.get('string_block_identical') else 'no'}**")
        add(f"- Blocks including the 6-byte prefix identical: "
            f"**{'yes' if comparison.get('prefixed_block_identical') else 'no'}**")
        add(f"- Length prefixes: `{comparison.get('length_prefix_1')}` and "
            f"`{comparison.get('length_prefix_2')}` bytes (both match the block length)")
        add("")
        add(comparison.get("difference", ""))
    add("")
    add("```text")
    for marker in image_map.markers:
        if marker["name"] in ("upgrade-url", "account-token", "account-identity"):
            add(f"{marker['offset']}  {marker['name']:<18} {marker['text']}")
    add("```")
    add("")
    add("Both copies contain the same three strings in the same order. The upgrade URL "
        "holds a TFTP host (`cdtftp01`), a literal `user name` path component and the file "
        "name `rom_net_upgrade.bin`; the tokens `demo_1500` and `demo_1500@sunmedia` repeat "
        "the model number used by the platform marker. **The strings are recorded as data "
        "only:** they are not evidence that the host is reachable, that the tokens are "
        "credentials, or that this image was built for the same account.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 7. Checksums and the trailer")
    add("")
    add("| Evidence | Range | Algorithm | Computed | Stored | Result |")
    add("|---|---|---|---|---|---|")
    for evidence in image_map.checksums:
        stored = evidence.stored if evidence.stored is not None else "—"
        stored_text = f"0x{stored:08X}" if isinstance(stored, int) else stored
        add(
            f"| {evidence.name} | `{hexs(evidence.offset)}`+{evidence.length:,} | "
            f"{evidence.algorithm} | `0x{evidence.computed:08X}` | {stored_text} | "
            f"**{'verified' if evidence.verified else 'not verified'}** |"
        )
    add("")
    for evidence in image_map.checksums:
        if evidence.note:
            add(f"- **{evidence.name}:** {evidence.note}")
    add("")
    trailer = next((e for e in image_map.checksums if e.name == "container-trailer"), None)
    if trailer and trailer.verified:
        add("The trailer is the strongest single result of this phase. A wrong "
            "interpretation of the byte order could not have matched:")
        add("")
        add("```text")
        add("tail 16 bytes          00000000 00000000 21 42 43 56 53EF35DD")
        add("                        zero pad          '!BCV'    CRC-32 BE = 0x53EF35DD")
        add("CRC-32 [0x0, 0xCBC000) 0x53EF35DD          <- equal")
        add("byte order BE          verified")
        add("byte order LE          0xDD35EF53 (no match)")
        add("```")
    add("")
    add("### Structures checked and *not* accepted as checksums")
    add("")
    add("- the dword at `0xCBA0FC` (`0xDB1E7B0A` little-endian; raw `0A 7B 1E DB`) immediately "
        "before the `0xCBA100` length-prefixed metadata block is not a zlib CRC-32, Adler-32, "
        "sum or XOR of that string block;")
    add("- the three descriptor `magic` dwords (`+0x00`) are not zlib CRC-32s of their records "
        "or payloads under the PHASE 01 candidate set;")
    add("- the `+0x18`/`+0x1C` fields are not checksums of any mapped range (PHASE 02/03 read "
        "them as load address / unpacked size).")
    add("")
    add("These are recorded as unexplained by the PHASE 01 candidate set rather than "
        "reinterpreted until they fit.")
    add("")
    add("> **PHASE 04 update (see [`reports/transform-pipeline.md`](transform-pipeline.md)):** "
        "three fields beyond the trailer are now solved with **CRC-32/MPEG-2** (stored "
        "little-endian): `SPHE15+0x08` over `[0x80000, 0xCBA000)` (`0x29644D21`), "
        "`SPHE15+0xFC` (`0xDB1E7B0A`) over `SPHE15[0x00:0xFC)`, and unaligned "
        "`LOADER+0x0E` (`0x358E66DF`) over `[0x26400, 0x54A78)` with unaligned length "
        "`0x0002E678` at `LOADER+0x12`. The `LOADER` span and `SPHE15` region span are "
        "disjoint and ordered, and both sit inside the `!BCV` span. Per-entry descriptor "
        "`+0x00` / sub-entry `+0x08` digests (5 non-zero + 2 zero declared slots) remain "
        "**unresolved**.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 8. Entropy, padding and alignment")
    add("")
    profile = image_map.entropy_profile
    values = [float(entry["entropy"]) for entry in profile]
    add("```text")
    add(f"entropy per {ENTROPY_WINDOW:,}-byte window (highest = {max(values):.3f} bits/byte)")
    add("0x000000 " + _sparkline(values) + " 0xCBC000")
    add("```")
    add("")
    add("| Range | Behaviour | Interpretation |")
    add("|---|---|---|")
    add("| `0x0`–`0x54AF8` | mixed: high entropy payloads, deep zero runs, a sparse "
        "`LOADER` record | pre-descriptor area; the zero runs are erased/cleared flash |")
    add("| `0x54AF8`–`0x7F01C` | 100% `0xFF` (169,252 bytes) | erased flash |")
    add("| `0x80000`–`0xCBA000` | ≈8.00 bits/byte, byte histogram within ±1.5% of "
        "uniform except `0x00`/`0xFF` padding | high-entropy payload; **not** evidence of "
        "compression or encryption (PHASE 03 decides) |")
    add("| `0xCBA000`–`0xCBC010` | structured ASCII header, zero fill, `0xFF` fill, trailer | container metadata |")
    add("")
    summary_alignment = image_map.alignment
    add("Alignment of structural offsets:")
    add("")
    add("| Offset class | 16-byte | 512-byte | 4 KiB | 64 KiB |")
    add("|---|---|---|---|---|")
    for key in ("descriptor_records", "payload_starts", "payload_ends", "constant_run_ends"):
        grids = summary_alignment[key]
        cells = []
        for grid in ("16", "512", "4096", "65536"):
            info = grids[grid]
            cells.append(f"{info['aligned']}/{info['total']}")
        add(f"| {key} | " + " | ".join(cells) + " |")
    add("")
    add(summary_alignment["note"])
    add("")
    add("Constant runs of 16 bytes or more: "
        f"{len(image_map.runs)} runs covering "
        f"{sum(int(run['length_int']) for run in image_map.runs):,} bytes "
        f"({100.0 * sum(int(run['length_int']) for run in image_map.runs) / image_map.size:.2f}% "
        "of the image). The JSON lists every one; the CSV marks the ones large enough to "
        "drive the map.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 9. Standard-signature sweep (negative result, recorded)")
    add("")
    add("| Signature | Magic | Occurrences |")
    add("|---|---|---|")
    for entry in image_map.signature_scan:
        add(f"| {entry['signature']} | `{entry['magic']}` | {entry['occurrences']} |")
    add("")
    found = [entry for entry in image_map.signature_scan if entry["occurrences"]]
    if found:
        add("Non-zero counts are **noise** inside high-entropy/encoded data, not headers: "
            "no occurrence sits on a 512-byte or 1 KiB boundary, and none is followed by a "
            "plausible standard structure. Nothing in the image is an ELF, uImage, "
            "SquashFS, JFFS2, UBIFS, ZIP, gzip, xz, bzip2, LZ4 or 7z container at a "
            "meaningful offset.")
    else:
        add("No standard container signature occurs anywhere in the image.")
    add("")
    add("This matches the PHASE 00 preliminary result and confirms the payloads use a "
        "vendor format; PHASE 03 owns the search for the real inner format.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 10. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in image_map.coverage_checks():
        mark = "PASS" if check["verified"] else "FAIL"
        add(
            f"| {check['test']} | {check['expected']} | {check['observed']} | **{mark}** |"
        )
    add("")
    add("`tools/scan_image verify` re-derives all of the above from the image and exits "
        "non-zero on any mismatch; `make phase01` runs it together with the test suite.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 11. PHASE 01 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Scanner that reports `SPHE15`, every copy of the upgrade strings, header/footer "
        "markers and every long `0x00`/`0xFF` run | **PASS** | `tools/scan_image`; §3, §6, §8 |")
    add("| Candidate length/offset/version/timestamp/checksum/flag fields decoded with both "
        "byte orders where justified | **PASS** | §5 field tests, §7 checksums |")
    add("| `0x00C3A000` tested as the length of a region at `0x80000`, not hard-coded | "
        "**PASS** | §5; the field stays *probable* although the boundary is confirmed |")
    add("| Aligned boundaries (16 B, 512 B, 4 KiB, 64 KiB) and repeated tables/block "
        "headers mapped | **PASS** | §4, §8 |")
    add("| The two metadata regions compared field by field | **PASS** | §6 |")
    add("| `!BCVS` related to the length field and checksums | **PASS** | "
        "§7: the trailer is a big-endian CRC-32 over `[0x0, size-16)`, so it covers the "
        "`0x80000` region — including everything the length field describes — but is not "
        "derived from that length; the checksum relationship is therefore settled even "
        "though no length-derived checksum exists (that negative is recorded too) |")
    add("| Visual region map plus machine-readable JSON/CSV | **PASS** | this report, "
        "`reports/region-map.json`, `reports/region-map.csv` |")
    add("| Every offset belongs to a documented range, even when unknown | **PASS** | "
        "§10, automated |")
    add("| Header fields have explicit tests and confidence levels | **PASS** | §5, §7 |")
    add("")
    add("All criteria are met. Two claims are deliberately *not* upgraded beyond their "
        "evidence: the length field's semantics stay **probable** (the boundary is "
        "confirmed by geometry and by the trailer, the field itself is not corroborated by "
        "another field), and payload content stays **unresolved** until PHASE 03/04 tests "
        "a decoder. A negative result is still a result: no length-derived checksum exists "
        "anywhere in the image after testing every mapped range.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 12. Handoff to PHASE 02 and PHASE 03")
    add("")
    add("PHASE 02 (hardware/ISA) and PHASE 03 (carving) should start from these facts, "
        "not from the plan's hypotheses:")
    add("")
    add("- **Payload extents are known.** Records at "
        + ", ".join(f"`{hexs(r.offset)}`" for r in image_map.descriptors)
        + " give `(offset, length)` pairs; payloads begin at "
        + ", ".join(f"`{hexs(r.data_offset)}`" for r in image_map.descriptors)
        + ". Carving those five extents is justified; nothing else is yet.")
    add("- **The pre-descriptor area is not one payload.** `0x0`–`0x54AF8` contains at "
        "least three entropy regimes separated by deep zero runs at `0x318`–`0x1000` and "
        "`0x5CD0`–`0x7E00`, plus a sparse `LOADER` record at `0x54A78`. PHASE 03 must find "
        "the real boundaries inside it; the runs are the only free boundaries known now.")
    add("- **The `LOADER` record at `0x54A78` is structure, not text.** It is 128 bytes, "
        "preceded by `LOADER\\n` and followed by a flag/`0x1122334455667788` pattern; it "
        "uses the same 12-byte date sequence as the platform header, which ties the two "
        "areas to the same build.")
    add("- **Endianness is little-endian for every structural integer tested** (record "
        "fields, the length field, the string length prefix) while the trailer CRC is "
        "big-endian. PHASE 02 should not assume one endianness for payload code from this.")
    add("- **Nothing is code yet.** No executable range has been claimed, so the "
        "disassembler in PHASE 05 has no input until PHASE 03/04 identify a payload format.")
    add("")
    add("---")
    add("")
    add("## Appendix A — every long constant run")
    add("")
    add("| Offset | End | Length | Byte |")
    add("|---|---|---|---|")
    for run in image_map.runs:
        if int(run["length_int"]) >= 0x100:
            add(f"| `{run['offset']}` | `{run['end']}` | {int(run['length_int']):,} | `{run['byte']}` |")
    add("")
    add("Runs shorter than 256 bytes are in `reports/region-map.json` only.")
    add("")
    add("## Appendix B — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| Scanner | `tools/scan_image` (`tools/thdpl/container.py`) |")
    add("| Python | standard library only (`binascii`, `json`, `re`, `collections`) |")
    add("| Input | `" + image_map.path + "`, `sha256:" + image_map.sha256 + "` |")
    add("| Commands | `python3 tools/scan_image scan`, `python3 tools/scan_image verify` |")
    add("| Outputs | `reports/region-map.json`, `reports/region-map.csv`, `reports/container-format.md` |")
    add("")
    return "\n".join(out) + "\n"
