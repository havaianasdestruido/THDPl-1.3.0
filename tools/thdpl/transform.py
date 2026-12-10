"""PHASE 04 transform recovery, container integrity and blocker accounting.

This module is the read-only, standard-library machinery behind
``tools/decode_payloads``. Where PHASE 03 carved every candidate section raw,
PHASE 04 asks two separate questions for each section:

1. **What integrity contracts actually verify?**
   Three multi-byte CRC-32/MPEG-2 contracts and the ``!BCV`` CRC-32/zlib
   trailer are re-derived arithmetically from the image:

   * ``SPHE15+0x08`` (LE) = ``crc32_mpeg2(image[sphe - len : sphe])`` where
     ``len = u32le(SPHE15+0x0C)`` and ``sphe - len`` is the third descriptor
     record (``0x80000`` in Troy v1.3.0);
   * ``SPHE15+0xFC`` (LE) = ``crc32_mpeg2(image[sphe : sphe + 0xFC])`` over the
     fixed SPHE15 table that precedes the length-prefixed upgrade strings;
   * ``LOADER\\n+0x0E`` (unaligned LE) = ``crc32_mpeg2(image[start : loader])``
     where ``len = u32le(loader+0x12)`` (unaligned) and ``start = loader - len``
     is the second descriptor record (``0x26400`` in Troy v1.3.0);
   * ``!BCV`` trailer ``+0x0C`` (BE) = ``zlib.crc32(image[0 : size - 16])``.

2. **Can any protected payload be converted to validated plain bytes?**
   Only a real validation oracle allows a region to be called decoded: an
   exact LZMA-Alone end-of-stream whose output length equals the declared
   unpacked size (available on unencrypted Sunplus SDK images supplied via
   ``--reference``), or a verified digest/key contract. On Troy v1.3.0 the
   per-entry digest fields (header ``+0x00``, sub-entry ``+0x08``) remain
   unresolved and no keyless probe or candidate key validates, so **zero Troy
   protected payloads are emitted as decoded**. Instead the module:

   * measures the shared 16-byte deterministic block transform across
     ``head-block-2``, ``config-area``, ``payload-1`` and
     ``pre-header[0:0x400]`` (including the 8-byte half-block partner test and
     the 61-block ``PATTERN_A`` tail ending at ``pre-header+0x400``, the
     declared unpacked boundary);
   * runs reproducible keyless probes (direct/shifted LZMA headers, lag-XOR and
     lag-subtract feedback, byte-affine LCG and 32-bit LCG/xorshift32
     overdetermined by the known 13-byte LZMA-Alone header);
   * compares an optional ``--reference`` image (container integrity, SPHE15
     fields, descriptors, stock LZMA-Alone payloads, aligned 16-byte block
     diffs and cross-image shared blocks);
   * writes only small **verified container slices** to ``decoded/verified/``
     plus ``decoded/manifest.{json,csv}``, and records all nine inaccessible
     regions with their precise remaining requirements.

Operating rules honoured throughout: the input image is never modified; no
image writer, patcher or re-sealer exists here; cryptographic fields are never
forged or bypassed; ``confirmed`` / ``probable`` / ``hypothesis`` /
``unresolved`` are kept distinct.
"""

from __future__ import annotations

import binascii
import hashlib
import lzma
import struct
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .carve import (
    PATTERN_A,
    PATTERN_B,
    SegmentDef,
    SubEntry,
    build_segment_defs,
    parse_subentries,
)
from .container import (
    CONFIDENCE_LEVELS,
    DescriptorRecord,
    entropy,
    find_descriptors,
    hexs,
)

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

CRC32_MPEG2_POLY = 0x04C11DB7
CRC32_MPEG2_INIT = 0xFFFFFFFF
CRC32_MPEG2_XOROUT = 0x00000000

#: Fixed SPHE15 table length verified by the dword at ``SPHE15+0xFC``.
SPHE_TABLE_SIZE = 0xFC

#: Offset of the nested ``u16le length + NUL-terminated strings`` block.
SPHE_STRINGS_OFFSET = 0x100

#: ``LOADER\n`` record size before the erased-flash boundary.
LOADER_RECORD_SIZE = 0x80

#: Four regions carrying the shared deterministic 16-byte block structure.
BLOCK_STRUCTURED = ("head-block-2", "config-area", "payload-1", "pre-header")

#: Declared payloads whose stored size is smaller than their unpacked size.
COMPRESSED_RATIO = ("payload-2", "mid-payload", "payload-3", "bulk-tail")

#: Feedback lags tested for simple XOR/delta unwrapping.
FEEDBACK_LAGS = (1, 2, 4, 8, 16, 32)
FEEDBACK_SAMPLE = 1 << 16

#: Hard cap on any single LZMA-Alone trial output (protects against corrupt
#: headers in arbitrary reference files; the largest SDK payload is ~64 MiB).
LZMA_MAX_OUTPUT = 256 << 20

#: Official same-board reference sought by PLAN.md PHASE 04.
V129_REFERENCE = {
    "version": "v1.2.9",
    "board": "Duosat Troy HD Platinum (same-board target, unverified until supplied)",
    "page": "https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum",
    "archive_url": (
        "https://vitordasani.com/user/images/atulizacoes/duosat/"
        "Duosat-Troy-HD-Platinum_v1.2.9_2025-03-10.zip"
    ),
    "listed_archive_size": "12.73 Mb",
    "v130_archive_url": (
        "https://vitordasani.com/user/images/atulizacoes/duosat/"
        "Duosat-Troy-HD-Platinum_v1.3.0_2025-03-26.zip"
    ),
    "older_v119_listing": "https://eletronicabr.com/en/files/file/44838-firmware-duosat-troy-hd-platinum-v119-receiver/",
    "sha256": None,
    "acquisition_blocker": (
        "sandbox egress allowlist permits only GitHub/PyPI/npm hosts; direct HTTPS "
        "download from vitordasani.com fails at TLS connect (SSL_ERROR_SYSCALL), so "
        "the v1.2.9 archive and its inner .bin could not be fetched or hashed here"
    ),
    "unblock_command": (
        "python3 tools/decode_payloads scan --reference <local-v1.2.9.bin> "
        "--reference-kind same-board  (or: ... diff --reference <local-v1.2.9.bin>)"
    ),
}

#: Independent SDK code corroboration recorded during the offline campaign.
#: Offsets are inside the unpacked main module of the public Echolink 1506A
#: reference (a cross-vendor format lead, NOT Troy hardware or a Troy key).
SDK_CODE_CORROBORATION = {
    "reference": (
        "FrenchPythonLover/echolink_hacking: "
        "firmware/20170213_ECHOLINK-S1+NEW_1506A_1100_M10_N0_UI0_V.bin"
    ),
    "reference_sha256": "a99772d0b3c3b2d7287a7b3fd09576d30cc5ecd962cc28cb83306c0f11ef9424",
    "scope": "cross-vendor Sunplus SDK format lead only; not same-board, not a key source",
    "main_module": {"file_off": "0x0081000", "stored": "0x007D041", "unpacked": "0x013DFD8", "lma": "0x80010000"},
    "findings": [
        {
            "where": "main+0x88620..+0x88668 (0x80098620), table at main+0x45BDC (0x80055BDC)",
            "observation": (
                "MIPS32-LE crc32_mpeg2(ptr,len): v0=-1; per byte index=((v0>>24)^byte)&0xFF "
                "into LE table starting 0x00000000, 0x04C11DB7; v0=(v0<<8)^table[index]; "
                "returns v0 uncomplemented"
            ),
            "confirms": "CRC-32/MPEG-2 parameters (poly 0x04C11DB7, non-reflected, init 0xFFFFFFFF, xorout 0)",
            "tool": "Capstone 5.0.7 linear MIPS32-LE disassembly (offline scratch)",
        },
        {
            "where": "main+0x6EAB8..+0x6EB34 (0x8007EAB8)",
            "observation": (
                "compares bytes 'S','P','H','E','1','5', loads unaligned LE dword at +0xFC "
                "via lwl +0xFF / lwr +0xFC, calls crc32_mpeg2(sphe, 0xFC) and branches on mismatch"
            ),
            "confirms": "SPHE15+0xFC = crc32_mpeg2(sphe[0:0xFC]) including unaligned LE storage",
            "tool": "Capstone 5.0.7 (offline scratch)",
        },
        {
            "where": "main+0x6EC50..+0x6ECB8 (0x8007EC50)",
            "observation": "same upgrader scans 0x100-byte blocks and tests 'L','O','A','D','E','R' magic",
            "confirms": "LOADER record magic role in the SDK upgrade parser (CRC span verified arithmetically on Troy)",
            "tool": "Capstone 5.0.7 (offline scratch)",
        },
        {
            "where": "main+0x6ED44..+0x6EE04 (0x8007ED44)",
            "observation": (
                "reads lhu length at sphe+0x100, copies that many bytes from sphe+0x102 and "
                "walks three NUL-terminated strings (URL, account, identity)"
            ),
            "confirms": "u16le length + three NUL-terminated strings at SPHE15+0x100",
            "tool": "Capstone 5.0.7 (offline scratch)",
        },
        {
            "where": "main+0x658F0..+0x6590C (0x800758F0)",
            "observation": "computes slot*32 - slot*4 = slot*0x1C and reads 0x1C bytes per sub-entry",
            "confirms": "0x1C-byte sub-entry stride first parsed structurally in PHASE 03",
            "tool": "Capstone 5.0.7 (offline scratch)",
        },
    ],
    "pre_header_contrast": (
        "Echolink pre-header (0x76F000, 0x400 stored / 0x400 unpacked) holds a short "
        "plaintext ID ('Sample_v_2010_08_20') in [+0x00,+0x30) and 976 zero bytes in "
        "[+0x30,+0x400) -- exactly 61 sixteen-byte zero blocks where Troy pre-header "
        "carries 61 PATTERN_A blocks over [+0x30,+0x400)"
    ),
    "absence_note": (
        "neither Echolink main nor E_sub contains software AES S-boxes; stock SDK payloads "
        "are raw or LZMA-Alone, so Troy's block layer sits outside the plain stock path"
    ),
}


# --------------------------------------------------------------------------- #
# Integer + CRC helpers
# --------------------------------------------------------------------------- #


def u16le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def u32le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def u32be(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def crc32_mpeg2_bitwise(
    data: bytes, init: int = CRC32_MPEG2_INIT, xorout: int = CRC32_MPEG2_XOROUT
) -> int:
    """Bit-by-bit reference CRC-32/MPEG-2 (slow; used as test cross-check)."""
    crc = init & 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ CRC32_MPEG2_POLY) if (crc & 0x80000000) else (crc << 1)
            crc &= 0xFFFFFFFF
    return (crc ^ xorout) & 0xFFFFFFFF


def _mpeg2_tables() -> tuple[tuple[int, ...], ...]:
    t0: list[int] = []
    for byte in range(256):
        crc = byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ CRC32_MPEG2_POLY) if (crc & 0x80000000) else (crc << 1)
            crc &= 0xFFFFFFFF
        t0.append(crc)
    tables: list[tuple[int, ...]] = [tuple(t0)]
    prev = t0
    for _ in range(3):
        nxt = [((v << 8) & 0xFFFFFFFF) ^ t0[v >> 24] for v in prev]
        tables.append(tuple(nxt))
        prev = nxt
    return tuple(tables)


_MPEG2_TABLES: tuple[tuple[int, ...], ...] | None = None


def crc32_mpeg2(
    data: bytes, init: int = CRC32_MPEG2_INIT, xorout: int = CRC32_MPEG2_XOROUT
) -> int:
    """Slice-by-4 CRC-32/MPEG-2 (poly ``0x04C11DB7``, MSB-first, no reflection).

    Standard check vector: ``crc32_mpeg2(b"123456789") == 0x0376E6E7``.
    Works for any ``init``/``xorout`` so callers can chain spans explicitly.
    """
    global _MPEG2_TABLES
    if _MPEG2_TABLES is None:
        _MPEG2_TABLES = _mpeg2_tables()
    t0, t1, t2, t3 = _MPEG2_TABLES
    crc = init & 0xFFFFFFFF
    view = memoryview(data)
    n4 = len(view) & ~3
    for pos in range(0, n4, 4):
        word = (
            (view[pos] << 24)
            | (view[pos + 1] << 16)
            | (view[pos + 2] << 8)
            | view[pos + 3]
        )
        x = crc ^ word
        crc = (
            t3[(x >> 24) & 0xFF]
            ^ t2[(x >> 16) & 0xFF]
            ^ t1[(x >> 8) & 0xFF]
            ^ t0[x & 0xFF]
        )
    for pos in range(n4, len(view)):
        crc = ((crc << 8) & 0xFFFFFFFF) ^ t0[((crc >> 24) ^ view[pos]) & 0xFF]
    return (crc ^ xorout) & 0xFFFFFFFF


# --------------------------------------------------------------------------- #
# Container integrity records
# --------------------------------------------------------------------------- #


@dataclass
class IntegrityCheck:
    """One arithmetically tested container integrity statement."""

    name: str
    present: bool
    algorithm: str
    span_start: int
    span_end: int
    computed: int | None
    stored: int | None
    stored_offset: int | None
    stored_endian: str
    verified: bool
    length_offset: int | None = None
    length_value: int | None = None
    length_endian: str = "little"
    length_matches_span: bool = False
    anchor: str = ""
    alternatives: dict[str, str] = field(default_factory=dict)
    note: str = ""
    confidence: str = "unresolved"

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "present": self.present,
            "algorithm": self.algorithm,
            "span": {
                "start": hexs(self.span_start),
                "end": hexs(self.span_end),
                "length": hexs(max(0, self.span_end - self.span_start)),
            },
            "computed": f"0x{self.computed:08X}" if self.computed is not None else None,
            "stored": f"0x{self.stored:08X}" if self.stored is not None else None,
            "stored_offset": hexs(self.stored_offset) if self.stored_offset is not None else None,
            "stored_endian": self.stored_endian,
            "verified": self.verified,
            "length_field": (
                {
                    "offset": hexs(self.length_offset),
                    "value": hexs(self.length_value),
                    "endian": self.length_endian,
                    "matches_span": self.length_matches_span,
                }
                if self.length_offset is not None and self.length_value is not None
                else None
            ),
            "anchor": self.anchor,
            "alternative_readings": self.alternatives,
            "note": self.note,
            "confidence": self.confidence,
        }


@dataclass
class StringBlock:
    """Parsed ``u16le length + NUL-terminated strings`` upgrade block."""

    prefix_offset: int
    declared_length: int
    strings: list[str]
    consumed: int
    valid: bool
    note: str

    @property
    def start(self) -> int:
        return self.prefix_offset + 2

    @property
    def end(self) -> int:
        return self.start + self.declared_length

    def as_dict(self) -> dict[str, object]:
        return {
            "length_prefix_offset": hexs(self.prefix_offset),
            "strings_offset": hexs(self.start),
            "end": hexs(self.end),
            "declared_length": self.declared_length,
            "consumed": self.consumed,
            "strings": self.strings,
            "valid": self.valid,
            "note": self.note,
        }


def parse_string_block(data: bytes, prefix_offset: int) -> StringBlock:
    """Parse ``[u16le total_len][s0\\0 s1\\0 s2\\0 ...]`` without assuming count."""
    if prefix_offset < 0 or prefix_offset + 2 > len(data):
        return StringBlock(prefix_offset, 0, [], 0, False, "prefix outside image")
    declared = u16le(data, prefix_offset)
    start = prefix_offset + 2
    end = start + declared
    if declared == 0 or end > len(data):
        return StringBlock(prefix_offset, declared, [], 0, False, "declared block exceeds image")
    raw = data[start:end]
    parts = raw.split(b"\x00")
    trailing_nul = parts and parts[-1] == b""
    items = parts[:-1] if trailing_nul else parts
    nonempty = all(len(p) > 0 and all(0x20 <= b <= 0x7E for b in p) for p in items)
    consumed = sum(len(p) + 1 for p in items)
    valid = bool(items) and trailing_nul and nonempty and consumed == declared
    note = (
        f"{len(items)} printable NUL-terminated strings, consumed {consumed} of {declared} bytes"
        if valid
        else "length or NUL/printable structure mismatch"
    )
    return StringBlock(
        prefix_offset=prefix_offset,
        declared_length=declared,
        strings=[p.decode("ascii") for p in items],
        consumed=consumed,
        valid=valid,
        note=note,
    )


@dataclass
class ContainerIntegrity:
    """All container-level integrity results for one SPHE15-style image."""

    size: int
    sphe_offset: int
    loader_offset: int
    trailer_offset: int
    checks: list[IntegrityCheck]
    sphe_strings: StringBlock | None
    copy1_strings: StringBlock | None
    strings_identical: bool
    unresolved_fields: list[dict[str, object]]
    coverage_of_descriptors: list[dict[str, object]]

    def verified(self, name: str) -> bool:
        return any(c.name == name and c.verified for c in self.checks)

    def get(self, name: str) -> IntegrityCheck | None:
        return next((c for c in self.checks if c.name == name), None)

    @property
    def verified_count(self) -> int:
        return sum(1 for c in self.checks if c.verified)


def analyze_container_integrity(
    data: bytes, records: Sequence[DescriptorRecord] | None = None
) -> ContainerIntegrity:
    """Re-derive every container CRC/length contract from ``data``.

    Works both on Troy v1.3.0 (which adds ``LOADER\\n`` and ``!BCV``) and on
    plainer Sunplus SDK images (such as the Echolink 1506A reference, which
    carries ``SPHE15+0x08`` and ``SPHE15+0xFC`` without ``LOADER``/``!BCV``).
    """
    size = len(data)
    if records is None:
        records = find_descriptors(data)
    sphe = data.find(b"SPHE15")
    loader = data.find(b"LOADER\n")
    trailer = size - 16 if size >= 16 else -1
    checks: list[IntegrityCheck] = []
    unresolved: list[dict[str, object]] = []
    sphe_strings: StringBlock | None = None
    copy1_strings: StringBlock | None = None
    strings_identical = False

    # -- SPHE15 region CRC (+0x08) and length (+0x0C) ---------------------- #
    if sphe >= 0 and sphe + 0x14 <= size:
        stored_le = u32le(data, sphe + 0x08)
        stored_be = u32be(data, sphe + 0x08)
        region_len = u32le(data, sphe + 0x0C)
        start = sphe - region_len
        last_rec = records[-1].offset if records else None
        if 0 <= start <= sphe:
            computed = crc32_mpeg2(data[start:sphe])
        else:
            computed = None
        len_ok = start == last_rec if last_rec is not None else (start % 0x10000 == 0)
        ok = computed is not None and computed == stored_le and len_ok
        anchor = (
            f"sphe - u32le(+0x0C) = {hexs(start)}"
            + (f" == last descriptor record {hexs(last_rec)}" if last_rec is not None and start == last_rec else "")
        )
        checks.append(
            IntegrityCheck(
                name="sphe15-region-crc",
                present=True,
                algorithm="CRC-32/MPEG-2 (poly 0x04C11DB7, refin=false, refout=false, init=0xFFFFFFFF, xorout=0)",
                span_start=max(0, start),
                span_end=sphe,
                computed=computed,
                stored=stored_le,
                stored_offset=sphe + 0x08,
                stored_endian="little",
                verified=ok,
                length_offset=sphe + 0x0C,
                length_value=region_len,
                length_matches_span=(0 <= start <= sphe and sphe - start == region_len and len_ok),
                anchor=anchor,
                alternatives={
                    "stored_be": f"0x{stored_be:08X}",
                    "zlib_crc32_le": f"0x{binascii.crc32(data[max(0, start):sphe]) & 0xFFFFFFFF:08X}" if 0 <= start <= sphe else "n/a",
                    "length_be": hexs(u32be(data, sphe + 0x0C)),
                },
                note=(
                    "u32le(SPHE15+0x08) equals CRC-32/MPEG-2 over [sphe - u32le(+0x0C), sphe); "
                    "the length field upgrades from probable (PHASE 01) to confirmed because "
                    f"the CRC authenticates exactly that span (anchor: {anchor})"
                    if ok
                    else "SPHE15 region CRC-32/MPEG-2 did not verify with length-derived span"
                ),
                confidence="confirmed" if ok else "unresolved",
            )
        )
        unresolved.append(
            {
                "field": "SPHE15+0x06 (and overlapping dword SPHE15+0x04)",
                "offset": hexs(sphe + 0x04),
                "raw": data[sphe + 4 : sphe + 8].hex(),
                "u32le": f"0x{u32le(data, sphe + 4):08X}",
                "u32be": f"0x{int.from_bytes(data[sphe + 4 : sphe + 8], 'big'):08X}",
                "u16le_at_0x06": u16le(data, sphe + 6),
                "status": "unresolved",
                "note": (
                    "SPHE15 is a 6-byte tag, so +0x04..+0x05 are ASCII '15'; +0x06..+0x07 is "
                    "80 00 (u16le 0x0080 / u16be 0x8000), identical in Echolink 1506A; covered "
                    "by SPHE15+0xFC table CRC, but its semantics (flags/model/attribute) are unproven"
                ),
            }
        )

        # -- SPHE15 fixed-table CRC (+0xFC) -------------------------------- #
        if sphe + SPHE_TABLE_SIZE + 4 <= size:
            tbl_stored_le = u32le(data, sphe + SPHE_TABLE_SIZE)
            tbl_stored_be = u32be(data, sphe + SPHE_TABLE_SIZE)
            tbl_computed = crc32_mpeg2(data[sphe : sphe + SPHE_TABLE_SIZE])
            tbl_ok = tbl_computed == tbl_stored_le
            checks.append(
                IntegrityCheck(
                    name="sphe15-table-crc",
                    present=True,
                    algorithm="CRC-32/MPEG-2 (poly 0x04C11DB7, refin=false, refout=false, init=0xFFFFFFFF, xorout=0)",
                    span_start=sphe,
                    span_end=sphe + SPHE_TABLE_SIZE,
                    computed=tbl_computed,
                    stored=tbl_stored_le,
                    stored_offset=sphe + SPHE_TABLE_SIZE,
                    stored_endian="little",
                    verified=tbl_ok,
                    length_value=SPHE_TABLE_SIZE,
                    length_matches_span=True,
                    anchor="fixed 0xFC-byte SPHE15 table immediately preceding its own CRC dword",
                    alternatives={
                        "stored_be": f"0x{tbl_stored_be:08X}",
                        "zlib_crc32_le": f"0x{binascii.crc32(data[sphe:sphe + SPHE_TABLE_SIZE]) & 0xFFFFFFFF:08X}",
                    },
                    note=(
                        "dword formerly listed only as an unexplained prefix before the second "
                        "TFTP block (PHASE 01) is CRC-32/MPEG-2 over SPHE15[0x00:0xFC]; it "
                        "covers SPHE15+0x08 (region CRC) but not the +0x100 string block"
                        if tbl_ok
                        else "SPHE15 fixed-table CRC-32/MPEG-2 mismatch"
                    ),
                    confidence="confirmed" if tbl_ok else "unresolved",
                )
            )

        # -- Nested SPHE15 string block (+0x100) --------------------------- #
        if sphe + SPHE_STRINGS_OFFSET + 2 <= size:
            sphe_strings = parse_string_block(data, sphe + SPHE_STRINGS_OFFSET)

    # -- Copy 1 of the upgrade strings ------------------------------------- #
    url1 = data.find(b"tftp://")
    if url1 >= 2:
        copy1_strings = parse_string_block(data, url1 - 2)
    if sphe_strings and copy1_strings and sphe_strings.valid and copy1_strings.valid:
        strings_identical = (
            data[sphe_strings.start : sphe_strings.end]
            == data[copy1_strings.start : copy1_strings.end]
        )

    # -- LOADER record CRC (+0x0E) and length (+0x12), unaligned ----------- #
    if loader >= 0 and loader + 0x16 <= size:
        stored_le = u32le(data, loader + 0x0E)
        stored_be = u32be(data, loader + 0x0E)
        llen_le = u32le(data, loader + 0x12)
        llen_be = u32be(data, loader + 0x12)
        implied_start = loader - llen_le
        candidates: list[tuple[str, int]] = []
        for idx, rec in enumerate(records, 1):
            candidates.append((f"descriptor-{idx}@{hexs(rec.offset)}", rec.offset))
        candidates.append(("image-start", 0))
        if records:
            candidates.append((f"payload-1-end@{hexs(records[0].data_end)}", records[0].data_end))
        trials: dict[str, str] = {}
        matches: list[tuple[str, int, int]] = []
        for label, cand in candidates:
            if not (0 <= cand <= loader):
                continue
            val = crc32_mpeg2(data[cand:loader])
            dist = loader - cand
            trials[label] = f"crc=0x{val:08X} dist={hexs(dist)}"
            if val == stored_le and dist == llen_le:
                matches.append((label, cand, val))
        # Also test BE length + BE stored over the implied LE start so a mixed
        # byte-order reading cannot be silently overlooked.
        alt_be_crc = crc32_mpeg2(data[implied_start:loader]) if 0 <= implied_start <= loader else None
        if matches:
            label, start, val = matches[0]
            ok = len(matches) == 1
            note = (
                f"unaligned u32le(LOADER+0x0E) equals CRC-32/MPEG-2 over [{hexs(start)}, {hexs(loader)}) "
                f"and unaligned u32le(LOADER+0x12) = {hexs(llen_le)} = LOADER - {hexs(start)}; "
                f"{label} is the unique candidate anchor satisfying both length and CRC"
            )
        else:
            start = max(0, implied_start)
            val = alt_be_crc
            ok = False
            note = "no candidate LOADER span satisfied both unaligned length and CRC-32/MPEG-2"
        checks.append(
            IntegrityCheck(
                name="loader-record-crc",
                present=True,
                algorithm="CRC-32/MPEG-2 (poly 0x04C11DB7, refin=false, refout=false, init=0xFFFFFFFF, xorout=0)",
                span_start=start,
                span_end=loader,
                computed=val,
                stored=stored_le,
                stored_offset=loader + 0x0E,
                stored_endian="little (unaligned)",
                verified=ok,
                length_offset=loader + 0x12,
                length_value=llen_le,
                length_endian="little (unaligned)",
                length_matches_span=bool(matches) and loader - start == llen_le,
                anchor=matches[0][0] if matches else f"implied {hexs(implied_start)} (unverified)",
                alternatives={
                    "stored_be": f"0x{stored_be:08X}",
                    "length_be": hexs(llen_be),
                    "candidate_trials": "; ".join(f"{k}: {v}" for k, v in trials.items()),
                },
                note=note,
                confidence="confirmed" if ok else "unresolved",
            )
        )
        unresolved.append(
            {
                "field": "LOADER+0x07..+0x0E",
                "offset": hexs(loader + 0x07),
                "raw": data[loader + 0x07 : loader + 0x0E].hex(),
                "u16le_at_0x0A": u16le(data, loader + 0x0A),
                "u16le_at_0x0C": u16le(data, loader + 0x0C),
                "status": "unresolved",
                "note": (
                    "bytes between the 7-byte 'LOADER\\n' tag and the unaligned CRC at +0x0E: "
                    "+0x07=0x01, +0x08..+0x0B=00 00 01 00 (u16le(+0x0A)=1; LE dword 0x00010000, "
                    "not the 0x0002E678 span length), +0x0C..+0x0D=02 00 (u16le=2); small "
                    "version/flags candidates, semantics unproven; +0x14..+0x1B repeats SPHE15+0x10..+0x17"
                ),
            }
        )
    else:
        checks.append(
            IntegrityCheck(
                name="loader-record-crc",
                present=False,
                algorithm="CRC-32/MPEG-2",
                span_start=0,
                span_end=0,
                computed=None,
                stored=None,
                stored_offset=None,
                stored_endian="little",
                verified=False,
                note="no LOADER\\n record in this image (normal for plainer SDK images)",
                confidence="confirmed",
            )
        )

    # -- !BCV trailer ------------------------------------------------------- #
    if trailer >= 0 and data[trailer + 8 : trailer + 12] == b"!BCV":
        computed_z = binascii.crc32(data[:trailer]) & 0xFFFFFFFF
        stored_be = u32be(data, trailer + 12)
        stored_le = u32le(data, trailer + 12)
        zero_ok = data[trailer : trailer + 8] == b"\x00" * 8
        ok = computed_z == stored_be and zero_ok
        checks.append(
            IntegrityCheck(
                name="bcv-trailer-crc",
                present=True,
                algorithm="CRC-32/ISO-HDLC (zlib: poly 0xEDB88320 reflected, init=0xFFFFFFFF, xorout=0xFFFFFFFF)",
                span_start=0,
                span_end=trailer,
                computed=computed_z,
                stored=stored_be,
                stored_offset=trailer + 12,
                stored_endian="big",
                verified=ok,
                anchor="final 16 bytes: 8 x 0x00 + '!BCV' + u32be CRC-32",
                alternatives={"stored_le": f"0x{stored_le:08X}"},
                note=(
                    "whole-image CRC-32/zlib stored big-endian; covers both MPEG-2 spans, "
                    "the head area and both SPHE15 CRC fields"
                    if ok
                    else "!BCV trailer present but CRC or zero pad mismatch"
                ),
                confidence="confirmed" if ok else "unresolved",
            )
        )
    else:
        checks.append(
            IntegrityCheck(
                name="bcv-trailer-crc",
                present=False,
                algorithm="CRC-32/ISO-HDLC (zlib)",
                span_start=0,
                span_end=max(0, trailer),
                computed=None,
                stored=None,
                stored_offset=None,
                stored_endian="big",
                verified=False,
                note="no !BCV trailer (plainer SDK images end after the erased SPHE area)",
                confidence="confirmed",
            )
        )

    # -- Which descriptor records sit inside verified CRC spans? ----------- #
    reg = next((c for c in checks if c.name == "sphe15-region-crc" and c.verified), None)
    ldr = next((c for c in checks if c.name == "loader-record-crc" and c.verified), None)
    bcv = next((c for c in checks if c.name == "bcv-trailer-crc" and c.verified), None)
    coverage: list[dict[str, object]] = []
    for rec in records:
        layers: list[str] = []
        if ldr and ldr.span_start <= rec.offset and rec.data_offset <= ldr.span_end:
            layers.append("loader-record-crc (header + sub-entry table)")
        if reg and reg.span_start <= rec.offset and rec.data_offset <= reg.span_end:
            layers.append("sphe15-region-crc (header + sub-entry table)")
        if bcv and bcv.span_start <= rec.offset and rec.data_offset <= bcv.span_end:
            layers.append("bcv-trailer-crc")
        coverage.append(
            {
                "record": hexs(rec.offset),
                "header_end": hexs(rec.data_offset),
                "integrity_layers": layers,
                "note": (
                    "record +0x00 and non-empty sub-entry +0x08 remain unresolved per-entry digests; "
                    "the container CRCs above authenticate the stored bytes of the record/table, not the payload decode"
                ),
            }
        )

    return ContainerIntegrity(
        size=size,
        sphe_offset=sphe,
        loader_offset=loader,
        trailer_offset=trailer,
        checks=checks,
        sphe_strings=sphe_strings,
        copy1_strings=copy1_strings,
        strings_identical=strings_identical,
        unresolved_fields=unresolved,
        coverage_of_descriptors=coverage,
    )


# --------------------------------------------------------------------------- #
# Stock LZMA-Alone decoder with a strict two-part oracle
# --------------------------------------------------------------------------- #


@dataclass
class DecodeAttempt:
    """Result of trying to validate one payload as stock LZMA-Alone."""

    name: str
    offset: int
    stored_length: int
    declared_unpacked: int | None
    accepted: bool
    reason: str
    header_props: int | None = None
    header_dict: int | None = None
    header_unpacked: int | None = None
    output_size: int | None = None
    output_sha256: str | None = None
    consumed: int | None = None
    trailing_bytes: int | None = None
    _output: bytes | None = field(default=None, repr=False)

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "offset": hexs(self.offset),
            "stored_length": hexs(self.stored_length),
            "declared_unpacked": hexs(self.declared_unpacked) if self.declared_unpacked is not None else None,
            "accepted": self.accepted,
            "reason": self.reason,
            "header": (
                {
                    "props": f"0x{self.header_props:02X}",
                    "dict_size": hexs(self.header_dict) if self.header_dict is not None else None,
                    "unpacked_u64le": (
                        "unknown (0xFFFFFFFFFFFFFFFF)"
                        if self.header_unpacked == 0xFFFFFFFFFFFFFFFF
                        else (hexs(self.header_unpacked) if self.header_unpacked is not None else None)
                    ),
                }
                if self.header_props is not None
                else None
            ),
            "output_size": self.output_size,
            "output_sha256": self.output_sha256,
            "consumed": hexs(self.consumed) if self.consumed is not None else None,
            "trailing_bytes": hexs(self.trailing_bytes) if self.trailing_bytes is not None else None,
            "oracle": (
                "LZMA-Alone end-of-stream reached AND exact output length == descriptor unpacked size"
                if self.accepted
                else "not met"
            ),
        }


def _plausible_lzma_dict(size: int) -> bool:
    if size < (1 << 12) or size > (1 << 30):
        return False
    if size & (size - 1) == 0:
        return True
    # LZMA encoders also emit 2 * 2^n and 3 * 2^n dictionary sizes.
    for mantissa in (2, 3):
        if size % mantissa == 0:
            q = size // mantissa
            if q & (q - 1) == 0:
                return True
    return False


def try_lzma_alone(
    name: str,
    offset: int,
    chunk: bytes,
    declared_unpacked: int | None,
    keep_output: bool = False,
    max_output: int = LZMA_MAX_OUTPUT,
) -> DecodeAttempt:
    """Validate ``chunk`` as an SDK LZMA-Alone stream.

    Acceptance requires **both** a clean LZMA end-of-stream marker and an exact
    output-length match against the descriptor's declared unpacked size (when
    declared). Producing bytes alone is never enough.
    """
    n = len(chunk)
    if n < 14:
        return DecodeAttempt(name, offset, n, declared_unpacked, False, "shorter than a 13-byte LZMA-Alone header + stream")
    props = chunk[0]
    dict_size = int.from_bytes(chunk[1:5], "little")
    hdr_unp = int.from_bytes(chunk[5:13], "little")

    def reject(
        reason: str,
        *,
        output_size: int | None = None,
        consumed: int | None = None,
        trailing: int | None = None,
    ) -> DecodeAttempt:
        return DecodeAttempt(
            name=name,
            offset=offset,
            stored_length=n,
            declared_unpacked=declared_unpacked,
            accepted=False,
            reason=reason,
            header_props=props,
            header_dict=dict_size,
            header_unpacked=hdr_unp,
            output_size=output_size,
            consumed=consumed,
            trailing_bytes=trailing,
        )

    if props >= 9 * 5 * 5:
        return reject(f"invalid LZMA properties byte 0x{props:02X} (>= 225)")
    if not _plausible_lzma_dict(dict_size):
        return reject(f"implausible LZMA dictionary size {hexs(dict_size)}")
    if declared_unpacked is not None and hdr_unp not in (0xFFFFFFFFFFFFFFFF, declared_unpacked):
        return reject(f"header unpacked size {hexs(hdr_unp)} != declared {hexs(declared_unpacked)}")
    limit = declared_unpacked + 1 if declared_unpacked is not None else max_output
    limit = min(limit, max_output)
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        out = dec.decompress(chunk, max_length=limit)
    except lzma.LZMAError as exc:
        return reject(f"lzma error: {exc}")
    if not dec.eof:
        if declared_unpacked is not None and len(out) > declared_unpacked:
            return reject(f"output exceeded declared unpacked size {hexs(declared_unpacked)} without EOS")
        return reject("no LZMA end-of-stream within declared payload")
    consumed = n - len(dec.unused_data)
    trailing = len(dec.unused_data)
    if declared_unpacked is not None and len(out) != declared_unpacked:
        return reject(
            f"EOS reached but output {hexs(len(out))} != declared {hexs(declared_unpacked)}",
            output_size=len(out),
            consumed=consumed,
            trailing=trailing,
        )
    return DecodeAttempt(
        name=name,
        offset=offset,
        stored_length=n,
        declared_unpacked=declared_unpacked,
        accepted=True,
        reason=(
            f"LZMA-Alone EOS at +{hexs(consumed)}; output {hexs(len(out))} "
            + (
                "== declared unpacked size"
                if declared_unpacked is not None
                else "bytes (no independent unpacked-size field used)"
            )
            + (f"; {trailing} trailing fill bytes inside declared stored length" if trailing else "")
        ),
        header_props=props,
        header_dict=dict_size,
        header_unpacked=hdr_unp,
        output_size=len(out),
        output_sha256=hashlib.sha256(out).hexdigest(),
        consumed=consumed,
        trailing_bytes=trailing,
        _output=out if keep_output else None,
    )


# --------------------------------------------------------------------------- #
# Declared payload inventory
# --------------------------------------------------------------------------- #


@dataclass
class PayloadEntry:
    """One declared payload (descriptor header or non-empty sub-entry)."""

    name: str | None
    source: str
    field_offset: int
    stored_digest: int
    file_off: int
    file_len: int
    load_addr: int
    unpacked: int
    entry_type: int | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "source": self.source,
            "digest_field": hexs(self.field_offset),
            "stored_digest": f"0x{self.stored_digest:08X}",
            "file_off": hexs(self.file_off),
            "file_len": hexs(self.file_len),
            "file_end": hexs(self.file_off + self.file_len),
            "load_addr": f"0x{self.load_addr:08X}",
            "unpacked": hexs(self.unpacked),
            "ratio": round(self.unpacked / self.file_len, 4) if self.file_len else 0.0,
            "length_mod_16": self.file_len % 16,
            "entry_type": f"0x{self.entry_type:08X}" if self.entry_type is not None else "header",
        }


def declared_payloads(
    data: bytes,
    records: Sequence[DescriptorRecord],
    sub_map: dict[int, list[SubEntry]],
    defs: Sequence[SegmentDef],
) -> list[PayloadEntry]:
    by_span = {(d.offset, d.length): d.name for d in defs}
    out: list[PayloadEntry] = []
    for rec in records:
        out.append(
            PayloadEntry(
                name=by_span.get((rec.data_offset, rec.data_length)),
                source=f"header@{hexs(rec.offset)}",
                field_offset=rec.offset,
                stored_digest=rec.magic,
                file_off=rec.data_offset,
                file_len=rec.data_length,
                load_addr=rec.field18,
                unpacked=rec.field1c,
            )
        )
        for ent in sub_map.get(rec.offset, []):
            if ent.is_nonempty:
                out.append(
                    PayloadEntry(
                        name=by_span.get((ent.file_off, ent.file_len)),
                        source=f"sub{ent.index}@{hexs(rec.offset)}",
                        field_offset=ent.entry_offset + 8,
                        stored_digest=ent.checksum,
                        file_off=ent.file_off,
                        file_len=ent.file_len,
                        load_addr=ent.load_addr,
                        unpacked=ent.unpacked,
                        entry_type=ent.entry_type,
                    )
                )
    out.sort(key=lambda p: p.file_off)
    return [p for p in out if 0 <= p.file_off and p.file_off + p.file_len <= len(data)]


def probe_entry_digests(data: bytes, payloads: Sequence[PayloadEntry]) -> list[dict[str, object]]:
    """Stdlib per-entry digest battery over the stored payload bytes.

    Complements PHASE 03's CRC-32/Adler/sum probes with CRC-32/MPEG-2, BZIP2
    (MPEG-2 ^ 0xFFFFFFFF), JAMCRC and XOR32. All remain negative; the much
    wider offline campaign (19 polynomials, padding/metadata variants, stock
    unpacked vectors, MD5/SHA folds and non-cryptographic hashes) is recorded
    in the report as offline evidence rather than silently claimed here.
    """
    rows: list[dict[str, object]] = []
    for p in payloads:
        chunk = data[p.file_off : p.file_off + p.file_len]
        m2 = crc32_mpeg2(chunk)
        z = binascii.crc32(chunk) & 0xFFFFFFFF
        n4 = len(chunk) & ~3
        xor_le = 0
        for (w,) in struct.iter_unpack("<I", chunk[:n4]):
            xor_le ^= w
        cands = {
            "crc32_mpeg2": m2,
            "crc32_bzip2": m2 ^ 0xFFFFFFFF,
            "crc32_zlib": z,
            "crc32_jamcrc": z ^ 0xFFFFFFFF,
            "adler32": zlib.adler32(chunk) & 0xFFFFFFFF,
            "sum32": sum(chunk) & 0xFFFFFFFF,
            "neg_sum32": (-sum(chunk)) & 0xFFFFFFFF,
            "xor32_le": xor_le,
        }
        # Hit test: value equals stored LE, or byte-swapped value equals stored.
        hits = [
            f"{alg}:le"
            for alg, val in cands.items()
            if val == p.stored_digest
        ] + [
            f"{alg}:bswap"
            for alg, val in cands.items()
            if int.from_bytes(val.to_bytes(4, "little"), "big") == p.stored_digest
        ]
        rows.append(
            {
                **p.as_dict(),
                "candidates": {k: f"0x{v:08X}" for k, v in cands.items()},
                "matches": hits,
                "verified": bool(hits),
                "status": "confirmed-negative (stdlib battery) / unresolved algorithm",
            }
        )
    return rows


# --------------------------------------------------------------------------- #
# Block-transform analysis + keyless stream probes
# --------------------------------------------------------------------------- #


def repeated_16b(chunk: bytes) -> tuple[int, int]:
    """``(repeated_distinct, max_count)`` over aligned 16-byte blocks."""
    counts = Counter(chunk[i : i + 16] for i in range(0, len(chunk) - 15, 16))
    rep = [c for c in counts.values() if c > 1]
    return len(rep), max(counts.values(), default=0)


def half_block_partners(chunk: bytes) -> dict[str, object]:
    """Test whether either 8-byte half ever pairs with more than one partner.

    An 8-byte block cipher (DES/3DES/Blowfish/XTEA-class) recombines left and
    right 8-byte halves independently at run boundaries; a true 16-byte block
    transform keeps each half bound to a single partner half.
    """
    left_ctx: dict[bytes, set[bytes]] = defaultdict(set)
    right_ctx: dict[bytes, set[bytes]] = defaultdict(set)
    for i in range(0, len(chunk) - 15, 16):
        blk = chunk[i : i + 16]
        left_ctx[blk[:8]].add(blk[8:])
        right_ctx[blk[8:]].add(blk[:8])
    left_multi = sum(1 for v in left_ctx.values() if len(v) > 1)
    right_multi = sum(1 for v in right_ctx.values() if len(v) > 1)
    pa_left = len(left_ctx.get(PATTERN_A[:8], ()))
    pa_right = len(right_ctx.get(PATTERN_A[8:], ()))
    return {
        "left_halves_multi_partner": left_multi,
        "right_halves_multi_partner": right_multi,
        "pattern_a_left_partners": pa_left,
        "pattern_a_right_partners": pa_right,
        "verdict": (
            "16-byte block width supported (no 8-byte half recombines with another partner)"
            if left_multi == 0 and right_multi == 0
            else "8-byte half recombination observed"
        ),
    }


def pattern_runs(chunk: bytes, base: int, pattern: bytes) -> list[dict[str, object]]:
    """Maximal runs of ``pattern`` on the 16-byte grid inside ``chunk``."""
    runs: list[dict[str, object]] = []
    total = 0
    i = 0
    limit = len(chunk) - 15
    while i < limit:
        if chunk[i : i + 16] == pattern:
            start = i
            while i < limit and chunk[i : i + 16] == pattern:
                i += 16
            blocks = (i - start) // 16
            total += blocks
            runs.append({"offset": hexs(base + start), "blocks": blocks, "end": hexs(base + i)})
        else:
            i += 16
    return runs if not runs else runs


def analyze_block_structure(data: bytes, defs: Sequence[SegmentDef]) -> dict[str, object]:
    by_name = {d.name: d for d in defs}
    owners: dict[bytes, set[str]] = defaultdict(set)
    locations: dict[bytes, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    per_region: dict[str, object] = {}
    pa_total = 0
    pb_total = 0

    for name in BLOCK_STRUCTURED:
        d = by_name[name]
        length = 0x400 if name == "pre-header" else d.length
        chunk = data[d.offset : d.offset + length]
        rep, mx = repeated_16b(chunk)
        pa_runs = pattern_runs(chunk, d.offset, PATTERN_A)
        pb_runs = pattern_runs(chunk, d.offset, PATTERN_B)
        pa_count = sum(int(r["blocks"]) for r in pa_runs)
        pb_count = sum(int(r["blocks"]) for r in pb_runs)
        pa_total += pa_count
        pb_total += pb_count
        for i in range(0, len(chunk) - 15, 16):
            blk = chunk[i : i + 16]
            if blk in (b"\x00" * 16, b"\xFF" * 16):
                continue
            owners[blk].add(name)
            if len(locations[blk][name]) < 8:
                locations[blk][name].append(d.offset + i)
        per_region[name] = {
            "span": {"offset": hexs(d.offset), "length": hexs(length), "end": hexs(d.offset + length)},
            "repeated_distinct_16b": rep,
            "max_count_16b": mx,
            "pattern_a_count": pa_count,
            "pattern_a_runs": sorted(pa_runs, key=lambda r: (-int(r["blocks"]), str(r["offset"])))[:8],
            "pattern_b_count": pb_count,
            "pattern_b_first_last": (
                [pb_runs[0]["offset"], pb_runs[-1]["end"]] if pb_runs else None
            ),
            "half_block_test": half_block_partners(chunk),
        }

    shared = []
    for blk, regs in owners.items():
        if len(regs) < 2:
            continue
        shared.append(
            {
                "block": blk.hex(),
                "regions": sorted(regs),
                "is_pattern_a": blk == PATTERN_A,
                "sample_offsets": {
                    r: [hexs(o) for o in locations[blk][r]] for r in sorted(regs)
                },
            }
        )
    shared.sort(key=lambda row: (-len(row["regions"]), not row["is_pattern_a"], str(row["block"])))
    non_a = [row for row in shared if not row["is_pattern_a"]]

    # Non-repeating classes + PATTERN_B global scope across all carved segments.
    nonrepeating: dict[str, object] = {}
    pb_elsewhere: list[str] = []
    for d in defs:
        if d.name in BLOCK_STRUCTURED:
            continue
        chunk = data[d.offset : d.end]
        if d.name in ("head-block-1", *COMPRESSED_RATIO):
            rep, mx = repeated_16b(chunk[8:] if d.name == "head-block-1" else chunk)
            nonrepeating[d.name] = {
                "span": {"offset": hexs(d.offset), "length": hexs(d.length)},
                "repeated_distinct_16b": rep,
                "max_count_16b": mx,
                "length_mod_16": d.length % 16,
            }
        if PATTERN_B in chunk:
            pb_elsewhere.append(d.name)

    # Payload-1 head-block internal repetition map (first 3 blocks).
    p1 = by_name["payload-1"]
    p1_chunk = data[p1.offset : p1.end]
    p1_heads: list[dict[str, object]] = []
    for idx in range(3):
        blk = p1_chunk[idx * 16 : (idx + 1) * 16]
        offs = [i for i in range(0, len(p1_chunk) - 15, 16) if p1_chunk[i : i + 16] == blk]
        p1_heads.append(
            {
                "block_index": idx,
                "block": blk.hex(),
                "count": len(offs),
                "offsets_rel": [hexs(o) for o in offs[:12]],
            }
        )

    pre = by_name["pre-header"]
    pre_chunk = data[pre.offset : pre.end]
    pre_pa_runs = pattern_runs(pre_chunk[:0x400], pre.offset, PATTERN_A)
    tail = pre_chunk[0x400:]
    pre_detail = {
        "declared_unpacked": hexs(pre.unpacked or 0),
        "stored_length": hexs(pre.length),
        "block_part_length": "0x0000400",
        "leading_blocks": [pre_chunk[i : i + 16].hex() for i in (0, 16, 32)],
        "pattern_a_runs": pre_pa_runs,
        "tail_offset": hexs(pre.offset + 0x400),
        "tail_length": hexs(len(tail)),
        "tail_prefix_hex": tail[:8].hex(),
        "tail_body_length": hexs(max(0, len(tail) - 8)),
        "tail_body_entropy": round(entropy(tail[8:]), 4) if len(tail) > 8 else 0.0,
        "tail_body_repeated_16b": repeated_16b(tail[8:])[0] if len(tail) >= 24 else 0,
    }

    # Random-collision scale: N blocks across the 4 regions (~6.8k blocks)
    # vs 2^128 possible values -> ~N^2 / 2^129 (~1e-31).
    total_blocks = sum(
        ((0x400 if n == "pre-header" else by_name[n].length) // 16) for n in BLOCK_STRUCTURED
    )
    collision_scale = (total_blocks * (total_blocks - 1)) / (2.0 * (1 << 128))

    return {
        "structured_regions": per_region,
        "nonrepeating_regions": nonrepeating,
        "shared_blocks_total": len(shared),
        "shared_blocks_non_pattern_a": len(non_a),
        "random_collision_estimate": f"{collision_scale:.2e}",
        "shared_blocks": shared,
        "pattern_a_total": pa_total,
        "pattern_b_total_in_structured": pb_total,
        "pattern_b_elsewhere": pb_elsewhere,
        "payload_1_head_repeats": p1_heads,
        "pre_header_detail": pre_detail,
        "interpretation": (
            "same deterministic 16-byte block transform and key/schedule across "
            "head-block-2, config-area, payload-1 and pre-header[0:0x400] (confirmed sharing; "
            "cipher family consistent with AES-class 128-bit ECB, exact cipher/key unresolved)"
        ),
    }


def xorshift32(x: int) -> int:
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x & 0xFFFFFFFF


def _affine_byte_params(k: Sequence[int]) -> tuple[int, int] | None:
    """Solve ``k[i+1] = a*k[i] + c (mod 256)`` when ``k[1]-k[0]`` is invertible."""
    diff = (k[1] - k[0]) & 0xFF
    if diff % 2 == 0:
        return None
    a = (((k[2] - k[1]) & 0xFF) * pow(diff, -1, 256)) & 0xFF
    c = (k[1] - a * k[0]) & 0xFF
    return a, c


def probe_known_lzma_keystream(chunk: bytes, unpacked: int) -> dict[str, object]:
    """Overdetermined known-plaintext tests against a 13-byte LZMA-Alone header.

    Stock SDK payloads use ``5d <u32le dict> <u64le unpacked>`` (dictionary
    1/2/4/8/16/32 MiB; unknown-size ``FF*8`` and zero-size ``00*8`` variants are
    also tried). Because stored lengths of the compressed-ratio payloads are
    8 mod 16, both stream offset 0 and an 8-byte prefix (header at +8) are
    tested. Each PRNG model is solved from its minimal equations and then
    required to predict the remaining known keystream bytes; a match is only
    reported when every equation holds.
    """
    tested = 0
    evaluations = 0
    hits: list[dict[str, object]] = []
    if len(chunk) < 24:
        return {"tested": 0, "model_evaluations": 0, "hits": [], "note": "chunk too short"}
    common_lfgs = (
        (1103515245, 12345),
        (214013, 2531011),
        (1664525, 1013904223),
        (22695477, 1),
        (134775813, 1),
        (16807, 0),
    )
    mod = 1 << 32
    for shift in (0, 8):
        for dict_size in (0x100000, 0x400000, 0x800000, 0x1000000, 0x2000000, 0x200000):
            for usize in (unpacked.to_bytes(8, "little"), b"\xFF" * 8, b"\x00" * 8):
                hdr = b"\x5d" + dict_size.to_bytes(4, "little") + usize
                window = chunk[shift : shift + 13]
                ks = bytes(window[i] ^ hdr[i] for i in range(13))
                tested += 1
                evaluations += 1
                if window == hdr:
                    hits.append({"model": "direct-lzma", "shift": shift, "dict": hexs(dict_size)})
                evaluations += 1
                params = _affine_byte_params(ks)
                if params is not None:
                    a, c = params
                    if all(((a * ks[i - 1] + c) & 0xFF) == ks[i] for i in range(1, 13)):
                        hits.append({"model": "byte-affine-lcg", "shift": shift, "a": a, "c": c})
                for order in ("little", "big"):
                    k0 = int.from_bytes(ks[0:4], order)
                    k1 = int.from_bytes(ks[4:8], order)
                    k2 = int.from_bytes(ks[8:12], order)
                    d0 = (k1 - k0) % mod
                    check13 = (lambda v: v & 0xFF) if order == "little" else (lambda v: v >> 24)
                    evaluations += 1
                    if d0 & 1:
                        a32 = (((k2 - k1) % mod) * pow(d0, -1, mod)) % mod
                        c32 = (k1 - a32 * k0) % mod
                        if check13((a32 * k2 + c32) % mod) == ks[12]:
                            hits.append(
                                {
                                    "model": "u32-lcg",
                                    "shift": shift,
                                    "endian": order,
                                    "a": f"0x{a32:08X}",
                                    "c": f"0x{c32:08X}",
                                }
                            )
                    for a32, c32 in common_lfgs:
                        evaluations += 1
                        if (a32 * k0 + c32) % mod == k1 and (a32 * k1 + c32) % mod == k2:
                            hits.append(
                                {
                                    "model": "known-u32-lcg",
                                    "shift": shift,
                                    "endian": order,
                                    "a": a32,
                                    "c": c32,
                                }
                            )
                    evaluations += 1
                    if xorshift32(k0) == k1 and xorshift32(k1) == k2:
                        hits.append({"model": "xorshift32-13-17-5", "shift": shift, "endian": order})
    return {
        "tested": tested,
        "model_evaluations": evaluations,
        "shifts": [0, 8],
        "models": [
            "direct LZMA-Alone header",
            "byte-affine LCG mod 256 (solved from 3 bytes, verified over 12)",
            "u32 LCG mod 2^32 LE/BE (solved from 3 words, verified on byte 13)",
            "6 standard u32 LCG constants (verified over 3 words)",
            "xorshift32(13,17,5) LE/BE (verified over 3 words)",
        ],
        "hits": hits,
    }


def probe_feedback(data: bytes, defs: Sequence[SegmentDef]) -> list[dict[str, object]]:
    """Lag-XOR / lag-subtract entropy & header probes on high-entropy payloads."""
    rows: list[dict[str, object]] = []
    by_name = {d.name: d for d in defs}
    for name in COMPRESSED_RATIO:
        d = by_name[name]
        chunk = data[d.offset : d.end]
        sample = chunk[:FEEDBACK_SAMPLE]
        base_ent = entropy(sample)
        lag_rows: list[dict[str, object]] = []
        anomalies: list[str] = []
        for lag in FEEDBACK_LAGS:
            xb = bytes(sample[i] ^ sample[i - lag] for i in range(lag, len(sample)))
            sb = bytes((sample[i] - sample[i - lag]) & 0xFF for i in range(lag, len(sample)))
            ex, es = entropy(xb), entropy(sb)
            if ex < 7.90 or es < 7.90:
                anomalies.append(f"lag={lag}: xor={ex:.4f} sub={es:.4f}")
            lag_rows.append(
                {
                    "lag": lag,
                    "xor_entropy": round(ex, 4),
                    "sub_entropy": round(es, 4),
                    "head_lzma_prop_at_lag": any(
                        xb[j] == 0x5D and xb[j + 1 : j + 5] in (
                            (0x800000).to_bytes(4, "little"),
                            (0x1000000).to_bytes(4, "little"),
                        )
                        for j in range(0, min(32, len(xb) - 5))
                    ),
                }
            )
        kp = probe_known_lzma_keystream(chunk, d.unpacked or 0)
        rows.append(
            {
                "segment": name,
                "sample_length": hexs(len(sample)),
                "base_entropy": round(base_ent, 4),
                "lags": lag_rows,
                "feedback_anomalies": anomalies,
                "known_plaintext_keystream": kp,
                "accepted": bool(anomalies or kp["hits"]),
            }
        )
    return rows


# --------------------------------------------------------------------------- #
# Offline campaign record (transparent about what verify does / does not run)
# --------------------------------------------------------------------------- #


def offline_campaign_record() -> dict[str, object]:
    """Evidence from third-party/C scratch tools (not needed by stdlib verify)."""
    return {
        "scope": (
            "reconnaissance performed in git-ignored work/; committed verify re-checks all "
            "positive contracts and stdlib probes without network or third-party packages"
        ),
        "tools": {
            "pycryptodome": "4.7.0 (work/venv only)",
            "capstone": "5.0.7 (work/venv only)",
            "c_scanners": "work/crcmulti (19 CRC polys x reflected/direct x init/xorout x output variants), work/mpeg2.so, work/hashbattery",
        },
        "results": [
            {
                "probe": "AES-128-ECB known-block key hunt",
                "detail": (
                    "28,096 candidate keys (constants, inc/dec sequences, SDK/model/token "
                    "zero-pad/repeat/MD5/SHA-1/SHA-256 derivations, plaintext header windows, "
                    "repeated dwords, opaque head/pre-header windows) x 7 byte-lane conventions "
                    "(id, rev, sw16, sw32, bitrev, sw32+bitrev, rev+bitrev) against "
                    "E_k(0^16)==PATTERN_A / E_k(FF^16)==PATTERN_A / PATTERN_B, plus 450 base keys"
                ),
                "outcome": "0 hits (negative; does not rule out AES with an external/OTP/ROM key)",
            },
            {
                "probe": "per-entry +0x00 / sub-entry +0x08 digest hunt",
                "detail": (
                    "4 ground-truth stock Echolink vectors (stored AND exact LZMA-unpacked bytes) "
                    "+ 5 Troy stored vectors; 19 32-bit CRC polynomials x refin/refout x "
                    "init {0,FFFFFFFF,len,unpacked} x xorout {0,FFFFFFFF} x LE/BE/bswap, sums/XOR/"
                    "Adler, MD5/SHA-1/SHA-256/SHA-512 windows and 4-byte folds, 00/FF pads "
                    "(4..0x10000), entry/metadata prefixes, record/subentry/[0,end)/[off,sphe) "
                    "spans, word-reversed & u32-XOR CRCs, FNV-1/1a, DJB2 add/xor, SDBM, Jenkins "
                    "OAAT, ELF, BKDR31/131, RS, Fletcher-16/32, rotate-add/xor, Murmur3"
                ),
                "outcome": "0 validated per-entry hits; only SPHE15 region/table and LOADER multi-structure spans matched (all CRC-32/MPEG-2)",
            },
            {
                "probe": "public tooling / key search",
                "detail": (
                    "GitHub code/repository search + web search for SPHE15 / !BCV / STB_Develop_Tool / "
                    "GetModuleTypeFrHeader / ZEROBOOT / Sunplus AES keys; linux-sunplus-15xx, "
                    "sunplus-channel-studio, TrID SPHE15xx definition (6 plaintext-ZEROBOOT samples)"
                ),
                "outcome": "no public Troy decryptor, packer key or Sunplus AES default key found",
            },
        ],
        "sdk_disassembly": SDK_CODE_CORROBORATION,
    }


# --------------------------------------------------------------------------- #
# Reference comparison (v1.2.9 when supplied, or any SPHE15 SDK image)
# --------------------------------------------------------------------------- #


REFERENCE_KINDS = ("unclassified", "same-board", "cross-vendor-sdk")


def compare_with_reference(
    primary_data: bytes,
    primary_defs: Sequence[SegmentDef],
    primary_payloads: Sequence[PayloadEntry],
    primary_integrity: ContainerIntegrity,
    ref_data: bytes,
    ref_label: str,
    kind: str = "unclassified",
    keep_outputs: bool = False,
) -> dict[str, object]:
    """Byte/block/descriptor diff and independent container verification."""
    if kind not in REFERENCE_KINDS:
        raise ValueError(f"unknown reference kind {kind!r}; choose from {REFERENCE_KINDS}")
    ref_sha = hashlib.sha256(ref_data).hexdigest()
    ref_records = find_descriptors(ref_data)
    ref_sub: dict[int, list[SubEntry]] = {}
    for rec in ref_records:
        ents, _, _ = parse_subentries(ref_data, rec.offset, rec.data_offset - rec.offset)
        ref_sub[rec.offset] = ents
    ref_defs = build_segment_defs(ref_data, ref_records, ref_sub) if ref_records else []
    ref_integrity = analyze_container_integrity(ref_data, ref_records)
    ref_payloads = declared_payloads(ref_data, ref_records, ref_sub, ref_defs)

    # Stock LZMA-Alone oracle on reference payloads (one at a time; do not
    # retain decompressed buffers unless requested by an explicit writer).
    ref_lzma: list[dict[str, object]] = []
    decoded_outputs: list[DecodeAttempt] = []
    # Positional segment names (payload-1/2/3, ...) belong to the primary's
    # geometry; reuse one for a reference payload only when off/len/LMA match,
    # otherwise label by structural source (header@... / subN@...) so a
    # cross-vendor module is never mislabelled as a Troy segment.
    primary_geom = {(p.file_off, p.file_len, p.load_addr) for p in primary_payloads if p.name}
    for p in ref_payloads:
        if p.file_off == ref_integrity.sphe_offset:
            continue
        label = p.name if (p.file_off, p.file_len, p.load_addr) in primary_geom else None
        label = label or p.source
        p_dict = {**p.as_dict(), "name": label}
        chunk = ref_data[p.file_off : p.file_off + p.file_len]
        looks_lzma = (
            len(chunk) >= 14
            and chunk[0] < 9 * 5 * 5
            and _plausible_lzma_dict(int.from_bytes(chunk[1:5], "little"))
        )
        if p.file_len >= p.unpacked and not looks_lzma:
            # Raw-ratio payloads without an LZMA header are raw-copy modules.
            ref_lzma.append(
                {
                    **p_dict,
                    "accepted": False,
                    "reason": (
                        "stored length == unpacked length and no LZMA-Alone header (raw-copy module); "
                        "per-entry digest still unresolved"
                        if p.file_len == p.unpacked
                        else "stored length >= unpacked length without an LZMA-Alone header"
                    ),
                    "output_sha256": hashlib.sha256(chunk).hexdigest() if p.file_len == p.unpacked else None,
                }
            )
            continue
        # Some stock headers mirror stored length into field1c even when the
        # payload is LZMA-Alone; in that case EOS + exact stream consumption is
        # the oracle and the header-size equality caveat is stated explicitly.
        size_oracle = p.unpacked if p.unpacked > p.file_len else None
        att = try_lzma_alone(
            label,
            p.file_off,
            chunk,
            size_oracle,
            keep_output=keep_outputs,
        )
        if att.accepted and size_oracle is None:
            att.reason += (
                f" (descriptor field1c mirrors stored length {hexs(p.unpacked)}; validated by "
                "LZMA-Alone EOS + consumed stream length, not by an independent unpacked-size field)"
            )
        ref_lzma.append({**p_dict, **att.as_dict()})
        if att.accepted and keep_outputs:
            decoded_outputs.append(att)

    # SPHE15 field-by-field comparison.
    sphe_cmp: list[dict[str, object]] = []
    if primary_integrity.sphe_offset >= 0 and ref_integrity.sphe_offset >= 0:
        ps, rs = primary_integrity.sphe_offset, ref_integrity.sphe_offset
        for rel, width, label in (
            (0x00, 6, "magic"),
            (0x04, 4, "attribute_word_04"),
            (0x08, 4, "region_crc_08"),
            (0x0C, 4, "region_length_0C"),
            (0x10, 12, "build_stamp_10"),
            (0xFC, 4, "table_crc_FC"),
        ):
            a = primary_data[ps + rel : ps + rel + width]
            b = ref_data[rs + rel : rs + rel + width]
            sphe_cmp.append(
                {
                    "field": label,
                    "rel_offset": hexs(rel),
                    "primary": a.hex(),
                    "reference": b.hex(),
                    "identical": a == b,
                }
            )
        sphe_cmp.append(
            {
                "field": "upgrade_string_block",
                "rel_offset": hexs(SPHE_STRINGS_OFFSET),
                "primary": (
                    primary_integrity.sphe_strings.strings if primary_integrity.sphe_strings else None
                ),
                "reference": ref_integrity.sphe_strings.strings if ref_integrity.sphe_strings else None,
                "identical": bool(
                    primary_integrity.sphe_strings
                    and ref_integrity.sphe_strings
                    and primary_data[
                        primary_integrity.sphe_strings.start : primary_integrity.sphe_strings.end
                    ]
                    == ref_data[ref_integrity.sphe_strings.start : ref_integrity.sphe_strings.end]
                ),
            }
        )

    # Aligned 16-byte block diff across the common prefix of the file.
    common = min(len(primary_data), len(ref_data)) & ~15
    identical = changed = pad_in_either = 0
    for off in range(0, common, 16):
        a = primary_data[off : off + 16]
        b = ref_data[off : off + 16]
        if a == b:
            if a in (b"\x00" * 16, b"\xFF" * 16):
                pad_in_either += 1
            else:
                identical += 1
        elif a in (b"\x00" * 16, b"\xFF" * 16) or b in (b"\x00" * 16, b"\xFF" * 16):
            pad_in_either += 1
        else:
            changed += 1

    # Cross-image shared non-pad 16B blocks inside the structured regions.
    prim_blocks: dict[bytes, list[int]] = defaultdict(list)
    p_by = {d.name: d for d in primary_defs}
    for name in BLOCK_STRUCTURED:
        if name not in p_by:
            continue
        d = p_by[name]
        ln = min(0x400 if name == "pre-header" else d.length, max(0, len(primary_data) - d.offset))
        for i in range(0, ln - 15, 16):
            blk = primary_data[d.offset + i : d.offset + i + 16]
            if blk not in (b"\x00" * 16, b"\xFF" * 16) and len(prim_blocks[blk]) < 4:
                prim_blocks[blk].append(d.offset + i)
    ref_blocks: dict[bytes, list[int]] = defaultdict(list)
    r_by = {d.name: d for d in ref_defs}
    for name in BLOCK_STRUCTURED:
        if name not in r_by:
            continue
        d = r_by[name]
        if d.offset >= len(ref_data):
            continue
        ln = min(0x400 if name == "pre-header" else d.length, len(ref_data) - d.offset)
        for i in range(0, ln - 15, 16):
            blk = ref_data[d.offset + i : d.offset + i + 16]
            if blk not in (b"\x00" * 16, b"\xFF" * 16) and len(ref_blocks[blk]) < 4:
                ref_blocks[blk].append(d.offset + i)
    cross = sorted(set(prim_blocks) & set(ref_blocks))

    return {
        "kind": kind,
        "label": ref_label,
        "size": len(ref_data),
        "size_hex": hexs(len(ref_data)),
        "sha256": ref_sha,
        "md5": hashlib.md5(ref_data).hexdigest(),
        "identical_to_primary": ref_data == primary_data,
        "boot_head": {
            "primary_0_16": primary_data[:16].hex(),
            "reference_0_16": ref_data[:16].hex(),
            "reference_zeroboot_offset": (
                hexs(ref_data.find(b"ZEROBOOT")) if ref_data.find(b"ZEROBOOT") >= 0 else None
            ),
        },
        "reference_integrity": [c.as_dict() for c in ref_integrity.checks],
        "reference_sphe_strings": ref_integrity.sphe_strings.as_dict() if ref_integrity.sphe_strings else None,
        "sphe_field_comparison": sphe_cmp,
        "reference_descriptors": [
            {
                "record": hexs(r.offset),
                "payload": hexs(r.data_offset),
                "length": hexs(r.data_length),
                "lma": f"0x{r.field18:08X}",
                "unpacked": hexs(r.field1c),
                "subentries": len(ref_sub.get(r.offset, [])),
            }
            for r in ref_records
        ],
        "reference_payload_oracles": ref_lzma,
        "reference_lzma_accepted": sum(1 for r in ref_lzma if r.get("accepted")),
        "aligned_16b_diff": {
            "common_bytes_compared": hexs(common),
            "identical_nonpad_blocks": identical,
            "changed_nonpad_blocks": changed,
            "pad_involved_blocks": pad_in_either,
            "tail_size_delta": len(ref_data) - len(primary_data),
        },
        "structured_cross_image_shared_blocks": {
            "count": len(cross),
            "non_pattern_a_count": sum(1 for b in cross if b != PATTERN_A),
            "examples": [
                {
                    "block": b.hex(),
                    "primary_offsets": [hexs(o) for o in prim_blocks[b]],
                    "reference_offsets": [hexs(o) for o in ref_blocks[b]],
                }
                for b in cross[:16]
            ],
            "meaning": (
                "same-board sample: shared non-pad blocks at common/shifted offsets test "
                "whether unchanged plaintext blocks encrypt identically under the same key"
                if kind == "same-board"
                else "cross-vendor/unclassified sample: format contrast, NOT evidence of Troy's key"
            ),
        },
        "_decoded_outputs": decoded_outputs,
    }


# --------------------------------------------------------------------------- #
# PHASE 04 analysis
# --------------------------------------------------------------------------- #


class TransformAnalysis:
    """Full stdlib PHASE 04 analysis of the baselined image."""

    def __init__(self, data: bytes, path: str, sha256: str) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.records: list[DescriptorRecord] = []
        self.sub_map: dict[int, list[SubEntry]] = {}
        self.defs: list[SegmentDef] = []
        self.integrity: ContainerIntegrity | None = None
        self.payloads: list[PayloadEntry] = []
        self.digest_probes: list[dict[str, object]] = []
        self.lzma_attempts: list[DecodeAttempt] = []
        self.blocks: dict[str, object] = {}
        self.feedback_probes: list[dict[str, object]] = []
        self.regions: list[dict[str, object]] = []
        self.blockers: list[dict[str, object]] = []
        self.evidence: list[dict[str, object]] = []
        self.reference: dict[str, object] = {"status": "not-supplied", "target": V129_REFERENCE}

    def analyze(self, reference: dict[str, object] | None = None) -> "TransformAnalysis":
        self.records = find_descriptors(self.data)
        for rec in self.records:
            ents, _, _ = parse_subentries(self.data, rec.offset, rec.data_offset - rec.offset)
            self.sub_map[rec.offset] = ents
        self.defs = build_segment_defs(self.data, self.records, self.sub_map)
        self.integrity = analyze_container_integrity(self.data, self.records)
        self.payloads = declared_payloads(self.data, self.records, self.sub_map, self.defs)
        self.digest_probes = probe_entry_digests(self.data, self.payloads)
        self.lzma_attempts = [
            try_lzma_alone(
                p.name or p.source,
                p.file_off,
                self.data[p.file_off : p.file_off + p.file_len],
                p.unpacked,
                keep_output=False,
            )
            for p in self.payloads
            if p.file_off != self.integrity.sphe_offset
        ]
        self.blocks = analyze_block_structure(self.data, self.defs)
        self.feedback_probes = probe_feedback(self.data, self.defs)
        if reference is not None:
            self.reference = reference
        self._classify_regions()
        self._evidence()
        return self

    # -- per-region verdicts and blockers ---------------------------------- #

    def _classify_regions(self) -> None:
        assert self.integrity is not None
        integ = self.integrity
        by_name = {p.name: p for p in self.payloads if p.name}
        att_by = {a.name: a for a in self.lzma_attempts}
        fb_by = {str(r["segment"]): r for r in self.feedback_probes}
        structured = self.blocks["structured_regions"]  # type: ignore[assignment]
        nonrep = self.blocks["nonrepeating_regions"]  # type: ignore[assignment]

        regions: list[dict[str, object]] = []
        blockers: list[dict[str, object]] = []

        def add_blocker(
            region: str,
            span: str,
            category: str,
            observed: str,
            requirement: str,
            oracle: str,
            confidence: str = "unresolved",
        ) -> None:
            blockers.append(
                {
                    "region": region,
                    "span": span,
                    "category": category,
                    "observed": observed,
                    "remaining_requirement": requirement,
                    "acceptance_oracle": oracle,
                    "confidence": confidence,
                    "decoded": False,
                }
            )

        for d in self.defs:
            chunk = self.data[d.offset : d.end]
            sha = hashlib.sha256(chunk).hexdigest()
            base: dict[str, object] = {
                "segment": d.name,
                "offset": hexs(d.offset),
                "length": hexs(d.length),
                "end": hexs(d.end),
                "kind": d.kind,
                "input_sha256": sha,
                "input_md5": hashlib.md5(chunk).hexdigest(),
                "load_addr": f"0x{d.load_addr:08X}" if d.load_addr is not None else None,
                "declared_unpacked": hexs(d.unpacked) if d.unpacked is not None else None,
            }
            p = by_name.get(d.name)
            att = att_by.get(d.name)

            if d.name in BLOCK_STRUCTURED:
                info = structured[d.name]  # type: ignore[index]
                pre_note = ""
                if d.name == "pre-header":
                    det = self.blocks["pre_header_detail"]  # type: ignore[index]
                    pre_note = (
                        f"; [+0x30,+0x400) = 61 PATTERN_A blocks ending at declared unpacked "
                        f"{det['declared_unpacked']}; extra stored tail {det['tail_offset']}+{det['tail_length']} "
                        f"(8x00 + {det['tail_body_length']} non-repeating bytes) analysed separately"
                    )
                base.update(
                    {
                        "classification": "block-structured-16b-deterministic",
                        "layers": ["shared 16B block transform (ECB-like)", "container CRC coverage varies (see integrity)"],
                        "compression": "not standard-framed; stored/unpacked ratio 1.000"
                        if d.name != "pre-header"
                        else "stored 0x508 vs unpacked 0x400: extra 0x108 tail outside block part",
                        "xor_or_swap": "ruled out for single-byte XOR / swap16 / swap32 / PATTERN repeating-XOR (PHASE 03)",
                        "block_evidence": {
                            "repeated_distinct_16b": info["repeated_distinct_16b"],  # type: ignore[index]
                            "pattern_a_count": info["pattern_a_count"],  # type: ignore[index]
                            "half_block_test": info["half_block_test"],  # type: ignore[index]
                        },
                        "decode_status": "blocked",
                        "decoded_output": None,
                        "confidence": "confirmed (shared block transform) / unresolved (cipher & key)",
                        "note": (
                            "deterministic 16-byte permutation shared across all four structured regions" + pre_note
                        ),
                    }
                )
                add_blocker(
                    region=d.name + ("[0:0x400]" if d.name == "pre-header" else ""),
                    span=f"{hexs(d.offset)}+{hexs(0x400 if d.name == 'pre-header' else d.length)}",
                    category="missing block-cipher key / mode contract",
                    observed=(
                        f"{info['repeated_distinct_16b']} distinct repeated 16B blocks; "  # type: ignore[index]
                        f"{self.blocks['shared_blocks_non_pattern_a']} non-PATTERN_A blocks shared across regions; "
                        "28,096 candidate keys x 7 byte-lane conventions + stdlib keyless probes negative"
                    ),
                    requirement=(
                        "the 128-bit block key and exact mode/lane convention (from official pack/updater "
                        "tool, ROM/OTP/SoC SunplusIT_AES_IP path, or recovery loader), OR a same-board "
                        "v1.2.9 image (--reference) for differential block analysis; per-entry digest "
                        "algorithm needed as an independent decode oracle"
                    ),
                    oracle=(
                        "decrypt -> PATTERN_A run becomes 00*16 blocks (including all 61 blocks at "
                        "pre-header+0x30..+0x400) AND structured header/code/table invariants plus "
                        "resolved per-entry digest match"
                    ),
                )
                if d.name == "pre-header":
                    add_blocker(
                        region="pre-header-tail",
                        span=f"{hexs(d.offset + 0x400)}+{hexs(d.length - 0x400)}",
                        category="undescribed non-block tail",
                        observed="8 zero bytes then 0x100 high-entropy bytes with no repeated 16B block; stored past declared unpacked 0x400",
                        requirement="matching v1.2.9 pre-header or pack/updater tool showing whether this is IV/tag/key-slot material or an appended record",
                        oracle="matching format contract in official tooling or cross-version diff + integrity coverage",
                    )
            elif d.name in COMPRESSED_RATIO:
                fb = fb_by[d.name]
                kp = fb["known_plaintext_keystream"]  # type: ignore[index]
                base.update(
                    {
                        "classification": "nonrepeating-high-entropy-compressed-ratio",
                        "layers": [
                            "stored/unpacked ratio < 1 (compression-like size declaration)",
                            "no 16B block repeats (chained cipher, stream cipher, or compressed+wrapped)",
                            "covered by container CRC over stored bytes",
                        ],
                        "compression": att.reason if att else "not probed",
                        "xor_or_swap": "no single-byte XOR / swap / feedback lag-XOR or lag-sub gain",
                        "keyless_probes": {
                            "known_lzma_keystream_tests": kp["tested"],
                            "known_lzma_keystream_hits": len(kp["hits"]),
                            "feedback_anomalies": len(fb["feedback_anomalies"]),
                        },
                        "decode_status": "blocked",
                        "decoded_output": None,
                        "confidence": "confirmed (negatives) / unresolved (cipher/codec stack)",
                        "note": (
                            "stock SDK equivalents at this ratio are LZMA-Alone; here raw LZMA-Alone, "
                            "shifted headers, affine/LCG/xorshift keystreams and lag unwrapping all fail"
                        ),
                    }
                )
                add_blocker(
                    region=d.name,
                    span=f"{hexs(d.offset)}+{hexs(d.length)}",
                    category="missing outer cipher/stream key + inner codec contract",
                    observed=(
                        f"stored {hexs(d.length)} vs unpacked {hexs(d.unpacked or 0)} "
                        f"(len%16={d.length % 16}); {nonrep[d.name]['repeated_distinct_16b']} repeated 16B blocks; "  # type: ignore[index]
                        f"LZMA-Alone rejected; {kp['tested']} known-header keystream cases -> 0 hits"
                    ),
                    requirement=(
                        "official pack/updater or recovery/ROM decrypt-decompress pipeline (key, IV/CTR/"
                        "CBC or stream seed, 8-byte length residue convention, inner LZMA parameters); "
                        "same-board v1.2.9 for diff; per-entry digest algorithm to validate unpacked bytes"
                    ),
                    oracle=(
                        "after outer unwrap: LZMA-Alone EOS + exact output length == declared unpacked "
                        f"({hexs(d.unpacked or 0)}) AND matching per-entry digest once identified"
                    ),
                )
            elif d.name == "head-block-1":
                body = chunk[8:]
                rep, _ = repeated_16b(body)
                base.update(
                    {
                        "classification": "nonrepeating-boot-area-head",
                        "layers": ["8 leading zero bytes + 49x16B non-repeating body", "!BCV whole-image CRC only"],
                        "compression": "no standard framing (PHASE 03)",
                        "xor_or_swap": "no single-byte XOR / swap gain",
                        "block_evidence": {"body_repeated_16b": rep, "body_blocks": len(body) // 16},
                        "decode_status": "blocked",
                        "decoded_output": None,
                        "confidence": "confirmed (layout/negatives) / unresolved (content)",
                        "note": (
                            "TrID's SPHE15xx definition (6 samples) matches a plaintext MIPS-LE boot stub "
                            "at 0x0 starting b5 6f 00 24 19 08 1a 3c with ZEROBOOT V1.0 strings; Echolink "
                            "starts at 0x0 with that same plaintext opcode prefix; Troy's 0x0 does not"
                        ),
                    }
                )
                add_blocker(
                    region=d.name,
                    span=f"{hexs(d.offset)}+{hexs(d.length)}",
                    category="transformed boot block vs plaintext stock ZEROBOOT",
                    observed="00*8 + 0x310 high-entropy bytes; 0 repeated 16B blocks; no ZEROBOOT V1.0 / 'COPY FW TO RAM' strings",
                    requirement="recovery/boot ROM or matching plaintext/encrypted boot pair (v1.2.9 or SPI boot dump) to test whole-block chaining vs ROM-time transform",
                    oracle="MIPS32-LE ZEROBOOT boot flow + SPHE15 register initialisation and valid vectors after inverse transform",
                )
            else:
                # Plaintext container structures & SPHE header area.
                if d.name == "loader-record":
                    ok = integ.verified("loader-record-crc")
                    val = "LOADER\\n tag + unaligned CRC-32/MPEG-2 at +0x0E and span length at +0x12"
                elif d.name == "sphe-header-area":
                    ok = integ.verified("sphe15-table-crc") and integ.verified("sphe15-region-crc")
                    val = "SPHE15 magic + table CRC-32/MPEG-2 (+0xFC) + region CRC (+0x08) + u16 string block (+0x100) + !BCV"
                elif d.name == "container-trailer":
                    ok = integ.verified("bcv-trailer-crc")
                    val = "8x00 + !BCV + big-endian CRC-32/zlib over [0, size-16)"
                elif d.name == "metadata-block-1":
                    ok = bool(integ.copy1_strings and integ.copy1_strings.valid and integ.strings_identical)
                    val = "u16le length == 3-string block length + byte-identical SPHE15 copy + !BCV"
                elif d.kind == "structure" and d.name.startswith("descriptor-record"):
                    rec_cov = next(
                        (c for c in integ.coverage_of_descriptors if c["record"] == hexs(d.offset)), {}
                    )
                    layers = rec_cov.get("integrity_layers", [])
                    ok = bool(layers) and integ.verified("bcv-trailer-crc")
                    val = "descriptor geometry + sub-entry bounds + " + ", ".join(layers)  # type: ignore[arg-type]
                else:
                    ok = False
                    val = "structural bounds only"
                base.update(
                    {
                        "classification": "plaintext-container-structure",
                        "layers": ["none (stored plaintext)", "container CRC as listed in validation"],
                        "compression": "none",
                        "xor_or_swap": "not encoded",
                        "decode_status": "accessible-plaintext",
                        "decoded_output": None,
                        "validation": val,
                        "confidence": "confirmed" if ok else "probable",
                        "note": "already readable bytes; not machine code and not claimed decoded",
                    }
                )
                if not ok:
                    add_blocker(
                        region=d.name,
                        span=f"{hexs(d.offset)}+{hexs(d.length)}",
                        category="plaintext structure with partial integrity coverage",
                        observed=val,
                        requirement="per-entry digest algorithm or additional container field contract",
                        oracle="independent field/CRC match",
                        confidence="probable",
                    )
            if p is not None and d.name not in COMPRESSED_RATIO and d.name not in BLOCK_STRUCTURED:
                base["declared_payload"] = p.as_dict()
            regions.append(base)

        # Per-entry digest blocker (applies to all 7 declared payloads).
        add_blocker(
            region="descriptor +0x00 / sub-entry +0x08 (5 non-zero + 2 zero declared; 2 non-zero empty slots)",
            span="records 0x10000 / 0x26400 / 0x80000 (+0x20 tables)",
            category="unresolved per-entry digest algorithm",
            observed=(
                "stdlib MPEG-2/BZIP2/zlib/JAMCRC/Adler/sum32/neg-sum32/XOR32 over stored bytes: 0/7 declared "
                "fields match (5 non-zero digests; pre-header & SPHE sub-entries store 0x00000000); "
                "offline 19-poly CRC + pad/prefix/span + stored&unpacked stock vectors + MD5/SHA folds + "
                "FNV/DJB2/SDBM/Jenkins/ELF/BKDR/RS/Fletcher/rot/Murmur3: 0 validated matches"
            ),
            requirement=(
                "boot/updater module-verification routine (in recovery loader, official updater/packer, "
                "or SoC hardware CRC/DMA semantics) showing exact span, padding, word/bit order or key"
            ),
            oracle="one algorithm matching independent non-empty entries across >=2 images (or stored+unpacked pairs) with no trivial self-word inclusion",
        )
        add_blocker(
            region="same-board v1.2.9 differential sample",
            span="external reference (not in repository)",
            category="absent matching sample",
            observed=str(V129_REFERENCE["acquisition_blocker"]),
            requirement=str(V129_REFERENCE["unblock_command"]),
            oracle="reference SHA-256 recorded; SPHE15/LOADER/!BCV integrity checked; aligned & shifted shared-block diff produced",
        )
        add_blocker(
            region="raw LZ4-block / zstd-block / custom range-coder",
            span="all high-entropy payloads",
            category="stdlib codec coverage boundary",
            observed="framed LZ4/zstd magics are absent (PHASE 03); frameless raw blocks have no self-validating header",
            requirement="either outer decrypt first (sizes/ratios match SDK LZMA modules) or official packer confirming raw LZ4/zstd parameters",
            oracle="exact declared unpacked size + resolved per-entry digest + structural content check",
        )

        # Attach each protected region's exact remaining requirement and decode
        # acceptance oracle directly to its region row so downstream phases can
        # consume regions[] without re-joining the blocker table.
        blocker_by_region = {str(b["region"]): b for b in blockers}
        for row in regions:
            if row["classification"] == "plaintext-container-structure":
                row["blocker_category"] = None
                row["remaining_requirement"] = None
                row["acceptance_oracle"] = None
                continue
            key = "pre-header[0:0x400]" if row["segment"] == "pre-header" else str(row["segment"])
            blk = blocker_by_region.get(key)
            row["blocker_category"] = blk["category"] if blk else None
            row["remaining_requirement"] = blk["remaining_requirement"] if blk else None
            row["acceptance_oracle"] = blk["acceptance_oracle"] if blk else None

        self.regions = regions
        self.blockers = blockers

    # -- verified slices ---------------------------------------------------- #

    def verified_slices(self) -> list[dict[str, object]]:
        """Small container slices whose boundaries are authenticated by CRCs.

        These are *verified metadata extractions* (identity transform), NOT
        decrypted/decompressed payloads. No protected payload is returned here
        because none has passed a decode oracle on this image.
        """
        assert self.integrity is not None
        integ = self.integrity
        out: list[dict[str, object]] = []

        def add(
            name: str,
            start: int,
            length: int,
            parameters: dict[str, object],
            validation: str,
            check_ok: bool,
        ) -> None:
            if not check_ok or length <= 0:
                return
            chunk = self.data[start : start + length]
            out.append(
                {
                    "name": name,
                    "status": "verified-slice",
                    "transform": "slice (identity; no decryption or decompression)",
                    "input_artifact": self.path,
                    "input_sha256": self.sha256,
                    "input_offset": hexs(start),
                    "input_length": hexs(length),
                    "input_slice_sha256": hashlib.sha256(chunk).hexdigest(),
                    "output": f"decoded/verified/{name}.bin",
                    "output_size": length,
                    "output_sha256": hashlib.sha256(chunk).hexdigest(),
                    "output_md5": hashlib.md5(chunk).hexdigest(),
                    "parameters": parameters,
                    "validation": {"passed": True, "method": validation},
                }
            )

        tbl = integ.get("sphe15-table-crc")
        if tbl and tbl.verified:
            add(
                "sphe15-fixed-table",
                tbl.span_start,
                SPHE_TABLE_SIZE,
                {"magic": "SPHE15", "table_bytes": SPHE_TABLE_SIZE, "crc_at": hexs(tbl.stored_offset or 0), "crc": f"0x{tbl.stored:08X}"},
                f"CRC-32/MPEG-2 == 0x{tbl.stored:08X} over [start, start+0xFC); also inside !BCV CRC",
                True,
            )
        sb = integ.sphe_strings
        if sb and sb.valid and integ.strings_identical:
            add(
                "sphe15-upgrade-strings",
                sb.start,
                sb.declared_length,
                {"length_prefix_at": hexs(sb.prefix_offset), "length_u16le": sb.declared_length, "strings": sb.strings},
                "u16le length equals 3 NUL-terminated strings; byte-identical to copy 1; inside !BCV CRC",
                True,
            )
        ldr = integ.get("loader-record-crc")
        if ldr and ldr.verified:
            add(
                "loader-record",
                integ.loader_offset,
                LOADER_RECORD_SIZE,
                {
                    "tag": "LOADER\\n",
                    "crc_at": hexs(ldr.stored_offset or 0),
                    "crc": f"0x{ldr.stored:08X}",
                    "span_len_at": hexs(ldr.length_offset or 0),
                    "span_len": hexs(ldr.length_value or 0),
                    "authenticated_span_start": hexs(ldr.span_start),
                },
                f"LOADER\\n tag + unaligned CRC-32/MPEG-2 == 0x{ldr.stored:08X} + unaligned length == LOADER - {hexs(ldr.span_start)}; inside !BCV CRC (LOADER sits below 0x80000, outside the SPHE region span)",
                True,
            )
        bcv = integ.get("bcv-trailer-crc")
        if bcv and bcv.verified:
            add(
                "container-trailer",
                integ.trailer_offset,
                16,
                {"pad": "00*8", "magic": "!BCV", "crc_endian": "big", "crc": f"0x{bcv.stored:08X}"},
                f"8x00 + !BCV + u32be CRC-32/zlib == 0x{bcv.stored:08X} over [0, size-16)",
                True,
            )
        return out

    # -- evidence ledger ---------------------------------------------------- #

    def _evidence(self) -> None:
        assert self.integrity is not None
        reg = self.integrity.get("sphe15-region-crc")
        tbl = self.integrity.get("sphe15-table-crc")
        ldr = self.integrity.get("loader-record-crc")
        bcv = self.integrity.get("bcv-trailer-crc")
        pre = self.blocks["pre_header_detail"]  # type: ignore[index]
        self.evidence = [
            {
                "id": "T01",
                "offsets": f"SPHE15+0x08/+0x0C over [{hexs(reg.span_start if reg else 0)}, {hexs(reg.span_end if reg else 0)})",
                "observation": (
                    f"u32le(+0x08) = 0x{reg.stored:08X} == crc32_mpeg2(span); u32le(+0x0C) = "
                    f"{hexs(reg.length_value or 0)} == SPHE15 - third descriptor record"
                    if reg and reg.verified
                    else "SPHE15 region CRC mismatch"
                ),
                "hypothesis": "SPHE15+0x08/+0x0C are the MPEG-2 CRC and length of [0x80000, SPHE15); PHASE 01 length upgraded probable -> confirmed",
                "confidence": "confirmed" if reg and reg.verified else "unresolved",
                "method": "thdpl.transform.crc32_mpeg2 + independent Echolink 1506A match (0x3E12D876 / 0x6F0000) + SDK code main+0x88620",
                "reproduce": "python3 tools/decode_payloads checksums",
            },
            {
                "id": "T02",
                "offsets": f"SPHE15 [+0x00, +0xFC) -> +0xFC ({hexs(tbl.stored_offset if tbl and tbl.stored_offset else 0)})",
                "observation": (
                    f"dword 0x{tbl.stored:08X} before the nested string block equals crc32_mpeg2(SPHE15[0:0xFC])"
                    if tbl and tbl.verified
                    else "SPHE15 table CRC mismatch"
                ),
                "hypothesis": "PHASE 01's unexplained 0xDB1E7B0A prefix is the fixed-table CRC, not a checksum of the TFTP strings",
                "confidence": "confirmed" if tbl and tbl.verified else "unresolved",
                "method": "crc32_mpeg2 on Troy (0xDB1E7B0A) & Echolink (0x747FAE40) + SDK code main+0x6EAB8..+0x6EB34 (lwl/lwr +0xFC, len 0xFC)",
                "reproduce": "python3 tools/decode_payloads checksums",
            },
            {
                "id": "T03",
                "offsets": (
                    f"LOADER [{hexs(ldr.span_start)}, {hexs(ldr.span_end)}) -> +0x0E / +0x12"
                    if ldr and ldr.present
                    else "LOADER"
                ),
                "observation": (
                    f"unaligned u32le(+0x0E)=0x{ldr.stored:08X} == crc32_mpeg2([0x26400, LOADER)); "
                    f"unaligned u32le(+0x12)={hexs(ldr.length_value or 0)} == LOADER - 0x26400"
                    if ldr and ldr.verified
                    else "LOADER absent or unverified"
                ),
                "hypothesis": "LOADER record authenticates descriptor record 2, payload-2, mid-payload and padding up to LOADER",
                "confidence": "confirmed" if ldr and ldr.verified else "unresolved",
                "method": "candidate-anchor length + CRC test (unique match at descriptor 2) + SDK LOADER magic parser main+0x6EC50",
                "reproduce": "python3 tools/decode_payloads checksums",
            },
            {
                "id": "T04",
                "offsets": "[0x26400,0x54A78) then [0x80000,0xCBA000), both < [0,0xCBC000); SPHE+0x08 < SPHE[0:0xFC)",
                "observation": "LOADER and SPHE region spans are disjoint and ordered (LOADER ends below 0x80000); both lie inside !BCV; SPHE table CRC covers SPHE+0x08/+0x0C",
                "hypothesis": "container integrity branches LOADER -> !BCV and SPHE region -> SPHE table -> !BCV; documented read-only, never re-sealed",
                "confidence": "confirmed",
                "method": "span containment/ordering arithmetic over verified CRC contracts",
                "reproduce": "python3 tools/decode_payloads verify",
            },
            {
                "id": "T05",
                "offsets": "head-block-2 / config-area / payload-1 / pre-header[0:0x400]",
                "observation": (
                    f"{self.blocks['shared_blocks_total']} non-00/FF 16B blocks occur in >=2 of these regions "
                    f"({self.blocks['shared_blocks_non_pattern_a']} excluding PATTERN_A); random collision ~{self.blocks['random_collision_estimate']}"
                ),
                "hypothesis": "one deterministic 16-byte block transform under one key/schedule covers all four regions (AES-128-ECB-consistent)",
                "confidence": "confirmed (sharing) / probable (single block transform) / unresolved (cipher & key)",
                "method": "cross-region 16B block map + birthday collision bound",
                "reproduce": "python3 tools/decode_payloads blocks",
            },
            {
                "id": "T06",
                "offsets": f"pre-header+0x30..+0x400 ({pre['tail_offset']} tail +{pre['tail_length']})",
                "observation": "61 consecutive PATTERN_A blocks occupy [+0x30,+0x400) ending exactly at declared unpacked 0x400; Echolink's plain pre-header has 61 zero blocks at the same relative offsets",
                "hypothesis": "PATTERN_A is the image of 0^16 under the shared block transform; pre-header is a 1 KiB SDK ID page plus an appended 0x108-byte tail",
                "confidence": "probable (PATTERN_A = E(0^16)) / confirmed (61-block run & 0x400 boundary)",
                "method": "maximal run scan + declared unpacked comparison + cross-vendor SDK pre-header contrast",
                "reproduce": "python3 tools/decode_payloads blocks",
            },
            {
                "id": "T07",
                "offsets": "all four block-structured regions (8-byte half contexts)",
                "observation": "no 8-byte half-block ever pairs with more than one distinct partner half in any of the four regions",
                "hypothesis": "true block width is 16 bytes, not an 8-byte cipher with independent half reuse",
                "confidence": "confirmed (measurement) / probable (16B width)",
                "method": "half_block_partners left/right context census",
                "reproduce": "python3 tools/decode_payloads blocks",
            },
            {
                "id": "T08",
                "offsets": "payload-2 / mid-payload / payload-3 / bulk-tail",
                "observation": (
                    "compressed-ratio payloads have 0 (bulk: 1) repeated 16B blocks, len%16==8, fail stdlib LZMA-Alone, "
                    f"{sum(int(r['known_plaintext_keystream']['model_evaluations']) for r in self.feedback_probes)} "  # type: ignore[index]
                    "known-LZMA keystream model evaluations across 144 header cases give 0 hits, and no lag-XOR/sub entropy collapse"
                ),
                "hypothesis": "an outer chained/stream transform (or non-stock wrapper) sits over compressed modules rather than bare LZMA-Alone or ECB",
                "confidence": "confirmed (negatives) / hypothesis (stack order)",
                "method": "try_lzma_alone + probe_known_lzma_keystream + probe_feedback + repeated_16b",
                "reproduce": "python3 tools/decode_payloads regions",
            },
            {
                "id": "T09",
                "offsets": "descriptor +0x00 & sub-entry +0x08 (5 non-zero + 2 zero declared; 2 non-zero empty slots)",
                "observation": "container CRCs verify, but the 5 non-zero per-entry digests match none of the stdlib candidates nor the offline stored/unpacked multi-poly/hash battery (pre-header & SPHE slots store 0)",
                "hypothesis": "per-entry digest is keyed, hardware-unit, unpacked-domain with padding/metadata, or proprietary; without it there is no per-payload decode oracle yet",
                "confidence": "unresolved",
                "method": "probe_entry_digests + logged offline campaign",
                "reproduce": "python3 tools/decode_payloads regions --json",
            },
            {
                "id": "T10",
                "offsets": "0x0..0x318 vs stock SPHE15xx boot stub",
                "observation": "Troy starts 00*8 + high-entropy 16B blocks; TrID's SPHE15xx def (6 samples) has plaintext MIPS-LE b5 6f 00 24 19 08 1a 3c + ZEROBOOT V1.0 at 0x0, and Echolink starts with that same plaintext opcode prefix",
                "hypothesis": "Troy's first-stage boot/config path is transformed (or encapsulated) relative to stock SDK images",
                "confidence": "confirmed (contrast) / unresolved (mechanism)",
                "method": "head hexdump + TrID SPHE15xx signature + Echolink boot sector comparison",
                "reproduce": "python3 tools/decode_payloads regions",
            },
            {
                "id": "T11",
                "offsets": "external v1.2.9 / offline key & tooling search",
                "observation": "exact official v1.2.9 zip URL identified, but sandbox TLS egress blocks vitordasani.com; 28,096 candidate keys x 7 byte-lane conventions and public tooling searches found no key",
                "hypothesis": "decoding requires a locally supplied same-board v1.2.9 (differential route) or official updater/ROM/OTP key material",
                "confidence": "unresolved",
                "method": "vendor release page + curl error record + PyCryptodome 4.7.0 sweep + GitHub/web searches",
                "reproduce": str(V129_REFERENCE["unblock_command"]),
            },
        ]

    # -- checks ------------------------------------------------------------- #

    def checks(self) -> list[dict[str, object]]:
        assert self.integrity is not None
        integ = self.integrity
        out: list[dict[str, object]] = []

        def add(name: str, expected: str, observed: str, passed: bool, note: str = "") -> None:
            out.append(
                {
                    "check": name,
                    "expected": expected,
                    "observed": observed,
                    "passed": bool(passed),
                    "note": note,
                }
            )

        # 1. SPHE15 region CRC + length anchor.
        reg = integ.get("sphe15-region-crc")
        rec3 = self.records[-1].offset if self.records else -1
        add(
            "sphe15-region-mpeg2-crc-and-length",
            "u32le(SPHE+08)==crc32_mpeg2([SPHE-len,SPHE)) and SPHE-len==record3 (0x80000)",
            f"verified={bool(reg and reg.verified)} start={hexs(reg.span_start) if reg else 'n/a'} rec3={hexs(rec3)} "
            f"stored={f'0x{reg.stored:08X}' if reg and reg.stored is not None else 'n/a'}",
            bool(reg and reg.verified and reg.span_start == rec3 == 0x80000 and reg.length_matches_span),
        )

        # 2. SPHE15 fixed table CRC + nested strings.
        tbl = integ.get("sphe15-table-crc")
        sb = integ.sphe_strings
        add(
            "sphe15-table-mpeg2-crc-and-nested-strings",
            "u32le(SPHE+FC)==crc32_mpeg2(SPHE[0:FC]); +100 u16 length + 3 strings valid & identical to copy 1",
            f"table_ok={bool(tbl and tbl.verified)} strings={len(sb.strings) if sb else 0} "
            f"valid={bool(sb and sb.valid)} identical={integ.strings_identical}",
            bool(tbl and tbl.verified and sb and sb.valid and len(sb.strings) == 3 and integ.strings_identical),
        )

        # 3. LOADER unaligned CRC + length anchored uniquely at record 2.
        ldr = integ.get("loader-record-crc")
        rec2 = self.records[1].offset if len(self.records) >= 2 else -1
        add(
            "loader-unaligned-mpeg2-crc-and-length",
            "unaligned u32le(LOADER+0E)==crc32_mpeg2([rec2,LOADER)) and +12==LOADER-rec2 (rec2=0x26400)",
            f"verified={bool(ldr and ldr.verified)} start={hexs(ldr.span_start) if ldr else 'n/a'} rec2={hexs(rec2)} "
            f"stored={f'0x{ldr.stored:08X}' if ldr and ldr.stored is not None else 'n/a'}",
            bool(ldr and ldr.verified and ldr.span_start == rec2 == 0x26400 and ldr.length_matches_span),
        )

        # 4. !BCV trailer big-endian zlib CRC-32.
        bcv = integ.get("bcv-trailer-crc")
        add(
            "bcv-trailer-big-endian-zlib-crc",
            "00*8 + !BCV + u32be CRC-32/zlib([0,size-16)); LE reading differs",
            f"verified={bool(bcv and bcv.verified)} stored={f'0x{bcv.stored:08X}' if bcv and bcv.stored is not None else 'n/a'}",
            bool(bcv and bcv.verified and bcv.computed == bcv.stored and bcv.stored_offset == self.size - 4),
        )

        # 5. Layer ordering/containment: LOADER span and SPHE region span are
        # disjoint and ordered, both inside !BCV; SPHE table covers +0x08/+0x0C.
        chain_ok = bool(
            ldr and ldr.verified and reg and reg.verified and bcv and bcv.verified and tbl and tbl.verified
            and 0 <= ldr.span_start < ldr.span_end <= reg.span_start < reg.span_end <= bcv.span_end
            and bcv.span_start == 0
            and tbl.span_start <= (reg.stored_offset or 0) < tbl.span_end
            and tbl.span_start <= (reg.length_offset or 0) < tbl.span_end
        )
        add(
            "container-crc-dependency-ordering",
            "0 <= LOADER start < LOADER end <= SPHE-region start < SPHE-region end <= !BCV end; SPHE+08/+0C inside SPHE[0:FC)",
            f"ordering_and_containment={chain_ok}",
            chain_ok,
            "verification only; no image writer/re-sealer is provided",
        )

        # 6. Cross-region shared 16B blocks.
        sh_tot = int(self.blocks["shared_blocks_total"])
        sh_na = int(self.blocks["shared_blocks_non_pattern_a"])
        add(
            "cross-region-shared-16b-blocks",
            ">=70 non-pad 16B blocks shared across >=2 structured regions (>=70 excluding PATTERN_A)",
            f"shared={sh_tot} non_pattern_a={sh_na} random_collision~{self.blocks['random_collision_estimate']}",
            sh_tot >= 70 and sh_na >= 70,
        )

        # 7. PATTERN_A run anchor in pre-header + global PATTERN_A count.
        pre = self.blocks["pre_header_detail"]  # type: ignore[index]
        runs = pre["pattern_a_runs"]  # type: ignore[index]
        tail_run = next((r for r in runs if int(str(r["offset"]), 16) == 0xCB9030), None)
        pa_total = int(self.blocks["pattern_a_total"])
        add(
            "pre-header-pattern-a-zero-tail-anchor",
            "pre-header [+0x30,+0x400) = 61 PATTERN_A blocks; unpacked=0x400; tail at +0x400 len 0x108; PATTERN_A total=1064",
            f"run={tail_run} unpacked={pre['declared_unpacked']} tail={pre['tail_offset']}+{pre['tail_length']} total={pa_total}",
            bool(
                tail_run and int(tail_run["blocks"]) == 61 and tail_run["end"] == "0x0CB9400"
                and pre["declared_unpacked"] == "0x0000400"
                and pre["tail_length"] == "0x0000108"
                and pre["tail_prefix_hex"] == "00" * 8
                and pa_total == 1064
            ),
        )

        # 8. True 16B block width (no 8B half recombination).
        struct_info = self.blocks["structured_regions"]  # type: ignore[assignment]
        half_bad = [
            name
            for name in BLOCK_STRUCTURED
            if int(struct_info[name]["half_block_test"]["left_halves_multi_partner"])  # type: ignore[index]
            or int(struct_info[name]["half_block_test"]["right_halves_multi_partner"])  # type: ignore[index]
        ]
        add(
            "block-width-16b-not-8b",
            "0 eight-byte halves with >1 distinct partner half in all 4 structured regions",
            f"violations={half_bad or 'none'}",
            not half_bad,
        )

        # 9. PATTERN_B scope and payload-1 internal head repeats.
        pb_else = list(self.blocks["pattern_b_elsewhere"])  # type: ignore[arg-type]
        hb2 = struct_info["head-block-2"]  # type: ignore[index]
        p1_heads = self.blocks["payload_1_head_repeats"]  # type: ignore[assignment]
        add(
            "pattern-b-scope-and-payload1-head-repeats",
            "PATTERN_B only in head-block-2 (37 blocks); first 3 blocks of payload-1 each repeat later in payload-1",
            f"hb2_pb={hb2['pattern_b_count']} elsewhere={pb_else or 'none'} "
            f"p1_head_counts={[h['count'] for h in p1_heads]}",  # type: ignore[index]
            not pb_else and int(hb2["pattern_b_count"]) == 37 and all(int(h["count"]) >= 2 for h in p1_heads),  # type: ignore[index]
        )

        # 10. Non-repeating compressed-ratio class & 8 mod 16 lengths.
        nonrep = self.blocks["nonrepeating_regions"]  # type: ignore[assignment]
        rep_counts = [int(nonrep[n]["repeated_distinct_16b"]) for n in COMPRESSED_RATIO]  # type: ignore[index]
        mods = [int(nonrep[n]["length_mod_16"]) for n in COMPRESSED_RATIO]  # type: ignore[index]
        add(
            "compressed-ratio-nonrepeating-class",
            "payload-2/mid/payload-3 have 0 repeated 16B blocks, bulk-tail <=1; all stored lengths % 16 == 8",
            f"repeats={rep_counts} mod16={mods}",
            all(v == 0 for v in rep_counts[:3]) and rep_counts[3] <= 1 and all(m == 8 for m in mods),
        )

        # 11. Stock LZMA-Alone oracle rejects all probed Troy payloads.
        accepted = [a.name for a in self.lzma_attempts if a.accepted]
        add(
            "stock-lzma-alone-rejects-troy-payloads",
            f"0 of {len(self.lzma_attempts)} non-SPHE declared payloads accepted by LZMA-Alone EOS + exact unpacked size",
            f"probed={len(self.lzma_attempts)} accepted={accepted or 'none'}",
            len(self.lzma_attempts) == 6 and not accepted,
        )

        # 12. Keyless stream/feedback probes negative.
        kp_tests = sum(int(r["known_plaintext_keystream"]["tested"]) for r in self.feedback_probes)  # type: ignore[index]
        kp_hits = sum(len(r["known_plaintext_keystream"]["hits"]) for r in self.feedback_probes)  # type: ignore[index]
        fb_anom = [r["segment"] for r in self.feedback_probes if r["accepted"]]
        add(
            "keyless-keystream-and-feedback-probes-negative",
            f"{len(self.feedback_probes)} payloads: 0 known-LZMA keystream PRNG hits and 0 lag-XOR/sub entropy anomalies",
            f"keystream_cases={kp_tests} hits={kp_hits} feedback_anomalies={fb_anom or 'none'}",
            len(self.feedback_probes) == 4 and kp_tests > 0 and kp_hits == 0 and not fb_anom,
        )

        # 13. Per-entry digests explicitly unresolved (never claimed verified).
        dig_verified = [r["source"] for r in self.digest_probes if r["verified"]]
        add(
            "per-entry-digests-explicitly-unresolved",
            "7 declared digest fields (5 non-zero + 2 zero slots) tested against stdlib CRC/sum battery; 0 verified; unresolved blocker recorded",
            f"probes={len(self.digest_probes)} nonzero={sum(1 for d in self.digest_probes if d['stored_digest'] != '0x00000000')} verified={dig_verified or 'none'}",
            len(self.digest_probes) == 7 and not dig_verified
            and sum(1 for d in self.digest_probes if d["stored_digest"] != "0x00000000") == 5
            and any("per-entry digest" in str(b["category"]) for b in self.blockers),
        )

        # 14. Every carved region classified; protected regions blocked.
        protected = [r for r in self.regions if r["classification"] != "plaintext-container-structure"]
        bad_status = [
            r["segment"] for r in protected
            if r["decode_status"] != "blocked"
            or not r.get("remaining_requirement")
            or not r.get("acceptance_oracle")
        ]
        add(
            "every-region-classified-and-protected-regions-blocked",
            "16 regions classified; all 9 protected regions marked blocked with exact remaining requirements",
            f"regions={len(self.regions)} protected={len(protected)} bad={bad_status or 'none'} blockers={len(self.blockers)}",
            len(self.regions) == 16 and len(protected) == 9 and not bad_status and len(self.blockers) >= 10,
        )

        # 15. Output discipline: zero unvalidated decoded payloads.
        slices = self.verified_slices()
        slices_ok = all(
            bool(s["validation"]["passed"])  # type: ignore[index]
            and s["input_slice_sha256"] == s["output_sha256"]
            and hashlib.sha256(
                self.data[int(str(s["input_offset"]), 16) : int(str(s["input_offset"]), 16) + int(s["output_size"])]  # type: ignore[index]
            ).hexdigest()
            == s["output_sha256"]
            for s in slices
        )
        add(
            "no-unvalidated-decoded-output",
            "0 protected payloads claimed decoded; >=4 verified container slices with exact slice/output SHA-256",
            f"decoded_payloads=0 verified_slices={len(slices)} hashes_ok={slices_ok}",
            len(slices) >= 4 and slices_ok and all(not b["decoded"] for b in self.blockers),
        )

        # 16. Reference handling: default blocker OR supplied reference record.
        if self.reference.get("status") == "not-supplied":
            tgt = self.reference.get("target", {})
            ref_ok = bool(
                tgt.get("archive_url") and tgt.get("acquisition_blocker") and tgt.get("unblock_command")  # type: ignore[union-attr]
            )
            obs = "not-supplied; v1.2.9 URL + TLS egress blocker + local --reference command recorded"
        else:
            ref_ok = bool(
                self.reference.get("sha256")
                and "reference_integrity" in self.reference
                and "aligned_16b_diff" in self.reference
                and self.reference.get("kind") in REFERENCE_KINDS
            )
            obs = f"supplied kind={self.reference.get('kind')} sha256={str(self.reference.get('sha256'))[:16]}…"
        add(
            "reference-sample-or-exact-blocker-present",
            "either v1.2.9 acquisition blocker + local --reference command, or a hashed/verified reference diff",
            obs,
            ref_ok,
        )

        return out

    # -- serialisation ------------------------------------------------------ #

    def summary(self) -> dict[str, object]:
        assert self.integrity is not None
        checks = self.checks()
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "container_crcs_verified": self.integrity.verified_count,
            "container_crcs_present": sum(1 for c in self.integrity.checks if c.present),
            "declared_payloads": len(self.payloads),
            "decoded_payloads": 0,
            "verified_slices": len(self.verified_slices()),
            "regions_classified": len(self.regions),
            "protected_regions_blocked": sum(1 for r in self.regions if r["decode_status"] == "blocked"),
            "blockers": len(self.blockers),
            "shared_16b_blocks": self.blocks["shared_blocks_total"],
            "shared_16b_blocks_non_pattern_a": self.blocks["shared_blocks_non_pattern_a"],
            "reference_status": self.reference.get("status", "compared"),
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_total": len(checks),
        }

    def as_dict(self) -> dict[str, object]:
        assert self.integrity is not None
        ref = {k: v for k, v in self.reference.items() if not k.startswith("_")}
        return {
            "schema": "thdpl/transform-pipeline/v1",
            "phase": "04",
            "artifact": {
                "path": self.path,
                "size": self.size,
                "size_hex": hexs(self.size),
                "sha256": self.sha256,
            },
            "summary": self.summary(),
            "crc_contract": {
                "name": "CRC-32/MPEG-2",
                "poly": "0x04C11DB7",
                "init": "0xFFFFFFFF",
                "refin": False,
                "refout": False,
                "xorout": "0x00000000",
                "check_123456789": "0x0376E6E7",
                "stored_endian": "little (including unaligned LOADER+0x0E)",
            },
            "container_integrity": [c.as_dict() for c in self.integrity.checks],
            "descriptor_integrity_coverage": self.integrity.coverage_of_descriptors,
            "sphe_strings": self.integrity.sphe_strings.as_dict() if self.integrity.sphe_strings else None,
            "copy1_strings": self.integrity.copy1_strings.as_dict() if self.integrity.copy1_strings else None,
            "unresolved_header_fields": self.integrity.unresolved_fields,
            "declared_payloads": [p.as_dict() for p in self.payloads],
            "per_entry_digest_probes": self.digest_probes,
            "lzma_alone_attempts": [a.as_dict() for a in self.lzma_attempts],
            "block_analysis": self.blocks,
            "keyless_probes": self.feedback_probes,
            "regions": self.regions,
            "verified_slices": self.verified_slices(),
            "blockers": self.blockers,
            "reference": ref,
            "offline_campaign": offline_campaign_record(),
            "evidence": self.evidence,
            "checks": self.checks(),
        }


# --------------------------------------------------------------------------- #
# Writers (verified slices + manifest only; never protected payload guesses)
# --------------------------------------------------------------------------- #


def manifest_rows(analysis: TransformAnalysis) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for s in analysis.verified_slices():
        rows.append(
            {
                "name": s["name"],
                "category": "verified-slice",
                "input_offset": s["input_offset"],
                "input_length": s["input_length"],
                "input_sha256": s["input_slice_sha256"],
                "transform": s["transform"],
                "parameters": json_compact(s["parameters"]),
                "output": s["output"],
                "output_size": s["output_size"],
                "output_sha256": s["output_sha256"],
                "output_md5": s["output_md5"],
                "validation": s["validation"]["method"],  # type: ignore[index]
                "status": "verified",
            }
        )
    for r in analysis.regions:
        if r["classification"] == "plaintext-container-structure":
            continue
        rows.append(
            {
                "name": r["segment"],
                "category": "protected-payload-or-region",
                "input_offset": r["offset"],
                "input_length": r["length"],
                "input_sha256": r["input_sha256"],
                "transform": "none validated (blocked)",
                "parameters": "",
                "output": "",
                "output_size": 0,
                "output_sha256": "",
                "output_md5": "",
                "validation": "no decode oracle passed; no output written",
                "status": "blocked",
            }
        )
    return rows


def json_compact(value: object) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, separators=(", ", ": "))


def write_verified_slices(
    analysis: TransformAnalysis, decoded_root: Path
) -> list[dict[str, object]]:
    """Write only authenticated container slices and verify each round-trip."""
    verified_dir = decoded_root / "verified"
    verified_dir.mkdir(parents=True, exist_ok=True)
    written: list[dict[str, object]] = []
    for s in analysis.verified_slices():
        if not s["validation"]["passed"]:  # type: ignore[index]
            continue
        start = int(str(s["input_offset"]), 16)
        length = int(s["output_size"])
        expected = analysis.data[start : start + length]
        out_path = decoded_root / "verified" / f"{s['name']}.bin"
        out_path.write_bytes(expected)
        reread = out_path.read_bytes()
        digest = hashlib.sha256(reread).hexdigest()
        ok = reread == expected and digest == s["output_sha256"]
        if not ok:
            raise RuntimeError(f"round-trip failed for verified slice {s['name']}")
        written.append(
            {
                "name": s["name"],
                "output": str(s["output"]),
                "size": len(reread),
                "sha256": digest,
                "round_trip_ok": ok,
            }
        )
    return written


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #


def render_markdown(analysis: TransformAnalysis) -> str:
    """Deterministic PHASE 04 report (no timestamps or host paths)."""
    assert analysis.integrity is not None
    integ = analysis.integrity
    lines: list[str] = []
    add = lines.append
    s = analysis.summary()

    add("# PHASE 04 — Recover compression, encryption, or obfuscation layers")
    add("")
    add("**Status:** complete (container integrity solved; all 9 protected regions explicitly blocked, 0 falsely claimed decoded)")
    add("")
    add("**Phase objective (PLAN.md):** convert protected payloads into actual bytes before disassembly — or record exact blockers where keys/samples are missing.")
    add("")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes (`{hexs(analysis.size)}`)")
    add("")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("")
    add("**Generated by:** `python3 tools/decode_payloads scan` (standard library only, deterministic; run time is in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce with:")
    add("")
    add("```sh")
    add("python3 tools/decode_payloads scan       # reports/transform-pipeline.{json,md} + decoded/manifest.{json,csv} + decoded/verified/*.bin")
    add("python3 tools/decode_payloads verify     # re-check every PHASE 04 invariant")
    add("python3 tools/decode_payloads checksums  # container CRC contracts")
    add("python3 tools/decode_payloads blocks     # cross-region 16-byte block census")
    add("make phase04                             # decode + verify04 + tests")
    add("```")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("PHASE 04 settles the **container integrity layer** arithmetically and **does not claim any Troy protected payload as decoded**. Three previously unexplained fields are now confirmed **CRC-32/MPEG-2** contracts (polynomial `0x04C11DB7`, non-reflected, `init=0xFFFFFFFF`, `xorout=0`, stored little-endian), joining PHASE 01's big-endian `!BCV` CRC-32/zlib trailer. Two of the three MPEG-2 span contracts (`SPHE15+0x08` and `+0xFC`) also verify arithmetically on an independent public Sunplus SDK image (Echolink 1506A); that SDK's MIPS32-LE code corroborates the CRC-32/MPEG-2 primitive, the `SPHE15+0xFC` check (`lwl/lwr`, length `0xFC`), the `LOADER` magic check, the `u16 + 3 strings` parser, and the `0x1C` sub-entry stride (§7).")
    add("")
    add("| Question PHASE 04 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| What protects `[0x80000, SPHE15)`? | `SPHE15+0x08` = **CRC-32/MPEG-2** (`0x29644D21`); `+0x0C = 0x00C3A000` is the exact authenticated span length — upgraded from *probable* (PHASE 01) to **confirmed** | confirmed |")
    add("| What is the dword at `SPHE15+0xFC` (`0xDB1E7B0A`)? | **CRC-32/MPEG-2 over `SPHE15[0x00:0xFC)`**, not a checksum of the TFTP strings; covers `SPHE15+0x08` | confirmed |")
    add("| What are the unaligned dwords at `LOADER+0x0E` / `+0x12`? | **CRC-32/MPEG-2 over `[0x26400, 0x54A78)`** (`0x358E66DF`) and span length `0x0002E678`, anchored uniquely at descriptor record 2 | confirmed |")
    add("| How do the container CRCs relate? | `LOADER` span (`[0x26400, 0x54A78)`) and `SPHE15` region span (`[0x80000, 0xCBA000)`) are disjoint & ordered, both inside `!BCV`; `SPHE15+0xFC` covers `SPHE15+0x08`/`+0x0C` (no re-sealer exists) | confirmed |")
    add("| Do the block-structured regions share one transform? | **Yes** — 72 non-`00`/`FF` 16-byte blocks repeat across ≥2 of `head-block-2`, `config-area`, `payload-1`, `pre-header[0:0x400]` (71 excluding `PATTERN_A`; random collision ~10⁻³¹) | confirmed (sharing) |")
    add("| Is `PATTERN_A` the encrypted zero block? | **Strongly supported** — `pre-header[+0x30:+0x400]` is 61 `PATTERN_A` blocks ending exactly at declared unpacked `0x400`, where plain SDK pre-headers hold 61 zero blocks | probable |")
    total_kp_cases = sum(int(r["known_plaintext_keystream"]["tested"]) for r in analysis.feedback_probes)  # type: ignore[index]
    total_kp_evals = sum(int(r["known_plaintext_keystream"]["model_evaluations"]) for r in analysis.feedback_probes)  # type: ignore[index]
    add(f"| Are the four compressed-ratio payloads bare LZMA / simple XOR / PRNG-wrapped LZMA? | **No** — stdlib LZMA-Alone (EOS + exact unpacked size) rejects all; {total_kp_cases} known-header cases ({total_kp_evals:,} model evaluations: direct, byte-affine LCG, u32 LCG, xorshift32) and lag-XOR/subtract probes give 0 hits | confirmed (negative) |")
    add("| Do per-entry `+0x00` / sub-entry `+0x08` digests verify? | **No** — stdlib battery and the logged offline stored/unpacked multi-poly/hash campaign find 0 matches; algorithm stays unresolved | unresolved |")
    add("| How many Troy protected regions are emitted as decoded? | **0 of 9** (0 of 7 declared payloads) — only 4 small CRC-authenticated container slices are written to `decoded/verified/` | confirmed |")
    add("")

    # ------------------------------------------------------------------ #
    add("## 2. Container integrity contracts (verified arithmetically)")
    add("")
    add("Common parameters for the three newly solved fields:")
    add("")
    add("```text")
    add("CRC-32/MPEG-2 : width=32 poly=0x04C11DB7 init=0xFFFFFFFF refin=false refout=false xorout=0x00000000")
    add("check vector  : crc32_mpeg2(b\"123456789\") = 0x0376E6E7")
    add("storage       : little-endian u32 (unaligned at LOADER+0x0E / +0x12)")
    add("!BCV trailer  : CRC-32/ISO-HDLC (zlib), stored big-endian u32 at size-4")
    add("```")
    add("")
    add("| Contract | Span | Stored @ (endian) | Stored | Computed | Length check | Result |")
    add("|---|---|---|---|---|---|---|")
    for c in integ.checks:
        if not c.present:
            continue
        length_txt = (
            f"`{hexs(c.length_value)}` @ `{hexs(c.length_offset)}`"
            + (" (match)" if c.length_matches_span else " (mismatch)")
            if c.length_offset is not None and c.length_value is not None
            else "—"
        )
        add(
            f"| `{c.name}` | `[{hexs(c.span_start)}, {hexs(c.span_end)})` | "
            f"`{hexs(c.stored_offset or 0)}` ({c.stored_endian}) | `0x{c.stored:08X}` | "
            f"`0x{c.computed:08X}` | {length_txt} | **{'PASS' if c.verified else 'FAIL'}** |"
        )
    add("")
    for c in integ.checks:
        if c.present:
            alts = ", ".join(f"`{k}={v}`" for k, v in c.alternatives.items())
            add(f"- **`{c.name}`:** {c.note}. Alternative readings tested: {alts}.")
    add("")
    add("### Edit-dependency chain (documented, never exercised to patch an image)")
    add("")
    add("```text")
    add("descriptor-2 @0x26400 + payload-2 + mid-payload + pad")
    add("  └─> LOADER+0x0E  = crc32_mpeg2([0x26400, 0x54A78))   (len at +0x12 = 0x0002E678)")
    add("        └─ inside [0x80000, 0xCBA000)? No: LOADER is below 0x80000.")
    add("descriptor-3 @0x80000 + payload-3 + bulk-tail + pre-header")
    add("  └─> SPHE15+0x08  = crc32_mpeg2([0x80000, 0xCBA000))  (len at +0x0C = 0x00C3A000)")
    add("        └─> SPHE15+0xFC = crc32_mpeg2(SPHE15[0x00:0xFC)) (covers +0x08 and +0x0C)")
    add("every byte [0, 0xCBC000) — including LOADER and both SPHE15 CRCs")
    add("  └─> !BCV u32be   = crc32_zlib([0x0, 0xCBC000)) = 0x53EF35DD")
    add("```")
    add("")
    add("Two precision points follow directly from the spans:")
    add("")
    add("1. **The `LOADER` span (`[0x26400, 0x54A78)`) ends before `0x80000`.** Bytes in `[0x26400, 0x54A78)` affect `LOADER+0x0E` and then `!BCV`, **not** `SPHE15+0x08`. Conversely, bytes in `[0x80000, 0xCBA000)` affect `SPHE15+0x08`, then `SPHE15+0xFC` and `!BCV`.")
    add("2. **Descriptor CRC coverage is exact:**")
    add("")
    for cov in integ.coverage_of_descriptors:
        add(f"   - `{cov['record']}` (header end `{cov['header_end']}`): {', '.join(cov['integrity_layers'])}.")  # type: ignore[arg-type]
    add("")
    add("PLAN.md forbids forging or bypassing integrity fields. `tools/decode_payloads` therefore contains **no image writer, patcher or re-sealer**; it only verifies existing bytes, and per-entry digests (§6) remain unresolved so no modified payload could be validated end-to-end anyway.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 3. Per-region transform classification")
    add("")
    add("Each of the 16 carved sections is classified independently; layers are listed separately rather than collapsing 'high entropy' into 'encrypted'.")
    add("")
    add("| Segment | Offset + length | Classification | Compression / codec | Block / keyless evidence | Status |")
    add("|---|---|---|---|---|---|")
    for r in analysis.regions:
        be = r.get("block_evidence")
        kp = r.get("keyless_probes")
        if be and "repeated_distinct_16b" in be:  # type: ignore[operator]
            ev = f"{be['repeated_distinct_16b']} rep16; A×{be['pattern_a_count']}; 8B-multi=0"  # type: ignore[index]
        elif kp:
            ev = f"{kp['known_lzma_keystream_tests']} KP cases→{kp['known_lzma_keystream_hits']} hits; lag-anom={kp['feedback_anomalies']}"  # type: ignore[index]
        elif be:
            ev = f"body rep16={be['body_repeated_16b']} ({be['body_blocks']} blocks)"  # type: ignore[index]
        else:
            ev = "plaintext structure"
        codec = str(r["compression"])
        if len(codec) > 72:
            codec = codec[:69] + "…"
        add(f"| `{r['segment']}` | `{r['offset']}`+`{r['length']}` | `{r['classification']}` | {codec} | {ev} | **{r['decode_status']}** |")
    add("")
    add("Constant `0x00`/`0xFF` runs between sections remain documented non-carves (PHASE 03): raw fill, not encoded payloads.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 4. The shared 16-byte block transform")
    add("")
    ba = analysis.blocks
    add(f"Across `head-block-2`, `config-area`, `payload-1` and `pre-header[0:0x400]`, **{ba['shared_blocks_total']}** distinct non-`00`/`FF` 16-byte blocks occur in at least two regions (**{ba['shared_blocks_non_pattern_a']}** after excluding `PATTERN_A`). Over ~{sum((0x400 if n == 'pre-header' else next(d.length for d in analysis.defs if d.name == n)) for n in BLOCK_STRUCTURED) // 16:,} blocks in a 2¹²⁸ block space, the birthday collision expectation is ~`{ba['random_collision_estimate']}`; accidental sharing is ruled out.")
    add("")
    add("| Region | Repeated distinct 16B | Max count | `PATTERN_A` blocks | `PATTERN_B` blocks | 8B left/right halves with >1 partner |")
    add("|---|---|---|---|---|---|")
    for name in BLOCK_STRUCTURED:
        info = ba["structured_regions"][name]  # type: ignore[index]
        hb = info["half_block_test"]
        add(
            f"| `{name}` | {info['repeated_distinct_16b']} | {info['max_count_16b']} | "
            f"{info['pattern_a_count']} | {info['pattern_b_count']} | "
            f"{hb['left_halves_multi_partner']} / {hb['right_halves_multi_partner']} |"
        )
    add("")
    add("Key structural anchors:")
    add("")
    pre = ba["pre_header_detail"]  # type: ignore[index]
    add(f"- **`pre-header` zero-tail anchor:** blocks `+0x00`, `+0x10`, `+0x20` are distinct (`{pre['leading_blocks'][0][:16]}…`, `{pre['leading_blocks'][1][:16]}…`, `{pre['leading_blocks'][2][:16]}…`), then **61 `PATTERN_A` blocks** fill `[0xCB9030, 0xCB9400)` — ending at exactly the declared unpacked size `0x400`. In the unencrypted Echolink SDK image, the same 1 KiB pre-header has a short ID in `[+0x00,+0x30)` followed by **61 zero blocks** in `[+0x30,+0x400)`.")
    add(f"- **Extra `pre-header` tail:** `{pre['tail_offset']}`+`{pre['tail_length']}` (`8×00` + `{pre['tail_body_length']}` bytes, entropy {pre['tail_body_entropy']}, {pre['tail_body_repeated_16b']} repeated 16B blocks) sits past `0x400` and is treated as a separate non-block tail, not folded into the ECB-like page.")
    p1h = ba["payload_1_head_repeats"]  # type: ignore[index]
    p1_txt = "; ".join(
        f"block {h['block_index']} at {', '.join('`' + str(o).replace('0x', '+0x', 1) + '`' for o in h['offsets_rel'][:5])}"  # type: ignore[index]
        for h in p1h  # type: ignore[union-attr]
    )
    add(f"- **`payload-1` internal repeats:** its first three blocks each repeat later in `payload-1` ({p1_txt}) — identical plaintext sub-blocks map to identical ciphertext blocks inside one payload as well as across regions.")
    add("- **Block width:** no 8-byte half-block in any of the four regions ever pairs with more than one partner half, supporting a true **16-byte** block primitive rather than an 8-byte Feistel cipher. Together with PHASE 02/03 this is consistent with AES-class 128-bit ECB; the exact primitive, lane convention and key remain **unresolved**.")
    pb_fl = ba["structured_regions"]["head-block-2"]["pattern_b_first_last"]  # type: ignore[index]
    add(f"- **`PATTERN_B` scope:** all 37 `PATTERN_B` blocks sit in `head-block-2` (`{pb_fl[0]}..{pb_fl[1]}`, mostly 48-byte-stride records; last block starts at `0x1BD0`) and none is shared across regions; `PATTERN_B = E(FF^16)` is **not** assumed.")
    add("")
    add("Top cross-region shared blocks (full list of all shared blocks is in `transform-pipeline.json`):")
    add("")
    add("| Block (16 B) | Regions | Sample offsets |")
    add("|---|---|---|")
    for row in ba["shared_blocks"][:12]:  # type: ignore[index]
        offs = "; ".join(f"{r}: {', '.join(v[:3])}" for r, v in row["sample_offsets"].items())
        tag = " (`PATTERN_A`)" if row["is_pattern_a"] else ""
        add(f"| `{row['block']}`{tag} | {len(row['regions'])}: {', '.join(row['regions'])} | {offs} |")
    add("")

    # ------------------------------------------------------------------ #
    add("## 5. Non-repeating compressed-ratio payloads and keyless probes")
    add("")
    add("`payload-2`, `mid-payload`, `payload-3` and `bulk-tail` declare `unpacked > stored` (ratios ~1.9–6.3×), just like the stock SDK's LZMA-Alone modules in Echolink. Unlike `payload-1`, they have essentially no repeated 16-byte blocks and all stored lengths are `8 (mod 16)`. PHASE 04 tests whether a keyless outer layer hides a stock LZMA-Alone stream:")
    add("")
    add("| Payload | Stored → unpacked | Stored rep16 | Stdlib LZMA-Alone verdict | Header cases / model evals → hits | Min lag-XOR / lag-sub entropy (64 KiB sample) |")
    add("|---|---|---|---|---|---|")
    fb_by = {str(r["segment"]): r for r in analysis.feedback_probes}
    att_by = {a.name: a for a in analysis.lzma_attempts}
    for name in COMPRESSED_RATIO:
        fb = fb_by[name]
        att = att_by[name]
        kp = fb["known_plaintext_keystream"]  # type: ignore[index]
        min_x = min(l["xor_entropy"] for l in fb["lags"])  # type: ignore[index]
        min_s = min(l["sub_entropy"] for l in fb["lags"])  # type: ignore[index]
        rep = ba["nonrepeating_regions"][name]["repeated_distinct_16b"]  # type: ignore[index]
        reason = att.reason if att else "n/a"
        if len(reason) > 58:
            reason = reason[:55] + "…"
        add(f"| `{name}` | `{hexs(att.stored_length)}` → `{hexs(att.declared_unpacked or 0)}` | {rep} | {reason} | {kp['tested']} / {kp['model_evaluations']} → {len(kp['hits'])} | {min_x:.4f} / {min_s:.4f} |")
    add("")
    add("Method: stock SDK LZMA-Alone headers start `5d <u32le dict> <u64le unpacked>` (dictionaries 1–32 MiB; exact declared size, `FF*8` unknown-size and `00*8` variants), tested at byte `+0` and `+8` (the `len ≡ 8 mod 16` residue). Byte-affine `k' = a·k + c (mod 256)` is solved from 3 keystream bytes and required to predict 9 more; 32-bit LCG `mod 2³²` (LE/BE) is solved from 3 words and checked on byte 13; six standard LCG constants and `xorshift32(13,17,5)` must match all 3 words. Lag-XOR and lag-subtract at lags 1, 2, 4, 8, 16, 32 keep sample entropy ≥ 7.9 everywhere. These are overdetermined tests, not unvalidated brute force — and all are negative.")
    add("")
    add("`head-block-1` (`0x0..0x318`) is `8×00` + 49 non-repeating 16-byte blocks. TrID's SPHE15xx definition (built from 6 samples) matches a plaintext MIPS32-LE boot stub at `0x0` starting `b5 6f 00 24 19 08 1a 3c` with `ZEROBOOT V1.0` strings; the Echolink image likewise begins at `0x0` with that same plaintext MIPS32-LE opcode prefix (`b5 6f 00 24 19 08 1a 3c`) and plain boot/config sectors (without a literal `ZEROBOOT` string in its first sector). Troy starts with neither. Its boot mechanism stays unresolved.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 6. Checksums and digests: solved vs still unresolved")
    add("")
    add("**Solved:** `SPHE15+0x08` (region), `SPHE15+0xFC` (fixed table), `LOADER+0x0E` (record-2-to-loader span), `!BCV` (whole image), plus length fields `SPHE15+0x0C`, `LOADER+0x12`, `SPHE15+0x100` / `0x7F01C` (`u16le` = 75).")
    add("")
    nonzero_dig = sum(1 for row in analysis.digest_probes if row["stored_digest"] != "0x00000000")
    add(f"**Still unresolved:** {nonzero_dig} non-zero per-entry digest fields across the 7 declared payloads (the `pre-header` and `sphe-header-area` sub-entries store `0x00000000`):")
    add("")
    add("| Field | Stored (LE) | Declared payload | Stdlib battery result |")
    add("|---|---|---|---|")
    for row in analysis.digest_probes:
        zero_note = " (zero slot)" if row["stored_digest"] == "0x00000000" else ""
        add(f"| `{row['source']}` `{row['digest_field']}` | `{row['stored_digest']}`{zero_note} | `{row['name']}` `{row['file_off']}`+`{row['file_len']}` | 0/{len(row['candidates'])} candidates match |")
    add("")
    add("Also unresolved: non-zero digests in empty slot 1 of record 2 (`0x80EFD916`) and record 3 (`0xA645B9CC`); `SPHE15+0x06..+0x07` = `80 00` (overlapping dword `SPHE15+0x04` = `31 35 80 00`, i.e. `'15'` + `80 00`, LE `0x00803531` / BE `0x31358000`, identical in Echolink, inside the verified table CRC but semantically unknown); and `LOADER+0x07..+0x0E` = `01 00 00 01 00 02 00` (`u16le(+0x0A)=1`, `u16le(+0x0C)=2`; small version/flag candidates, not a near-length value).")
    add("")
    add("The offline campaign (§7) additionally tested 19 CRC polynomials with reflected/direct, init/xorout and byte-swap variants, `00`/`FF` pads (4 B–64 KiB), metadata/entry prefixes, record-to-next/sub-0/`[0,end)`/`[off,sphe)` spans, **both stored and exact unpacked bytes of four ground-truth Echolink modules**, MD5/SHA-1/SHA-256/SHA-512 windows and 4-byte folds, and FNV/DJB2/SDBM/Jenkins/ELF/BKDR/RS/Fletcher/rotate/Murmur3 hashes — all negative for per-entry fields. Consequence: container CRCs authenticate **stored container bytes**, while a per-payload **decode oracle** still requires either exact LZMA EOS + declared size (once unwrapped) or this per-entry algorithm.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 7. Independent SDK corroboration and offline key/tooling campaign")
    add("")
    add("A public, unencrypted Sunplus SDK image — `FrenchPythonLover/echolink_hacking` (`20170213_ECHOLINK-S1+NEW_1506A_1100_M10_N0_UI0_V.bin`, `sha256:a99772d0b3c3b2d7287a7b3fd09576d30cc5ecd962cc28cb83306c0f11ef9424`) — uses the same descriptor/sub-entry/`SPHE15` container. It is a **cross-vendor format lead only**: different receiver/board, not a Troy key source.")
    add("")
    add("- **Arithmetic cross-check:** `SPHE15+0x08 = 0x3E12D876 = crc32_mpeg2([0x80000, 0x770000))` with `+0x0C = 0x006F0000`, and `SPHE15+0xFC = 0x747FAE40 = crc32_mpeg2(SPHE15[0:0xFC])` both verify there too — independent fields in an independent image with identical CRC parameters.")
    add("- **MIPS32-LE disassembly (Capstone 5.0.7, scratch only)** of its unpacked main module (`0x80010000`, unpacked `0x13DFD8` from LZMA `0x7D041`):")
    for f in SDK_CODE_CORROBORATION["findings"]:
        add(f"  - `{f['where']}` — {f['observation']}. **Confirms:** {f['confirms']}.")
    add(f"- **Pre-header contrast:** {SDK_CODE_CORROBORATION['pre_header_contrast']}.")
    add(f"- **Software AES absence:** {SDK_CODE_CORROBORATION['absence_note']}.")
    add("")
    add("Offline negative campaign (git-ignored `work/`; not needed to reproduce committed outputs):")
    add("")
    for item in offline_campaign_record()["results"]:  # type: ignore[index]
        add(f"- **{item['probe']}:** {item['detail']} → **{item['outcome']}**.")  # type: ignore[index]
    add("")
    add("Public reports (SunPlus Info Tool notes; Sunplus 1506 update-format discussions citing the FIPS-197 `SunplusIT_AES_IP` core on protected 1506 updates) agree that LOADER and SPHE table checks gate USB upgrades and that protected 1506 updates have no public decryptor. No key from forum screenshots or unrelated receivers was assumed.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 8. Matching-version search and `--reference` differential support")
    add("")
    ref = analysis.reference
    if ref.get("status") == "not-supplied":
        tgt = ref["target"]  # type: ignore[index]
        add("PLAN.md prioritises **Troy HD Platinum v1.2.9 vs v1.3.0 on the same board**. The official release page (`https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum`) links:")
        add("")
        add(f"- v1.2.9 archive: `{tgt['archive_url']}` (listed {tgt['listed_archive_size']})")  # type: ignore[index]
        add(f"- v1.3.0 archive: `{tgt['v130_archive_url']}`")  # type: ignore[index]
        add(f"- older family listing (v1.1.9): `{tgt['older_v119_listing']}`")  # type: ignore[index]
        add("")
        add(f"**Blocker:** {tgt['acquisition_blocker']}. No v1.2.9 hash or diff is fabricated.")  # type: ignore[index]
        add("")
        add("Once the official v1.2.9 `.zip` (or its extracted `.bin`) is available locally (download outside the sandbox, record its hash, keep read-only) — `.zip` input is read directly when it holds exactly one `.bin`, or with `--reference-member NAME`:")
        add("")
        add("```sh")
        add("python3 tools/decode_payloads diff --reference Duosat-Troy-HD-Platinum_v1.2.9_2025-03-10.zip --reference-kind same-board")
        add("python3 tools/decode_payloads diff --reference /path/to/TroyHDPlatinum_v1_2_9.bin --reference-kind same-board")
        add("python3 tools/decode_payloads scan --reference /path/to/TroyHDPlatinum_v1_2_9.bin --reference-kind same-board")
        add("```")
        add("")
        add("For any supplied reference the tool records its size/SHA-256/MD5, verifies its own `SPHE15` region/table CRCs (and `LOADER`/`!BCV` if present), compares `SPHE15` fields and upgrade strings, lists descriptors, validates stock LZMA-Alone reference payloads (exact EOS + declared unpacked size), counts aligned identical/changed/pad 16-byte blocks, and reports cross-image shared blocks inside the four structured regions (with `--reference-out DIR` to write oracle-accepted reference decodes). Cross-vendor images must be passed as `--reference-kind cross-vendor-sdk` so format contrast is never mistaken for same-board evidence.")
    else:
        add(f"Supplied reference (`kind={ref.get('kind')}`): `{ref.get('label')}`, {ref.get('size'):,} bytes, `sha256:{ref.get('sha256')}` — see `transform-pipeline.json` for the full field/descriptor/block diff.")  # type: ignore[union-attr]
    add("")

    # ------------------------------------------------------------------ #
    add("## 9. Decoded / verified outputs and manifest")
    add("")
    add("**Zero Troy protected payloads are written as decoded.** `decoded/manifest.{json,csv}` lists (a) the small container slices whose bytes and boundaries are authenticated by the verified CRCs above (`category=verified-slice`, identity transform, re-read round-trip checked) and (b) every protected region as `status=blocked` with no output path and no fabricated hash.")
    add("")
    add("| Output | Input span | Size | Transform | SHA-256 (first 16) | Validation |")
    add("|---|---|---|---|---|---|")
    for sl in analysis.verified_slices():
        add(f"| `{sl['output']}` | `{sl['input_offset']}`+`{sl['input_length']}` | {sl['output_size']} B | `{sl['transform']}` | `{sl['output_sha256'][:16]}…` | {sl['validation']['method']} |")  # type: ignore[index]
    add("")
    add("For each future decoded region the manifest already carries the required columns: `input_offset`, `input_length`, `input_sha256`, `transform`, `parameters`, `output`, `output_size`, `output_sha256`, `output_md5`, `validation`, `status`. A region can only move from `blocked` to `decoded` when its `acceptance_oracle` passes; `check no-unvalidated-decoded-output` enforces this.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 10. Explicit blockers (every inaccessible region)")
    add("")
    add("| Region | Span | Blocker category | Observed evidence | Precise remaining requirement | Acceptance oracle |")
    add("|---|---|---|---|---|---|")
    for b in analysis.blockers:
        add(
            f"| `{b['region']}` | `{b['span']}` | {b['category']} | {b['observed']} | "
            f"{b['remaining_requirement']} | {b['acceptance_oracle']} |"
        )
    add("")
    add("Accessible work that does **not** depend on those keys continues: all container structures, descriptor/sub-entry tables, `LOADER`, `SPHE15`, both upgrade-string blocks, load-window geometry and the four-layer CRC map are verified now and give PHASE 05+ exact flash/LMA provenance and integrity preconditions.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 11. Evidence ledger")
    add("")
    add("Confidence levels: `confirmed` (re-derived with a passing check), `probable` (convergent structural evidence), `hypothesis` (consistent reading, unproven), `unresolved` (not yet decided). Tool version: `tools/decode_payloads` / `thdpl` 0.1.0 (Python 3.11+ stdlib); offline items name their scratch tool versions explicitly.")
    add("")
    add("| ID | Offsets / range | Observation | Hypothesis / reading | Confidence | Method / reproduction |")
    add("|---|---|---|---|---|---|")
    for e in analysis.evidence:
        add(
            f"| {e['id']} | {e['offsets']} | {e['observation']} | {e['hypothesis']} | "
            f"**{e['confidence']}** | {e['method']} — `{e['reproduce']}` |"
        )
    add("")

    # ------------------------------------------------------------------ #
    add("## 12. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for c in analysis.checks():
        add(f"| `{c['check']}` | {c['expected']} | {c['observed']} | **{'PASS' if c['passed'] else 'FAIL'}** |")
    add("")
    add(f"`tools/decode_payloads verify` re-derives all {s['checks_total']} checks from the read-only image in a few seconds and exits non-zero on any mismatch.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 13. PHASE 04 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Classify each region separately (compressed / encrypted / XOR / swapped / checksummed / raw; coexisting layers) | **PASS** | §3 + `regions[]` in `transform-pipeline.json` (all 16 segments + pre-header tail + non-carves) |")
    add("| Seek matching official/older versions (v1.2.9 vs v1.3.0) and byte-level diffs | **PASS (tooling) / BLOCKED (sample fetch)** | §8: exact official v1.2.9 URL + sandbox TLS egress blocker + working `--reference` / `diff` pipeline tested on synthetic & cross-vendor fixtures |")
    add("| Known plaintext used only with a validation oracle, never unvalidated trial-and-error | **PASS** | §4–5: overdetermined LZMA-header PRNG equations, 61-block `PATTERN_A` / `0x400` boundary, cross-region block map; AES key sweep logged as negative, never used to claim decode |")
    add("| Identify checksums across independent fields/versions; never forge or bypass signatures | **PASS** | §2, §6, §7: 3 MPEG-2 contracts + `!BCV` verified; SPHE contracts cross-verified on Echolink & SDK code; per-entry digests kept unresolved; no writer/re-sealer |")
    add("| Study updater/service tools offline and document transform I/O contracts | **PASS (where obtainable)** | §7: SDK upgrader disassembly contracts (`ptr,len` → uncomplemented MPEG-2; `0xFC` table; `u16+3 strings`; `0x1C` sub-entry); proprietary packer/recovery tool not publicly obtainable, recorded as blocker |")
    add("| Record exact blockers and continue accessible regions | **PASS** | §2–3, §10: accessible container/metadata fully verified; every protected region has requirement + oracle |")
    add("| Deliverable `tools/decode_payloads` | **PASS** | `tools/decode_payloads` + `tools/thdpl/transform.py` (stdlib only) |")
    add("| Deliverable `reports/transform-pipeline.md` | **PASS** | this report + `reports/transform-pipeline.json` |")
    add("| Per-decoded-region input/output hashes, decoder parameters, validation | **PASS** | §9 + `decoded/manifest.{json,csv}`: 0 protected regions claimed decoded; 4 verified slices carry full hashes/parameters/validation; reference LZMA decodes carry exact EOS/length/SHA-256 |")
    add("| Every claimed decoded region reproducible + meaningfully validated | **PASS** | no unvalidated decode is claimed; check `no-unvalidated-decoded-output` |")
    add("| Every inaccessible region listed with precise remaining requirement | **PASS** | §10 blocker table (`blockers[]` in JSON): key/mode, outer stream/IV + inner codec, per-entry digest, v1.2.9 local sample, boot pair, raw-block codec boundary |")
    add("")
    add("## Appendix A — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| CLI / module | `tools/decode_payloads` (`tools/thdpl/transform.py`) |")
    add("| Python | 3.11+ standard library only (`lzma`, `zlib`, `binascii`, `hashlib`, `struct`, `collections`) |")
    add(f"| Input | `{analysis.path}`, `sha256:{analysis.sha256}` (read-only; baseline SHA-256 hard-checked) |")
    add("| Commands | `scan`, `verify`, `checksums`, `regions`, `blocks`, `diff --reference PATH`, `summary` |")
    add("| Committed products | `reports/transform-pipeline.{json,md}`, `decoded/manifest.{json,csv}`, `decoded/verified/*.bin` (<1 KiB total) |")
    add("| Scratch-only tools (not required) | PyCryptodome 4.7.0, Capstone 5.0.7, C CRC/hash batteries under git-ignored `work/` |")
    add("")
    return "\n".join(lines) + "\n"
