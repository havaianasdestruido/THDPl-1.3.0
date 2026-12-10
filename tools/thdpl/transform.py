"""PHASE 04: compression / encryption / obfuscation / integrity-layer analysis.

Standard library only. This module separates three things that earlier phases
deliberately left together:

1. **Verified integrity layers around stored bytes** -- CRC-32/ISO-HDLC in the
   ``!BCV`` trailer (PHASE 01) and CRC-32/MPEG-2 in the ``SPHE15`` main header
   (``+0x08`` range CRC and ``+0xFC`` header CRC) and the ``LOADER`` header
   (``+0x0E`` range CRC). All four are recomputed from the image on every run.
2. **Validated decoded / plaintext regions** -- structures whose stored bytes
   need no cipher transform and whose bounds, tags, length prefixes and/or
   covering CRCs verify, plus a synthetic (non-vendor) LZMA-Alone / MIPS32-LE
   positive-control fixture that exercises the reference SPHE15 decoder
   contract end to end with stdlib :mod:`lzma`.
3. **Inaccessible regions** -- payloads that no stdlib decoder, byte swap or
   single-byte/repeating XOR opens. Each one is classified separately (block-
   structured vs non-repeating high entropy, ``(len - 8) % 16 == 0`` framing,
   covering outer CRC) and carries an explicit blocker: what is missing, what
   has already been ruled out, and what oracle would validate a future decode.

Nothing in this module writes to the firmware image, fabricates plaintext, or
treats high entropy alone as proof of encryption. Repack arithmetic is exposed
only as an in-memory helper (:func:`repack_verified_crcs`) for round-trip
tests; it never re-signs or bypasses unresolved per-module digest fields.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import math
import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .carve import (
    PATTERN_A,
    PATTERN_B,
    SegmentDef,
    SubEntry,
    build_segment_defs,
    ff_padding_after,
    parse_subentries,
)
from .container import DescriptorRecord, find_descriptors, hexs

PHASE = "04"
EVIDENCE_SCHEMA = "thdpl/transform-evidence/v1"
MANIFEST_SCHEMA = "thdpl/decoded-manifest/v1"

#: CRC-32/MPEG-2 parameters (also known as CRC-32/BZIP2 without its final XOR,
#: i.e. poly=0x04C11DB7, init=0xFFFFFFFF, refin=false, refout=false, xorout=0).
CRC32_MPEG2_POLY = 0x04C11DB7
CRC32_MPEG2_INIT = 0xFFFFFFFF
CRC32_MPEG2_CHECK = 0x0376E6E7  # crc32_mpeg2(b"123456789")

MAIN_MAGIC = b"SPHE15"
LOADER_MAGIC = b"LOADER"
MAIN_HEADER_CRC_OFFSET = 0xFC
MAIN_HEADER_AREA_SIZE = 0x2000
LOADER_RECORD_SIZE = 0x80
TRAILER_SIZE = 16
TRAILER_PREFIX = b"\x00" * 8 + b"!BCV"

#: Region groupings used by the per-region transform decision.
PLAINTEXT_SEGMENTS = (
    "descriptor-record@0x0010000",
    "descriptor-record@0x0026400",
    "descriptor-record@0x0080000",
    "loader-record",
    "metadata-block-1",
    "sphe-header-area",
    "container-trailer",
)
ECB_STRUCTURED_SEGMENTS = ("head-block-2", "config-area", "payload-1", "pre-header")
NONREPEATING_OPAQUE_SEGMENTS = (
    "head-block-1",
    "payload-2",
    "mid-payload",
    "payload-3",
    "bulk-tail",
)
OPAQUE_SEGMENTS = NONREPEATING_OPAQUE_SEGMENTS + ECB_STRUCTURED_SEGMENTS
MOD16_EQ_8_SEGMENTS = (
    "head-block-1",
    "payload-2",
    "mid-payload",
    "payload-3",
    "bulk-tail",
    "pre-header",
)

#: 16-byte aligned fills are padding, not cipher-block repetitions.
_FILL_16 = (b"\x00" * 16, b"\xff" * 16)


# --------------------------------------------------------------------------- #
# Small utilities
# --------------------------------------------------------------------------- #


def _u16(data: bytes | bytearray | memoryview, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes | bytearray | memoryview, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def bswap32(value: int) -> int:
    return int.from_bytes((value & 0xFFFFFFFF).to_bytes(4, "little"), "big")


def u32_hex(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08X}"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_hex(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def fast_entropy(data: bytes) -> float:
    """Shannon entropy (bits/byte); ``bytes.count`` avoids a Python byte loop.

    Mathematically identical to ``thdpl.container.entropy`` (up to float
    summation order), but ~50x faster on the 11 MB bulk tail.
    """
    total = len(data)
    if not total:
        return 0.0
    acc = 0.0
    for value in range(256):
        count = data.count(value)
        if count:
            p = count / total
            acc -= p * math.log2(p)
    return acc


# --------------------------------------------------------------------------- #
# CRC-32/MPEG-2 (verified against target calc_crc / rom_parse / check vector)
# --------------------------------------------------------------------------- #


def _build_mpeg2_tables() -> tuple[tuple[int, ...], ...]:
    t0: list[int] = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            if c & 0x80000000:
                c = ((c << 1) ^ CRC32_MPEG2_POLY) & 0xFFFFFFFF
            else:
                c = (c << 1) & 0xFFFFFFFF
        t0.append(c)
    tables = [t0]
    for _ in range(3):
        prev = tables[-1]
        tables.append([((c << 8) & 0xFFFFFFFF) ^ t0[c >> 24] for c in prev])
    return tuple(tuple(t) for t in tables)


_MPEG2_T0, _MPEG2_T1, _MPEG2_T2, _MPEG2_T3 = _build_mpeg2_tables()
CRC32_MPEG2_TABLE: tuple[int, ...] = _MPEG2_T0


def crc32_mpeg2(data: bytes | bytearray | memoryview, init: int = CRC32_MPEG2_INIT) -> int:
    """Table-driven CRC-32/MPEG-2 (slicing-by-4, MSB-first, no final XOR).

    Equivalent to the target routine disassembled in the SPHE15 reference
    firmware (``rec2_main`` ``0x80098620`` / ``rec1_sub0`` ``0x817B7FD0``) and
    ``takitr/mycode:rom_parse/rom_header.cpp:crc32``::

        crc = 0xFFFFFFFF
        for b in data:
            crc = ((crc << 8) & 0xFFFFFFFF) ^ T[((crc >> 24) ^ b) & 0xFF]
        return crc

    Slicing-by-4 processes aligned big-endian 32-bit words four bytes per step
    and handles the 0..3-byte tail with the exact bytewise recurrence.
    """
    if not 0 <= init <= 0xFFFFFFFF:
        raise ValueError(f"init must fit in 32 bits, got {init:#x}")
    view = memoryview(data).cast("B")
    c = init
    t0, t1, t2, t3 = _MPEG2_T0, _MPEG2_T1, _MPEG2_T2, _MPEG2_T3
    aligned = len(view) & ~3
    if aligned:
        for (word,) in struct.iter_unpack(">I", view[:aligned]):
            c ^= word
            c = t3[c >> 24] ^ t2[(c >> 16) & 0xFF] ^ t1[(c >> 8) & 0xFF] ^ t0[c & 0xFF]
    for b in view[aligned:]:
        c = ((c << 8) & 0xFFFFFFFF) ^ t0[((c >> 24) ^ b) & 0xFF]
    return c


def crc32_mpeg2_reference(
    data: bytes | bytearray | memoryview, init: int = CRC32_MPEG2_INIT
) -> int:
    """Direct bytewise recurrence (test oracle for :func:`crc32_mpeg2`)."""
    c = init
    for b in memoryview(data).cast("B"):
        c = ((c << 8) & 0xFFFFFFFF) ^ _MPEG2_T0[((c >> 24) ^ b) & 0xFF]
    return c


def crc32_ieee(data: bytes | bytearray | memoryview) -> int:
    """Reflected CRC-32/ISO-HDLC (``zlib.crc32``; used by the ``!BCV`` trailer)."""
    return zlib.crc32(data) & 0xFFFFFFFF


# --------------------------------------------------------------------------- #
# Plaintext header / metadata structures
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class RtcStamp:
    """Sunmedia packed ``rtc_head`` (``<H5B``: year, mon, day, hour, min, sec)."""

    year: int
    month: int
    day: int
    hour: int
    minute: int
    second: int

    @classmethod
    def parse(cls, raw: bytes) -> "RtcStamp":
        if len(raw) < 7:
            raise ValueError("rtc_head needs 7 bytes")
        return cls(*struct.unpack_from("<H5B", raw, 0))

    @property
    def is_plausible(self) -> bool:
        return (
            2000 <= self.year <= 2099
            and 1 <= self.month <= 12
            and 1 <= self.day <= 31
            and self.hour < 24
            and self.minute < 60
            and self.second < 60
        )

    def iso(self) -> str:
        return (
            f"{self.year:04d}-{self.month:02d}-{self.day:02d}T"
            f"{self.hour:02d}:{self.minute:02d}:{self.second:02d}"
        )

    def as_dict(self) -> dict[str, object]:
        return {"stamp": self.iso(), "plausible": self.is_plausible}


@dataclass(frozen=True)
class NetMetadata:
    """``u16le body_len`` + three NUL-terminated ASCII strings (URL, user, secret)."""

    offset: int
    declared_length: int
    tftp_url: str
    login: str
    secret: str
    body: bytes = field(repr=False)

    @property
    def total_size(self) -> int:
        return self.declared_length + 2

    @property
    def end(self) -> int:
        return self.offset + self.total_size

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "declared_length": self.declared_length,
            "declared_length_hex": hexs(self.declared_length),
            "total_size": self.total_size,
            "tftp_url": self.tftp_url,
            "login": self.login,
            "secret": self.secret,
            "sha256": sha256_hex(self.body),
        }


def parse_net_metadata(data: bytes, offset: int) -> NetMetadata | None:
    """Parse a length-prefixed TFTP credential block; return None if malformed."""
    if offset < 0 or offset + 2 > len(data):
        return None
    declared = _u16(data, offset)
    if not 4 <= declared <= 512 or offset + 2 + declared > len(data):
        return None
    body = data[offset + 2 : offset + 2 + declared]
    if not body.endswith(b"\x00"):
        return None
    parts = body[:-1].split(b"\x00")
    if len(parts) != 3 or any(not part for part in parts):
        return None
    if any(b < 0x20 or b > 0x7E for part in parts for b in part):
        return None
    url, login, secret = (p.decode("ascii") for p in parts)
    if not url.startswith("tftp://"):
        return None
    return NetMetadata(
        offset=offset,
        declared_length=declared,
        tftp_url=url,
        login=login,
        secret=secret,
        body=body,
    )


@dataclass(frozen=True)
class MainHeader:
    """Verified ``SPHE15`` main header (``MAIN_HEAD_t`` core + ``+0x100`` net block)."""

    offset: int
    bootloader_pages: int
    span_start: int
    span_end: int
    stored_span_crc: int
    computed_span_crc: int
    file_len: int
    rtc: RtcStamp
    oui_hex: str
    sw_model: int
    sw_version: int
    hw_model: int
    hw_version: int
    demux_bytes_hex: str
    stored_header_crc: int
    computed_header_crc: int
    net: NetMetadata | None
    area_size: int
    ff_tail_start: int

    @property
    def span_verified(self) -> bool:
        return self.stored_span_crc == self.computed_span_crc

    @property
    def header_verified(self) -> bool:
        return self.stored_header_crc == self.computed_header_crc

    @property
    def extent_self_consistent(self) -> bool:
        return self.span_start + self.file_len == self.span_end == self.offset

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "area_size": hexs(self.area_size),
            "bootloader_pages": self.bootloader_pages,
            "span_start": hexs(self.span_start),
            "file_len": hexs(self.file_len),
            "file_len_dec": self.file_len,
            "span_end": hexs(self.span_end),
            "extent_self_consistent": self.extent_self_consistent,
            "span_crc_field": "SPHE+0x08 (u32le)",
            "stored_span_crc": u32_hex(self.stored_span_crc),
            "computed_span_crc": u32_hex(self.computed_span_crc),
            "span_verified": self.span_verified,
            "header_crc_field": "SPHE+0xFC (u32le over SPHE[0:0xFC])",
            "stored_header_crc": u32_hex(self.stored_header_crc),
            "computed_header_crc": u32_hex(self.computed_header_crc),
            "header_verified": self.header_verified,
            "main_rtc": self.rtc.as_dict(),
            "oui_hex": self.oui_hex,
            "sw_model": self.sw_model,
            "sw_version": self.sw_version,
            "hw_model": self.hw_model,
            "hw_version": self.hw_version,
            "demux_bytes_hex": self.demux_bytes_hex,
            "net_metadata": self.net.as_dict() if self.net else None,
            "ff_tail_start_rel": hexs(self.ff_tail_start - self.offset),
        }


@dataclass(frozen=True)
class LoaderHeader:
    """Verified ``LOADER`` header (``LOADER_HEAD_t`` core, ``0x80`` bytes)."""

    offset: int
    record_size: int
    main_ver: int
    sub_ver: int
    app_ver: int
    bootloader_type: int
    stored_span_crc: int
    computed_span_crc: int
    file_len: int
    span_start: int
    rtc: RtcStamp
    oui_hex: str
    sw_model: int
    hw_model: int
    hw_version: int
    demux_bytes: tuple[int, ...]
    hwinfo_marker_hex: str

    @property
    def span_end(self) -> int:
        return self.offset

    @property
    def span_verified(self) -> bool:
        return self.stored_span_crc == self.computed_span_crc

    @property
    def extent_self_consistent(self) -> bool:
        return self.span_start + self.file_len == self.offset

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "record_size": hexs(self.record_size),
            "main_ver": self.main_ver,
            "sub_ver": self.sub_ver,
            "app_ver": self.app_ver,
            "bootloader_type": self.bootloader_type,
            "span_start": hexs(self.span_start),
            "file_len": hexs(self.file_len),
            "file_len_dec": self.file_len,
            "span_end": hexs(self.span_end),
            "extent_self_consistent": self.extent_self_consistent,
            "span_crc_field": "LOADER+0x0E (u32le over [span_start : LOADER])",
            "stored_span_crc": u32_hex(self.stored_span_crc),
            "computed_span_crc": u32_hex(self.computed_span_crc),
            "span_verified": self.span_verified,
            "loader_rtc": self.rtc.as_dict(),
            "oui_hex": self.oui_hex,
            "sw_model": self.sw_model,
            "hw_model": self.hw_model,
            "hw_version": self.hw_version,
            "demux_bytes": list(self.demux_bytes),
            "hwinfo_marker_hex": self.hwinfo_marker_hex,
        }


@dataclass(frozen=True)
class TrailerCheck:
    offset: int
    magic_ok: bool
    stored_crc: int
    computed_crc: int

    @property
    def verified(self) -> bool:
        return self.magic_ok and self.stored_crc == self.computed_crc

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "covered_range": f"[{hexs(0)}, {hexs(self.offset)})",
            "algorithm": "CRC-32/ISO-HDLC (zlib.crc32), stored big-endian at size-4",
            "magic_ok": self.magic_ok,
            "stored_crc": u32_hex(self.stored_crc),
            "computed_crc": u32_hex(self.computed_crc),
            "verified": self.verified,
        }


def find_main_header(data: bytes, *, area_size: int = MAIN_HEADER_AREA_SIZE) -> MainHeader | None:
    """Locate and CRC-verify ``SPHE15`` without hard-coding its file offset.

    Cheap structural filters run before either CRC: ``bsz = u16le(+6)`` must be
    non-zero and ``bsz * 0x1000 + u32le(+0x0C)`` must equal the header's own
    file offset (the main region ends where its header begins). Only a
    candidate that passes those checks and the 0xFC-byte header CRC pays for
    the multi-megabyte span CRC.
    """
    limit = max(0, len(data) - TRAILER_SIZE) if len(data) >= TRAILER_SIZE else len(data)
    for match in re.finditer(re.escape(MAIN_MAGIC), data[:limit]):
        off = match.start()
        if off % 0x1000 or off + area_size > len(data):
            continue
        pages = _u16(data, off + 6)
        file_len = _u32(data, off + 0x0C)
        span_start = pages * 0x1000
        span_end = span_start + file_len
        if pages == 0 or file_len == 0 or span_end != off:
            continue
        stored_hdr = _u32(data, off + MAIN_HEADER_CRC_OFFSET)
        computed_hdr = crc32_mpeg2(data[off : off + MAIN_HEADER_CRC_OFFSET])
        if stored_hdr != computed_hdr:
            continue
        stored_span = _u32(data, off + 8)
        computed_span = crc32_mpeg2(data[span_start:span_end])
        net = parse_net_metadata(data, off + 0x100)
        tail_rel = net.total_size + 0x100 if net else area_size
        pos = off + tail_rel
        while pos < off + area_size and data[pos] == 0xFF:
            pos += 1
        ff_tail = pos
        return MainHeader(
            offset=off,
            bootloader_pages=pages,
            span_start=span_start,
            span_end=span_end,
            stored_span_crc=stored_span,
            computed_span_crc=computed_span,
            file_len=file_len,
            rtc=RtcStamp.parse(data[off + 0x10 : off + 0x17]),
            oui_hex=data[off + 0x17 : off + 0x1A].hex(),
            sw_model=_u16(data, off + 0x1A),
            sw_version=_u16(data, off + 0x1C),
            hw_model=_u16(data, off + 0x1E),
            hw_version=_u16(data, off + 0x20),
            demux_bytes_hex=data[off + 0x52 : off + 0x57].hex(),
            stored_header_crc=stored_hdr,
            computed_header_crc=computed_hdr,
            net=net,
            area_size=area_size,
            ff_tail_start=ff_tail,
        )
    return None


def find_loader_header(
    data: bytes,
    record_offsets: Iterable[int],
    *,
    before: int | None = None,
) -> LoaderHeader | None:
    """Locate ``LOADER`` whose ``file_len`` reaches back to a descriptor record
    and whose unaligned ``+0x0E`` MPEG-2 CRC verifies over that stored span."""
    known_records = set(record_offsets)
    stop = len(data) if before is None else min(before, len(data))
    for match in re.finditer(re.escape(LOADER_MAGIC), data[:stop]):
        off = match.start()
        if off % 4 or off + LOADER_RECORD_SIZE > len(data):
            continue
        file_len = _u32(data, off + 0x12)
        span_start = off - file_len
        if file_len == 0 or span_start not in known_records:
            continue
        stored = _u32(data, off + 0x0E)
        computed = crc32_mpeg2(data[span_start:off])
        if stored != computed:
            continue
        main_ver, sub_ver, app_ver, bl_type = struct.unpack_from("<hhhH", data, off + 6)
        size = LOADER_RECORD_SIZE
        if ff_padding_after(data, off + size) == 0:
            # Only accept a full 0x80 record when its end is a justified
            # boundary (erased flash or next section).
            continue
        return LoaderHeader(
            offset=off,
            record_size=size,
            main_ver=main_ver,
            sub_ver=sub_ver,
            app_ver=app_ver,
            bootloader_type=bl_type,
            stored_span_crc=stored,
            computed_span_crc=computed,
            file_len=file_len,
            span_start=span_start,
            rtc=RtcStamp.parse(data[off + 0x16 : off + 0x1D]),
            oui_hex=data[off + 0x1D : off + 0x20].hex(),
            sw_model=_u16(data, off + 0x20),
            hw_model=_u16(data, off + 0x22),
            hw_version=_u16(data, off + 0x24),
            demux_bytes=tuple(data[off + 0x26 : off + 0x2B]),
            hwinfo_marker_hex=data[off + 0x2B : off + 0x30].hex(),
        )
    return None


def check_trailer(data: bytes) -> TrailerCheck:
    if len(data) < TRAILER_SIZE:
        return TrailerCheck(offset=max(0, len(data)), magic_ok=False, stored_crc=0, computed_crc=0)
    off = len(data) - TRAILER_SIZE
    magic_ok = data[off : off + 12] == TRAILER_PREFIX
    stored = struct.unpack_from(">I", data, off + 12)[0]
    return TrailerCheck(
        offset=off,
        magic_ok=magic_ok,
        stored_crc=stored,
        computed_crc=crc32_ieee(data[:off]),
    )


@dataclass(frozen=True)
class CrcPatch:
    field: str
    offset: int
    old_value: int
    new_value: int
    endian: str

    @property
    def changed(self) -> bool:
        return self.old_value != self.new_value

    def as_dict(self) -> dict[str, object]:
        return {
            "field": self.field,
            "offset": hexs(self.offset),
            "old": u32_hex(self.old_value),
            "new": u32_hex(self.new_value),
            "endian": self.endian,
            "changed": self.changed,
        }


@dataclass(frozen=True)
class RepackResult:
    image: bytearray = field(repr=False)
    patches: tuple[CrcPatch, ...]
    unresolved_note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "patches": [p.as_dict() for p in self.patches],
            "changed_fields": [p.field for p in self.patches if p.changed],
            "unresolved_note": self.unresolved_note,
        }


def repack_verified_crcs(
    image: bytes | bytearray,
    *,
    main_offset: int,
    loader_offset: int,
) -> RepackResult:
    """Recompute the four *solved* outer CRCs on an in-memory copy, in dependency order.

    Order (matching ``rom_parse/rom_header.cpp`` plus the outer ``!BCV``):

    1. ``LOADER+0x0E`` <- MPEG-2 over ``[loader_off - LOADER.file_len : loader_off]``
    2. ``SPHE+0x08``  <- MPEG-2 over ``[bsz*0x1000 : main_off]``
    3. ``SPHE+0xFC``  <- MPEG-2 over ``SPHE[0:0xFC]`` (covers the updated ``+0x08``)
    4. ``size-4``     <- big-endian IEEE CRC-32 over ``[0 : size-16]``

    This is a test/research helper for scratch buffers only: it never writes a
    file, and it deliberately refuses to guess the unresolved per-descriptor
    ``+0x00`` / sub-entry ``+0x08`` words or any signature.
    """
    if len(image) < TRAILER_SIZE:
        raise ValueError("image shorter than the 16-byte trailer")
    buf = bytearray(image)  # always copy; caller's bytes/bytearray stays untouched
    trailer_off = len(buf) - TRAILER_SIZE
    if buf[trailer_off : trailer_off + 12] != TRAILER_PREFIX:
        raise ValueError("missing 8x00 + '!BCV' trailer prefix")
    if buf[main_offset : main_offset + 6] != MAIN_MAGIC:
        raise ValueError(f"no SPHE15 tag at {hexs(main_offset)}")
    if buf[loader_offset : loader_offset + 6] != LOADER_MAGIC:
        raise ValueError(f"no LOADER tag at {hexs(loader_offset)}")

    patches: list[CrcPatch] = []

    def put(field_name: str, off: int, value: int, endian: str) -> None:
        old = int.from_bytes(buf[off : off + 4], endian)
        buf[off : off + 4] = (value & 0xFFFFFFFF).to_bytes(4, endian)
        patches.append(CrcPatch(field_name, off, old, value & 0xFFFFFFFF, endian))

    ldr_start = loader_offset - _u32(buf, loader_offset + 0x12)
    if ldr_start < 0:
        raise ValueError("LOADER.file_len underflows the image")
    put("LOADER+0x0E", loader_offset + 0x0E, crc32_mpeg2(buf[ldr_start:loader_offset]), "little")

    main_start = _u16(buf, main_offset + 6) * 0x1000
    if main_start > main_offset:
        raise ValueError("SPHE bootloader_pages places main span past SPHE header")
    put("SPHE+0x08", main_offset + 0x08, crc32_mpeg2(buf[main_start:main_offset]), "little")
    put(
        "SPHE+0xFC",
        main_offset + MAIN_HEADER_CRC_OFFSET,
        crc32_mpeg2(buf[main_offset : main_offset + MAIN_HEADER_CRC_OFFSET]),
        "little",
    )
    put("!BCV-crc32be", len(buf) - 4, crc32_ieee(buf[:trailer_off]), "big")

    return RepackResult(
        image=buf,
        patches=tuple(patches),
        unresolved_note=(
            "Outer CRCs only: descriptor +0x00 and sub-entry +0x08 digests remain "
            "unresolved, and no authenticity signature is generated or bypassed."
        ),
    )


# --------------------------------------------------------------------------- #
# LZMA-Alone decoder contract + synthetic positive control
# --------------------------------------------------------------------------- #

LZMA_ALONE_HEADER_SIZE = 13
LZMA_SIZE_UNKNOWN = 0xFFFFFFFFFFFFFFFF
DEFAULT_MAX_OUTPUT = 64 * 1024 * 1024


@dataclass(frozen=True)
class LzmaAloneParams:
    props_byte: int
    lc: int
    lp: int
    pb: int
    dict_size: int
    declared_size: int | None  # None when the stream stores 0xFFFFFFFFFFFFFFFF

    def as_dict(self) -> dict[str, object]:
        return {
            "format": "lzma.FORMAT_ALONE (5-byte props + u32le dict + u64le size)",
            "props_byte": f"0x{self.props_byte:02X}",
            "lc": self.lc,
            "lp": self.lp,
            "pb": self.pb,
            "dict_size": self.dict_size,
            "dict_size_hex": hexs(self.dict_size),
            "declared_size": self.declared_size if self.declared_size is not None else "unknown (u64 -1)",
        }


def parse_lzma_alone_header(blob: bytes) -> tuple[LzmaAloneParams | None, str]:
    """Validate the 13-byte LZMA-Alone header; return ``(params, reason)``."""
    if len(blob) < LZMA_ALONE_HEADER_SIZE:
        return None, f"rejected: {len(blob)} bytes < 13-byte LZMA-Alone header"
    props = blob[0]
    if props >= 9 * 5 * 5:
        return None, f"rejected: first byte 0x{props:02X} >= 225 is not a valid (pb*5+lp)*9+lc property"
    lc = props % 9
    rest = props // 9
    lp = rest % 5
    pb = rest // 5
    if lc + lp > 4:
        # liblzma rejects lc+lp > 4 even though props < 225 can encode it.
        return None, f"rejected: LZMA1 lc+lp={lc}+{lp} > 4 (props 0x{props:02X})"
    dict_size = _u32(blob, 1)
    raw_size = struct.unpack_from("<Q", blob, 5)[0]
    declared = None if raw_size == LZMA_SIZE_UNKNOWN else raw_size
    return LzmaAloneParams(props, lc, lp, pb, dict_size, declared), "valid LZMA-Alone header"


@dataclass(frozen=True)
class LzmaDecodeResult:
    accepted: bool
    reason: str
    params: LzmaAloneParams | None
    output: bytes = field(default=b"", repr=False)
    trailing_bytes: int = 0

    @property
    def output_size(self) -> int:
        return len(self.output)

    def as_dict(self, *, include_digests: bool = True) -> dict[str, object]:
        out: dict[str, object] = {
            "accepted": self.accepted,
            "reason": self.reason,
            "parameters": self.params.as_dict() if self.params else None,
            "trailing_bytes": self.trailing_bytes,
        }
        if self.accepted:
            out["output_size"] = len(self.output)
            out["output_size_hex"] = hexs(len(self.output))
            if include_digests:
                out["sha256"] = sha256_hex(self.output)
                out["md5"] = md5_hex(self.output)
        return out


def decode_lzma_alone(blob: bytes, *, max_output: int = DEFAULT_MAX_OUTPUT) -> LzmaDecodeResult:
    """Strict stdlib LZMA-Alone decode.

    Acceptance requires all of: valid header, complete end-of-stream, zero
    trailing bytes, output within ``max_output``, and (when the header declares
    an uncompressed size) exact equality with the produced byte count. A bare
    ``lzma.decompress`` that ignores truncation or trailing flash padding is
    *not* accepted as validation.
    """
    params, header_reason = parse_lzma_alone_header(blob)
    if params is None:
        return LzmaDecodeResult(False, header_reason, None)
    if params.declared_size is not None and params.declared_size > max_output:
        return LzmaDecodeResult(
            False,
            f"rejected: declared size {params.declared_size} exceeds cap {max_output}",
            params,
        )
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    chunks: list[bytes] = []
    produced = 0
    try:
        chunk = dec.decompress(blob, max_length=max_output + 1)
        chunks.append(chunk)
        produced += len(chunk)
        while not dec.eof and not dec.needs_input and produced <= max_output:
            chunk = dec.decompress(b"", max_length=max_output + 1 - produced)
            if not chunk:
                break
            chunks.append(chunk)
            produced += len(chunk)
    except lzma.LZMAError as exc:
        return LzmaDecodeResult(False, f"rejected: LZMAError: {exc}", params)

    trailing = len(dec.unused_data)
    if produced > max_output:
        return LzmaDecodeResult(False, f"rejected: output exceeds cap {max_output}", params, trailing_bytes=trailing)
    if not dec.eof:
        return LzmaDecodeResult(
            False, "rejected: truncated stream (no end-of-stream / size completion)", params, trailing_bytes=trailing
        )
    out = b"".join(chunks)
    if trailing:
        return LzmaDecodeResult(
            False,
            f"rejected: complete stream followed by {trailing} trailing bytes (not an exact stored span)",
            params,
            output=out,
            trailing_bytes=trailing,
        )
    if params.declared_size is not None and len(out) != params.declared_size:
        return LzmaDecodeResult(
            False,
            f"rejected: header declares {params.declared_size} bytes, decoder produced {len(out)}",
            params,
            output=out,
        )
    size_note = (
        f"declared size {len(out)} matched" if params.declared_size is not None else f"unknown-size EOS at {len(out)} bytes"
    )
    return LzmaDecodeResult(
        True,
        f"accepted: complete LZMA-Alone stream, {size_note}, 0 trailing bytes",
        params,
        output=out,
    )


def with_known_lzma_size(blob: bytes, unpacked_size: int) -> bytes:
    """Rewrite an unknown-size LZMA-Alone header to the known-size SDK form.

    Sunmedia's reference streams store ``u64le(unpacked_size)`` at bytes 5..12
    (e.g. ``5d 00 00 80 00 <u64le size>``); ``lzma.compress`` writes ``u64 -1``.
    Both forms are valid FORMAT_ALONE and tested by :func:`decode_lzma_alone`.
    """
    if len(blob) < LZMA_ALONE_HEADER_SIZE:
        raise ValueError("LZMA-Alone stream shorter than 13 bytes")
    return blob[:5] + struct.pack("<Q", unpacked_size) + blob[LZMA_ALONE_HEADER_SIZE:]


def encode_lzma_alone(plain: bytes, *, dict_size: int = 1 << 23, known_size: bool = True) -> bytes:
    """Deterministic stdlib LZMA1 encoder using the reference lc=3/lp=0/pb=2."""
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": 3, "lp": 0, "pb": 2}]
    packed = lzma.compress(plain, format=lzma.FORMAT_ALONE, filters=filters)
    return with_known_lzma_size(packed, len(plain)) if known_size else packed


#: Hand-assembled MIPS32 LE words for the synthetic fixture (no vendor bytes).
#: addiu sp,sp,-0x20 ; sw ra,0x1c(sp) ; sw s0,0x18(sp) ; lui v0,0x0376 ;
#: ori v0,v0,0xe6e7  ; lw s0,0x18(sp)  ; lw ra,0x1c(sp)  ; jr ra ; addiu sp,sp,0x20
FIXTURE_PROLOGUE_WORDS = (
    0x27BDFFE0,
    0xAFBF001C,
    0xAFB00018,
    0x3C020376,
    0x3442E6E7,
)
FIXTURE_EPILOGUE_WORDS = (
    0x8FB00018,
    0x8FBF001C,
    0x03E00008,
    0x27BD0020,
)
FIXTURE_BANNER = b"THDPL04-SYNTHETIC-MIPS32LE-NOT-VENDOR-CODE\x00"


def build_synthetic_mips_payload() -> bytes:
    """Deterministic 2 KiB MIPS32-LE positive-control buffer (synthetic only)."""
    body = bytearray()
    body.extend(struct.pack("<5I", *FIXTURE_PROLOGUE_WORDS))
    # Eight iterations of the table-driven CRC step shape (xor/srl/andi/sll/lbu),
    # encoded as immediate/register words so the fixture has real LE opcodes.
    loop_words = (
        0x8C840000,  # lw   a0, 0(a0)   (illustrative data load in fixture body)
        0x00021402,  # srl  v0, v0, 16
        0x304200FF,  # andi v0, v0, 0xff
        0x00621026,  # xor  v0, v1, v0
        0x00031100,  # sll  v0, v1, 4
        0x00431021,  # addu v0, v0, v1
        0x24630001,  # addiu v1, v1, 1
        0x00000000,  # nop
    )
    body.extend(struct.pack("<8I", *loop_words))
    body.extend(struct.pack("<4I", *FIXTURE_EPILOGUE_WORDS))
    # 0x80-aligned data/banner section + a 256-byte synthetic table + zero pad.
    body.extend(b"\x00" * (0x80 - len(body)))
    body.extend(FIXTURE_BANNER)
    body.extend(struct.pack("<I", CRC32_MPEG2_CHECK))
    body.extend(b"\x00" * (0x100 - len(body)))
    # Synthetic non-zero table (never all-zero, so LZMA compresses realistically).
    for i in range(64):
        body.extend(struct.pack("<I", (CRC32_MPEG2_TABLE[(i * 4) & 0xFF] ^ (i * 0x01010101)) & 0xFFFFFFFF))
    body.extend(b"\x00" * (0x800 - len(body)))
    return bytes(body)


def validate_synthetic_mips_payload(buf: bytes) -> list[str]:
    """Structural checks for the synthetic fixture; empty list means valid."""
    problems: list[str] = []
    if len(buf) != 0x800 or len(buf) % 4:
        problems.append(f"length {len(buf):#x} != 0x800 or not 4-byte aligned")
    if len(buf) >= 20 and struct.unpack_from("<5I", buf, 0) != FIXTURE_PROLOGUE_WORDS:
        problems.append("MIPS32 LE prologue / CRC-32/MPEG-2 check constant words differ")
    if len(buf) >= 68 and struct.unpack_from("<4I", buf, 52) != FIXTURE_EPILOGUE_WORDS:
        problems.append("MIPS32 LE epilogue / delay slot differs")
    if FIXTURE_BANNER not in buf:
        problems.append("synthetic fixture banner missing")
    if len(buf) >= 0x84 and _u32(buf, 0x80 + len(FIXTURE_BANNER)) != CRC32_MPEG2_CHECK:
        problems.append("embedded CRC-32/MPEG-2 check value 0x0376E6E7 missing")
    return problems


# --------------------------------------------------------------------------- #
# Fast per-region probes: stdlib compressors, block structure, stored digests
# --------------------------------------------------------------------------- #


def probe_stdlib_compressors(blob: bytes) -> dict[str, str]:
    """Focused stdlib compressor probes at offset 0 of a region.

    For large regions a 1 MiB prefix is enough for every framed format's
    header check; ``lzma-alone-strict`` runs the full strict header/stream
    contract on that prefix as well (all target opaque regions fail at the
    property byte or header/stream check, never by truncation into a positive).
    """
    sample = blob[: 1 << 20]
    out: dict[str, str] = {}
    for label, wbits in (("zlib", 15), ("gzip", 31)):
        try:
            dec = zlib.decompressobj(wbits)
            produced = dec.decompress(sample, 1 << 20)
            if dec.eof and produced and len(dec.unused_data) < 0.5 * len(sample):
                out[label] = f"candidate ({len(produced)} B produced) -- requires strict validation"
            elif dec.eof and produced:
                out[label] = f"rejected (ends early with {len(dec.unused_data)} trailing bytes)"
            else:
                out[label] = "rejected (no complete stream at offset 0)"
        except zlib.error as exc:
            out[label] = f"rejected ({exc})"
    try:
        dec = zlib.decompressobj(-15)
        produced = dec.decompress(sample, 1 << 20)
        consumed = len(sample) - len(dec.unused_data)
        if dec.eof and produced and consumed >= 0.5 * len(sample):
            out["raw-deflate"] = f"candidate ({len(produced)} B from {consumed} B) -- requires validation"
        elif dec.eof and produced:
            out["raw-deflate"] = f"rejected (accidental {len(produced)} B stream after {consumed} input bytes)"
        elif produced:
            out["raw-deflate"] = "rejected (no end-of-stream marker)"
        else:
            out["raw-deflate"] = "rejected (no output / no end-of-stream)"
    except zlib.error as exc:
        out["raw-deflate"] = f"rejected ({exc})"
    try:
        dec = bz2.BZ2Decompressor()
        produced = dec.decompress(sample, 1 << 20)
        out["bzip2"] = (
            f"candidate ({len(produced)} B) -- requires validation"
            if dec.eof and produced
            else "rejected (no complete bzip2 stream)"
        )
    except OSError as exc:
        out["bzip2"] = f"rejected ({exc})"
    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        produced = dec.decompress(sample, 1 << 20)
        out["xz"] = (
            f"candidate ({len(produced)} B) -- requires validation"
            if dec.eof and produced and not dec.unused_data
            else "rejected (no complete xz stream at offset 0)"
        )
    except lzma.LZMAError as exc:
        out["xz"] = f"rejected ({exc})"
    strict = decode_lzma_alone(sample)
    out["lzma-alone-strict"] = strict.reason
    return out


def any_compressor_candidate(probes: dict[str, str]) -> bool:
    return any(verdict.startswith("accepted") or verdict.startswith("candidate") for verdict in probes.values())


def analyse_blocks(blob: bytes, *, file_offset: int) -> dict[str, object]:
    """Single-pass 16-byte aligned census + PATTERN_A runs + PATTERN_B offsets.

    ``repeated_distinct`` matches ``carve.block_census`` (16-aligned blocks,
    excluding ``00*16`` and ``ff*16`` fills). Unaligned occurrences of
    PATTERN_A/B cannot occur here without crossing an aligned block, and whole-
    image counts are checked separately.
    """
    nblocks = len(blob) // 16
    counts: Counter[bytes] = Counter()
    pa_runs: list[dict[str, object]] = []
    pb_offsets: list[int] = []
    pa_count = 0
    run_start: int | None = None
    run_len = 0
    for idx in range(nblocks):
        base = idx * 16
        blk = blob[base : base + 16]
        counts[blk] += 1
        if blk == PATTERN_A:
            pa_count += 1
            if run_start is None:
                run_start, run_len = base, 1
            else:
                run_len += 1
        else:
            if run_start is not None and run_len >= 2:
                pa_runs.append(
                    {
                        "rel_offset": hexs(run_start),
                        "file_offset": hexs(file_offset + run_start),
                        "blocks": run_len,
                    }
                )
            run_start, run_len = None, 0
        if blk == PATTERN_B:
            pb_offsets.append(base)
    if run_start is not None and run_len >= 2:
        pa_runs.append(
            {
                "rel_offset": hexs(run_start),
                "file_offset": hexs(file_offset + run_start),
                "blocks": run_len,
            }
        )
    repeated = {b: c for b, c in counts.items() if c > 1 and b not in _FILL_16}
    other_repeated = {b: c for b, c in repeated.items() if b not in (PATTERN_A, PATTERN_B)}
    top = sorted(repeated.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    return {
        "blocks": nblocks,
        "distinct": len(counts),
        "repeated_distinct": len(repeated),
        "other_repeated_distinct": len(other_repeated),
        "max_other_repeat": max(other_repeated.values()) if other_repeated else 0,
        "pattern_a_blocks": pa_count,
        "pattern_a_runs_ge2": pa_runs,
        "pattern_b_blocks": len(pb_offsets),
        "pattern_b_first_rel": hexs(pb_offsets[0]) if pb_offsets else None,
        "pattern_b_last_rel": hexs(pb_offsets[-1]) if pb_offsets else None,
        "length_mod_16": len(blob) % 16,
        "len_minus_8_mod_16_zero": len(blob) >= 8 and (len(blob) - 8) % 16 == 0,
        "top": [{"block_hex": b.hex(), "count": c} for b, c in top],
    }


def audit_stored_digest(blob: bytes, expected: int) -> dict[str, object]:
    """Test the solved CRCs (and byte-order complements) on one stored payload."""
    mpeg2 = crc32_mpeg2(blob)
    ieee = crc32_ieee(blob)
    mpeg2_zero = crc32_mpeg2(blob, init=0) if len(blob) <= (2 << 20) else None
    candidates = {
        "crc32_mpeg2_le": mpeg2,
        "crc32_mpeg2_be": bswap32(mpeg2),
        "crc32_iso_hdlc_le": ieee,
        "crc32_iso_hdlc_be": bswap32(ieee),
    }
    if mpeg2_zero is not None:
        candidates["crc32_mpeg2_init0_le"] = mpeg2_zero
    matches = [name for name, val in candidates.items() if val == expected]
    return {
        "expected": u32_hex(expected),
        "verified": bool(matches),
        "matched": matches,
        "observed": {name: u32_hex(val) for name, val in candidates.items()},
    }


# --------------------------------------------------------------------------- #
# Region classification, outputs and blockers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DecodedArtifact:
    """A materialised file under ``decoded/`` (only validated outputs)."""

    name: str
    region: str
    relpath: str
    payload: bytes = field(repr=False)
    transform: str
    decoder_params: dict[str, object]
    validation: str
    confidence: str
    source_offset: int | None
    source_length: int | None

    @property
    def size(self) -> int:
        return len(self.payload)

    @property
    def sha256(self) -> str:
        return sha256_hex(self.payload)

    @property
    def md5(self) -> str:
        return md5_hex(self.payload)


@dataclass(frozen=True)
class RegionResult:
    definition: SegmentDef
    classification: str
    status: str  # "decoded-verified" | "inaccessible"
    transform: str
    confidence: str
    entropy: float
    input_sha256: str
    input_md5: str
    integrity_coverage: tuple[str, ...]
    stored_range_authenticated: bool
    probes: dict[str, str]
    blocks: dict[str, object]
    digest_audit: dict[str, object] | None
    validation: str
    output: str
    output_size: int | None
    output_sha256: str | None
    output_md5: str | None
    decoder_params: dict[str, object]
    blocker_id: str | None
    note: str

    def as_dict(self) -> dict[str, object]:
        d = self.definition
        return {
            "region": d.name,
            "offset": hexs(d.offset),
            "offset_dec": d.offset,
            "length": hexs(d.length),
            "length_dec": d.length,
            "end": hexs(d.end),
            "kind": d.kind,
            "parent": d.parent,
            "subentry": d.subentry,
            "load_addr": f"0x{d.load_addr:08X}" if d.load_addr is not None else None,
            "unpacked": hexs(d.unpacked) if d.unpacked is not None else None,
            "classification": self.classification,
            "status": self.status,
            "confidence": self.confidence,
            "transform": self.transform,
            "entropy": round(self.entropy, 4),
            "input_sha256": self.input_sha256,
            "input_md5": self.input_md5,
            "integrity_coverage": list(self.integrity_coverage),
            "stored_range_authenticated": self.stored_range_authenticated,
            "compressor_probes": self.probes,
            "blocks16": self.blocks,
            "per_module_digest": self.digest_audit,
            "validation": self.validation,
            "output": self.output,
            "output_size": self.output_size,
            "output_sha256": self.output_sha256,
            "output_md5": self.output_md5,
            "decoder_params": self.decoder_params,
            "blocker_id": self.blocker_id,
            "note": self.note,
        }


# --------------------------------------------------------------------------- #
# Top-level analysis
# --------------------------------------------------------------------------- #


class TransformAnalysis:
    """Reproducible PHASE 04 analysis over one verified firmware image."""

    def __init__(self, *, data: bytes, path: str, sha256: str) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.records: list[DescriptorRecord] = []
        self.subentries_by_record: dict[int, list[SubEntry]] = {}
        self.segment_defs: list[SegmentDef] = []
        self.trailer: TrailerCheck | None = None
        self.main_header: MainHeader | None = None
        self.loader_header: LoaderHeader | None = None
        self.metadata_copy: NetMetadata | None = None
        self.regions: list[RegionResult] = []
        self.artifacts: list[DecodedArtifact] = []
        self.gaps: list[dict[str, object]] = []
        self.blockers: list[dict[str, object]] = []
        self.digest_audits: list[dict[str, object]] = []
        self.whole_image_patterns: dict[str, object] = {}
        self.fixture: dict[str, object] = {}
        self.reference_contracts: list[dict[str, object]] = []
        self.tool_findings: list[dict[str, object]] = []
        self.evidence: list[dict[str, object]] = []
        self._analysed = False

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "TransformAnalysis":
        if self._analysed:
            return self
        data = self.data
        self.trailer = check_trailer(data)
        self.records = find_descriptors(data)
        for rec in self.records:
            entries, _, _ = parse_subentries(data, rec.offset, rec.header_size)
            self.subentries_by_record[rec.offset] = entries
        self.segment_defs = build_segment_defs(data, self.records, self.subentries_by_record)
        self.main_header = find_main_header(data)
        before = self.main_header.offset if self.main_header else None
        self.loader_header = find_loader_header(
            data, (r.offset for r in self.records), before=before
        )

        self._analyse_whole_image_patterns()
        self._build_fixture()
        self._classify_regions()
        self._map_gaps()
        self._build_blockers()
        self._record_external_contracts()
        self._build_evidence()
        self._analysed = True
        return self

    # -- whole-image block checks ------------------------------------------ #

    def _analyse_whole_image_patterns(self) -> None:
        data = self.data
        a0, a1 = PATTERN_A[:8], PATTERN_A[8:]
        half0 = half1 = paired = unaligned_half = 0
        # All PATTERN_A occurrences anywhere (any phase).
        pa_all = [m.start() for m in re.finditer(re.escape(PATTERN_A), data)]
        pa_mod16 = sorted({off % 16 for off in pa_all})
        # Count 8-byte-aligned halves to test whether PATTERN_A could be two
        # independent 64-bit blocks rather than one 128-bit block.
        for off in range(0, len(data) - 15, 8):
            h0 = data[off : off + 8] == a0
            h1 = data[off + 8 : off + 16] == a1
            if h0:
                half0 += 1
                if off % 16:
                    unaligned_half += 1
            if h1:
                half1 += 1
            if h0 and h1:
                paired += 1
        pb_all = [m.start() for m in re.finditer(re.escape(PATTERN_B), data)]
        pb_info: dict[str, object] = {"count": len(pb_all)}
        if pb_all:
            rec_base = pb_all[0] - 0x10
            lanes: Counter[int] = Counter((off - rec_base) % 0x30 for off in pb_all)
            rec_indices = sorted({(off - rec_base) // 0x30 for off in pb_all})
            pb_info = {
                "count": len(pb_all),
                "first_file_offset": hexs(pb_all[0]),
                "last_file_offset": hexs(pb_all[-1]),
                "all_mod16_zero": all(off % 16 == 0 for off in pb_all),
                "record_base_file_offset": hexs(rec_base),
                "record_stride": "0x30",
                "lane_counts": {hexs(lane): lanes[lane] for lane in sorted(lanes)},
                "record_index_span": [rec_indices[0], rec_indices[-1]],
                "records_in_span": rec_indices[-1] - rec_indices[0] + 1,
            }
        self.whole_image_patterns = {
            "pattern_a_hex": PATTERN_A.hex(),
            "pattern_a_total": len(pa_all),
            "pattern_a_alignment_phases": pa_mod16,
            "pattern_a_half0_8byte_aligned": half0,
            "pattern_a_half1_8byte_aligned": half1,
            "pattern_a_paired_halves": paired,
            "pattern_a_unaligned16_half0": unaligned_half,
            "pattern_b_hex": PATTERN_B.hex(),
            "pattern_b": pb_info,
        }

    # -- synthetic positive control ---------------------------------------- #

    def _build_fixture(self) -> None:
        plain = build_synthetic_mips_payload()
        packed = encode_lzma_alone(plain, dict_size=1 << 23, known_size=True)
        res = decode_lzma_alone(packed)
        problems = validate_synthetic_mips_payload(res.output) if res.accepted else ["decode rejected"]
        roundtrip = res.accepted and res.output == plain and not problems
        params_dict = res.params.as_dict() if res.params else {}
        art_packed = DecodedArtifact(
            name="synthetic-lzma-mips-fixture.lzma",
            region="__synthetic-fixture__",
            relpath="decoded/fixtures/synthetic-lzma-mips-fixture.lzma",
            payload=packed,
            transform="lzma-alone-encode (synthetic input)",
            decoder_params={**params_dict, "known_size_header": True},
            validation=(
                "deterministic stdlib LZMA1(lc=3,lp=0,pb=2,dict=8MiB) known-size stream; "
                "header bytes 5d 00 00 80 00 match the reference SPHE15 LZMA-Alone form"
            ),
            confidence="confirmed (synthetic control)",
            source_offset=None,
            source_length=None,
        )
        art_plain = DecodedArtifact(
            name="synthetic-lzma-mips-fixture.bin",
            region="__synthetic-fixture__",
            relpath="decoded/fixtures/synthetic-lzma-mips-fixture.bin",
            payload=res.output if res.accepted else b"",
            transform="lzma-alone-strict-decode",
            decoder_params=params_dict,
            validation=(
                "strict EOF + 0 trailing + declared size == 0x800 + round-trip SHA-256 "
                "== encoder input + MIPS32 LE prologue/epilogue/banner/CRC check word"
                if roundtrip
                else f"FAILED: {res.reason}; {problems}"
            ),
            confidence="confirmed (synthetic control)" if roundtrip else "failed",
            source_offset=None,
            source_length=None,
        )
        self.artifacts.extend([art_packed, art_plain])
        self.fixture = {
            "purpose": (
                "Positive control for the SPHE15 LZMA-Alone decoder contract using only "
                "synthetic bytes (no third-party firmware is redistributed)"
            ),
            "encoder": "lzma.compress FORMAT_ALONE, FILTER_LZMA1 lc=3 lp=0 pb=2 dict_size=0x800000 + u64le known size",
            "packed_size": len(packed),
            "packed_sha256": art_packed.sha256,
            "packed_header_hex": packed[:13].hex(),
            "unpacked_size": len(plain),
            "unpacked_sha256": art_plain.sha256,
            "unpacked_md5": art_plain.md5,
            "decoder": res.as_dict(),
            "mips_checks_failed": problems,
            "roundtrip_verified": roundtrip,
            "outputs": [art_packed.relpath, art_plain.relpath],
        }

    # -- integrity coverage ------------------------------------------------ #

    def _coverage(self, off: int, end: int) -> tuple[tuple[str, ...], bool]:
        tags: list[str] = []
        inner = False
        ldr = self.loader_header
        main = self.main_header
        if ldr and ldr.span_verified and ldr.span_start <= off and end <= ldr.span_end:
            tags.append(f"LOADER+0x0E MPEG-2 [{hexs(ldr.span_start)}, {hexs(ldr.span_end)}) = {u32_hex(ldr.stored_span_crc)}")
            inner = True
        if main and main.span_verified and main.span_start <= off and end <= main.span_end:
            tags.append(f"SPHE+0x08 MPEG-2 [{hexs(main.span_start)}, {hexs(main.span_end)}) = {u32_hex(main.stored_span_crc)}")
            inner = True
        if main and main.header_verified and main.offset <= off and end <= main.offset + MAIN_HEADER_CRC_OFFSET:
            tags.append(f"SPHE+0xFC MPEG-2 header CRC = {u32_hex(main.stored_header_crc)}")
            inner = True
        if self.trailer and self.trailer.verified and end <= self.trailer.offset:
            tags.append(f"!BCV big-endian CRC-32/ISO-HDLC = {u32_hex(self.trailer.stored_crc)}")
        elif self.trailer and self.trailer.verified and off == self.trailer.offset:
            tags.append("!BCV trailer itself (magic + BE CRC-32 verified)")
        return tuple(tags), inner

    # -- per-region decisions ---------------------------------------------- #

    def _classify_regions(self) -> None:
        data = self.data
        main = self.main_header
        ldr = self.loader_header

        # Pre-compute stored per-module digest audits once (7 declared payloads).
        audits: dict[str, dict[str, object]] = {}
        for rec in self.records:
            hdr_seg = next((d for d in self.segment_defs if d.parent == f"descriptor-record@{hexs(rec.offset)}" and d.subentry == "header"), None)
            if hdr_seg:
                audits[hdr_seg.name] = {
                    "field": f"descriptor@{hexs(rec.offset)}+0x00",
                    **audit_stored_digest(data[hdr_seg.offset : hdr_seg.end], rec.magic),
                }
            for sub in self.subentries_by_record.get(rec.offset, []):
                if sub.is_empty:
                    if sub.checksum:
                        self.digest_audits.append(
                            {
                                "segment": f"empty-slot@{hexs(rec.offset)}#sub{sub.index}",
                                "field": f"sub{sub.index}+0x08 (file_off=0, file_len=0)",
                                "expected": u32_hex(sub.checksum),
                                "verified": False,
                                "note": "stale non-zero digest on an empty slot; MPEG-2 of empty input is 0xFFFFFFFF",
                            }
                        )
                    continue
                seg = next(
                    (
                        d
                        for d in self.segment_defs
                        if d.offset == sub.file_off and d.length == sub.file_len and d.subentry == f"sub{sub.index}"
                    ),
                    None,
                )
                if seg and sub.checksum:
                    audits[seg.name] = {
                        "field": f"descriptor@{hexs(rec.offset)} sub{sub.index}+0x08",
                        **audit_stored_digest(data[seg.offset : seg.end], sub.checksum),
                    }
        for name, audit in sorted(audits.items()):
            self.digest_audits.append({"segment": name, **audit})

        # Locate the secondary metadata copy structurally: the same u16le+body
        # block bounded by erased 0xFF flash before descriptor record 3.
        if main and main.net:
            needle = data[main.net.offset : main.net.end]
            copies = [m.start() for m in re.finditer(re.escape(needle), data[: main.offset])]
            for pos in copies:
                if (
                    pos >= 4
                    and data[pos - 4 : pos] == b"\xff" * 4
                    and ff_padding_after(data, pos + len(needle)) >= 4
                ):
                    self.metadata_copy = parse_net_metadata(data, pos)
                    break

        for d in self.segment_defs:
            blob = data[d.offset : d.end]
            cov, inner_auth = self._coverage(d.offset, d.end)
            ent = fast_entropy(blob)
            in_sha = sha256_hex(blob)
            in_md5 = md5_hex(blob)
            blocks = analyse_blocks(blob, file_offset=d.offset)
            audit = audits.get(d.name)

            if d.name in PLAINTEXT_SEGMENTS:
                probes: dict[str, str] = {"not-applicable": "plaintext structure/data (verified below)"}
                transform = "none (verbatim verified slice)"
                confidence = "confirmed"
                params: dict[str, object] = {"endianness": "little", "raw_slice": True}
                note = ""
                if d.name == "sphe-header-area":
                    ok = bool(
                        main
                        and main.offset == d.offset
                        and main.header_verified
                        and main.span_verified
                        and main.extent_self_consistent
                        and main.net
                        and main.ff_tail_start <= d.end
                        and set(data[main.ff_tail_start : d.end]) <= {0xFF}
                    )
                    classification = "plaintext-header-crc-verified"
                    validation = (
                        f"SPHE15 tag + SPHE+0xFC MPEG-2 ({u32_hex(main.computed_header_crc)}) + "
                        f"SPHE+0x08 MPEG-2 over [{hexs(main.span_start)},{hexs(main.span_end)}) "
                        f"({u32_hex(main.computed_span_crc)}) + self-referential file_len + "
                        f"0x{main.net.declared_length:02X}-byte 3-string net block + 0xFF tail"
                        if ok and main and main.net
                        else "FAILED SPHE15 header/span validation"
                    )
                    params.update(
                        {
                            "header_crc_range": f"[+0x00, +{MAIN_HEADER_CRC_OFFSET:#x})",
                            "span_range": f"[{hexs(main.span_start)}, {hexs(main.span_end)})" if main else None,
                            "rtc": main.rtc.iso() if main else None,
                        }
                    )
                    note = "Net block at +0x100 lies after the 0xFC header CRC; validated by its u16 length, 3 NUL-terminated strings, duplicate at 0x7F01E and outer !BCV."
                elif d.name == "loader-record":
                    ok = bool(
                        ldr
                        and ldr.offset == d.offset
                        and ldr.span_verified
                        and ldr.extent_self_consistent
                        and ldr.record_size == d.length
                        and main
                        and ldr.rtc == main.rtc
                        and ldr.oui_hex == main.oui_hex
                        and (ldr.sw_model, ldr.hw_model, ldr.hw_version)
                        == (main.sw_model, main.hw_model, main.hw_version)
                    )
                    classification = "plaintext-header-crc-verified"
                    validation = (
                        f"LOADER tag + LOADER+0x0E unaligned u32le MPEG-2 over "
                        f"[{hexs(ldr.span_start)},{hexs(ldr.offset)}) = {u32_hex(ldr.computed_span_crc)} "
                        f"+ file_len reaches descriptor@{hexs(ldr.span_start)} + RTC/OUI/model match SPHE15"
                        if ok and ldr and main
                        else "FAILED LOADER validation"
                    )
                    note = "Bytes +0x26..+0x2A (00 ff 04 ff 05) match SPHE+0x52; +0x2B..+0x2F carry 11 22 33 44 55 (also in reference SPHE15 LOADER)."
                elif d.name == "container-trailer":
                    ok = bool(self.trailer and self.trailer.verified and self.trailer.offset == d.offset)
                    classification = "plaintext-trailer-crc-verified"
                    validation = (
                        f"8x00 + '!BCV' + BE CRC-32/ISO-HDLC {u32_hex(self.trailer.computed_crc)} over [0,{hexs(d.offset)})"
                        if ok and self.trailer
                        else "FAILED !BCV trailer check"
                    )
                elif d.name == "metadata-block-1":
                    ok = bool(
                        self.metadata_copy
                        and main
                        and main.net
                        and self.metadata_copy.offset == d.offset
                        and self.metadata_copy.total_size == d.length
                        and blob == data[main.net.offset : main.net.end]
                        and d.offset >= 4
                        and data[d.offset - 4 : d.offset] == b"\xff" * 4
                        and ff_padding_after(data, d.end) >= 4
                    )
                    classification = "plaintext-length-prefixed-data"
                    validation = (
                        f"u16le(0x{self.metadata_copy.declared_length:04X}) + byte-identical copy of SPHE+0x100 "
                        f"({self.metadata_copy.declared_length}-byte body: URL/user/secret, 3 NUL terminators), "
                        f"bounded by erased 0xFF flash + outer !BCV"
                        if ok and self.metadata_copy
                        else "FAILED secondary TFTP metadata check"
                    )
                    note = "Starts directly with the u16le(0x004B) length word at 0x7F01C; surrounding 0xFF bytes are the inter-section flash gap, not part of the record."
                elif d.name.startswith("descriptor-record@"):
                    rec = next((r for r in self.records if r.offset == d.offset), None)
                    ok = bool(rec and rec.header_size == d.length and rec.data_end <= self.size)
                    if rec and inner_auth:
                        classification = "plaintext-descriptor-range-crc-verified"
                        validation = (
                            f"flags=1 / sentinel=0x40000000 / chain & sub-entry geometry + "
                            f"stored bytes covered by {cov[0]}"
                        )
                        note = "Record +0x00 per-module digest itself remains unresolved, but the whole stored span is authenticated by the covering MPEG-2 range CRC."
                    else:
                        classification = "plaintext-descriptor-structural"
                        confidence = "probable"
                        validation = (
                            "flags=1 / sentinel=0x40000000 / next=0x26400 / data bounds + outer !BCV; "
                            "no inner MPEG-2 range covers [0x10000, 0x26400)"
                        )
                        note = "Loader span starts at 0x26400 and main span at 0x80000, so record 1 / payload-1 have outer !BCV integrity only."
                else:  # pragma: no cover - defensive for re-baselined images
                    ok = False
                    classification = "plaintext-structure"
                    validation = "unrecognised plaintext section"

                art = DecodedArtifact(
                    name=f"{self._safe_name(d.name)}.bin",
                    region=d.name,
                    relpath=f"decoded/{self._safe_name(d.name)}.bin",
                    payload=blob,
                    transform=transform,
                    decoder_params=params,
                    validation=validation,
                    confidence=confidence if ok else "failed",
                    source_offset=d.offset,
                    source_length=d.length,
                )
                self.artifacts.append(art)
                self.regions.append(
                    RegionResult(
                        definition=d,
                        classification=classification if ok else "validation-failed",
                        status="decoded-verified" if ok else "failed",
                        transform=transform,
                        confidence=art.confidence,
                        entropy=ent,
                        input_sha256=in_sha,
                        input_md5=in_md5,
                        integrity_coverage=cov,
                        stored_range_authenticated=inner_auth,
                        probes=probes,
                        blocks=blocks,
                        digest_audit=audit,
                        validation=validation,
                        output=art.relpath,
                        output_size=art.size,
                        output_sha256=art.sha256,
                        output_md5=art.md5,
                        decoder_params=params,
                        blocker_id=None,
                        note=note or d.justification,
                    )
                )
                continue

            # Opaque regions: run stdlib compressor probes; never emit a fake decode.
            probes = probe_stdlib_compressors(blob)
            candidate = any_compressor_candidate(probes)
            if d.name in ECB_STRUCTURED_SEGMENTS:
                classification = "opaque-block-structured (probable 128-bit ECB layer)"
            elif d.name in NONREPEATING_OPAQUE_SEGMENTS:
                classification = "opaque-nonrepeating (encrypted, descrambled, or compressed-then-encrypted)"
            else:  # pragma: no cover
                classification = "opaque-unclassified"
            if candidate:
                classification = "candidate-compressor-output-unvalidated"
            status = "inaccessible"
            blocker_id = f"B-{self._safe_name(d.name)}"
            self.regions.append(
                RegionResult(
                    definition=d,
                    classification=classification,
                    status=status,
                    transform="unresolved (no validated decode)",
                    confidence="unresolved",
                    entropy=ent,
                    input_sha256=in_sha,
                    input_md5=in_md5,
                    integrity_coverage=cov,
                    stored_range_authenticated=inner_auth,
                    probes=probes,
                    blocks=blocks,
                    digest_audit=audit,
                    validation="none: no candidate output passed a structural/checksum oracle; raw slice stays in segments/raw/",
                    output="",
                    output_size=None,
                    output_sha256=None,
                    output_md5=None,
                    decoder_params={},
                    blocker_id=blocker_id,
                    note=(
                        f"(len-8)%16==0: {blocks['len_minus_8_mod_16_zero']}; "
                        f"PATTERN_A={blocks['pattern_a_blocks']}, PATTERN_B={blocks['pattern_b_blocks']}, "
                        f"other repeated 16B={blocks['other_repeated_distinct']}"
                    ),
                )
            )

    @staticmethod
    def _safe_name(name: str) -> str:
        return name.replace("@", "-").replace("#", "-")

    # -- non-carve gaps ----------------------------------------------------- #

    def _map_gaps(self) -> None:
        prev_end = 0
        prev_name = "image-start"
        for d in self.segment_defs:
            if d.offset > prev_end:
                gap = self.data[prev_end : d.offset]
                values = set(gap)
                fill = "0x00" if values == {0x00} else ("0xFF" if values == {0xFF} else "mixed")
                self.gaps.append(
                    {
                        "after": prev_name,
                        "before": d.name,
                        "offset": hexs(prev_end),
                        "end": hexs(d.offset),
                        "length": hexs(d.offset - prev_end),
                        "length_dec": d.offset - prev_end,
                        "fill": fill,
                        "transform": "none (constant fill, non-carve)",
                    }
                )
            prev_end, prev_name = d.end, d.name
        if prev_end < self.size:
            gap = self.data[prev_end:]
            values = set(gap)
            self.gaps.append(
                {
                    "after": prev_name,
                    "before": "image-end",
                    "offset": hexs(prev_end),
                    "end": hexs(self.size),
                    "length": hexs(self.size - prev_end),
                    "length_dec": self.size - prev_end,
                    "fill": "0x00" if values == {0} else ("0xFF" if values == {0xFF} else "mixed"),
                    "transform": "none (constant fill, non-carve)",
                }
            )

    # -- explicit blockers -------------------------------------------------- #

    def _build_blockers(self) -> None:
        for reg in self.regions:
            if reg.status != "inaccessible":
                continue
            d = reg.definition
            name = d.name
            structured = name in ECB_STRUCTURED_SEGMENTS
            lma = f"0x{d.load_addr:08X}" if d.load_addr is not None else None
            if name == "payload-1":
                exact = (
                    "39 PATTERN_A blocks (21-run at +0x30) show a 16-byte block transform over zero/fill, "
                    "but no tested key or SPI-descramble convention recovers it; rec1/payload-1 sits outside "
                    "both inner MPEG-2 spans, so only outer !BCV authenticates it."
                )
                missing = [
                    "key/mode K with probable E_K(00*16) = PATTERN_A (or equivalent SPI_SCRAMBLE/CPS seed)",
                    "Sunmedia m_config fileencrypt 000012 algorithm/profile (proprietary tool not published)",
                    "same-board Troy v1.2.9 image for chosen/differential block comparison",
                    "resolved descriptor@0x10000 +0x00 digest (0x0297290C) for standalone rec1 verification",
                ]
                oracle = (
                    "One transform that maps PATTERN_A runs to constant fill AND turns the remaining blocks at "
                    "LMA 0x8FF00000 into self-consistent MIPS32 LE boot/pre-loader code or structured tables, "
                    "with descriptor@0x10000 +0x00 verifying under the recovered per-module digest."
                )
            elif name == "payload-2":
                exact = (
                    "Stored loader stage at LMA 0x81600000 (unpacked 0x2F460 vs stored 0x15058) has zero "
                    "repeated aligned 16-byte blocks and rejects every stdlib compressor; reference SPHE15 "
                    "loads either LZMA-Alone, HWGZIP, or raw code here, so a cipher/SPI-descramble layer "
                    "precedes decompression (or masks raw MIPS)."
                )
                missing = [
                    "payload cipher / hardware SPI descramble key+parameters (zeroBoot/secondBoot/OTP/CPS)",
                    "proprietary m_config fileencrypt 000012 en/de contract",
                    "sub-entry type/compression flag semantics once decrypted (raw vs LZMA vs HWGZIP)",
                ]
                oracle = (
                    "MIPS32 LE code at VMA 0x81600000 with valid prologues/branches and string xrefs to the "
                    "'LZMA Unzip module' / 'HWGZIP Unzip module' / 'bootloader m_info.vma' loader messages, "
                    "or a nested LZMA-Alone stream passing decode_lzma_alone plus MIPS xref checks."
                )
            elif name == "mid-payload":
                exact = (
                    "Sub0 of record 2 (type 0x80000001, LMA 0x816B8B40, stored 0x18E78 -> unpacked 0x3EE18) "
                    "is non-repeating high entropy; no stdlib LZMA/deflate stream starts at +0 and its "
                    "+0x08 digest (0xFB91043A) matches neither MPEG-2 nor ISO-HDLC over stored bytes."
                )
                missing = [
                    "same outer payload key/descramble transform as payload-2",
                    "inner compressor parameters (LZMA-Alone dict/size vs Sunplus HWGZIP) after outer decode",
                    "per-module digest algorithm for sub0 +0x08",
                ]
                oracle = (
                    "Valid inner LZMA-Alone/HWGZIP stream expanding to 0x3EE18 bytes (or exact raw copy if "
                    "type selects uncompressed), yielding MIPS32 LE code at 0x816B8B40 with valid string xrefs "
                    "(e.g. system_others.c bootLambo86 in the reference) and a matching sub0 digest."
                )
            elif name == "payload-3":
                exact = (
                    "Main eCos/platform module at LMA 0x80010000 (stored 0x17CC58 -> unpacked 0x3E5538) has "
                    "0 repeated 16-byte blocks in 97,477 blocks and rejects all stdlib compressors; unlike "
                    "the unencrypted SPHE15 reference, it is not an LZMA-Alone stream or raw MIPS."
                )
                missing = [
                    "main-code cipher / SPI descramble key+mode (likely board/customer bound: OUI 322310, model 0x0062)",
                    "m_config fileencrypt 000012 transform or official Troy updater/offline service tool",
                    "resolved descriptor@0x80000 +0x00 digest (0x644738E5) for standalone module edits",
                ]
                oracle = (
                    "Complete LZMA-Alone (or HWGZIP) stream expanding to exactly 0x3E5538 bytes whose MIPS32 LE "
                    "image at 0x80010000 contains valid xrefs to SPHE15/upgrade strings and the table-driven "
                    "MPEG-2 routine, or raw MIPS32 LE at 0x80010000 passing the same xref/branch checks."
                )
            elif name == "bulk-tail":
                exact = (
                    "Largest module (sub0 type 0x80000002, 11,251,304 B stored -> 0x3EAB290 unpacked at "
                    "0x81EBC170) has 1 accidental repeat in 703,206 blocks (chance level) and no stdlib "
                    "framing; outer SPHE+0x08 authenticates its stored bytes but does not reveal plaintext."
                )
                missing = [
                    "outer payload key/descramble transform",
                    "inner container/filesystem/resource or application compression format after outer decode",
                    "per-module digest algorithm for sub0 +0x08 (0x969A46B2)",
                ]
                oracle = (
                    "Inner decompressor/unpacker producing exactly 0x3EAB290 bytes ending at 0x85D67400 "
                    "(exactly pre-header's LMA), containing structurally valid MIPS32 LE modules, filesystem "
                    "tables, or resource headers rather than chance-level strings."
                )
            elif name == "pre-header":
                exact = (
                    "0x508-byte sub75 slot (stored > unpacked 0x400) is 48 opaque bytes + 61 consecutive "
                    "PATTERN_A blocks (+0x30..+0x3FF) + 8 zero bytes + 256 tail bytes: strongly structured "
                    "16-byte block output, but key/plaintext of the first 48 and last 256 bytes is unknown."
                )
                missing = [
                    "key/mode mapping PATTERN_A to zero/fill (or hardware descramble seed)",
                    "meaning of the 48-byte prefix and +0x400..+0x507 trailer (stored 0x508 vs declared 0x400)",
                ]
                oracle = (
                    "A single transform that decrypts all 61 PATTERN_A blocks to constant fill and turns "
                    "+0x00..+0x2F / +0x400..+0x507 into coherent header words or MIPS32 LE setup code "
                    "consistent with LMA 0x85D67400 and declared 0x400-byte size."
                )
            elif name == "config-area":
                exact = (
                    "32 KiB pre-descriptor area holds 953 PATTERN_A blocks (longest run 571 at +0x5B30) "
                    "plus 40 other repeated blocks: default NVRAM/settings image under a 16-byte block "
                    "transform; key and record schema are unknown."
                )
                missing = [
                    "NVRAM/settings block-cipher key+mode (probable ECB zero-fill = PATTERN_A)",
                    "settings schema / checksum convention from decrypted main app or m_config",
                ]
                oracle = (
                    "Decrypting PATTERN_A runs to erased/zero defaults while exposing plausible setting "
                    "records (bounded integers, flags, MAC/serial defaults, valid per-record or area CRC) "
                    "without corrupting adjacent non-PATTERN_A blocks."
                )
            elif name == "head-block-2":
                exact = (
                    "0x4CD0-byte pre-descriptor block carries 11 PATTERN_A blocks (6-run at +0x10), 37 "
                    "PATTERN_B blocks inside 0x30-stride records (base +0x330; lanes +0x00 x16, +0x10 x16, "
                    "+0x20 x5 across 47 record slots) and 51 other repeated blocks: structured 16-byte "
                    "block cipher output, key and record semantics unresolved."
                )
                missing = [
                    "block-cipher key+mode for PATTERN_A / PATTERN_B (PATTERN_B probable constant record field)",
                    "same-board earlier firmware (v1.2.9) to separate constant vs changing 48-byte records",
                ]
                oracle = (
                    "One key/mode that decrypts PATTERN_A to fill and yields a consistent 48-byte record "
                    "table (pointers/IDs/dates in range) across the 47 slots at +0x330..+0xC00."
                )
            else:  # head-block-1
                exact = (
                    "0x318-byte pre-descriptor prefix has 49 unique aligned 16-byte blocks (0 repeats), "
                    "mod-16 == 8 framing, and no plaintext tag; role (zeroBoot/patch/secure-header) and "
                    "key or hardware descramble step are unknown."
                )
                missing = [
                    "boot/security header format and cipher/SPI descramble key (ROM/zeroBoot/OTP)",
                    "matching unencrypted dump of the same board's pre-0x10000 area for comparison",
                ]
                oracle = (
                    "Structurally valid MIPS32 LE boot/patch prologue at the SPHE boot vector or a "
                    "self-checking header with verified internal length/CRC fields."
                )

            ruled_out = [
                "stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0",
                "raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)",
                "single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)",
                "standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)",
            ]
            if structured:
                ruled_out.append(
                    "14,177 candidate keys under AES/SM4/Camellia/ARIA/SEED-128 ECB against PATTERN_A as E_K(00*16) or E_K(FF*16) (0 hits; does not exclude derived/OTP keys, non-ECB modes, byte/word permutations, or hardware SPI scramble)"
                )
            self.blockers.append(
                {
                    "id": reg.blocker_id,
                    "region": name,
                    "offset": hexs(d.offset),
                    "length": hexs(d.length),
                    "length_dec": d.length,
                    "load_addr": lma,
                    "unpacked": hexs(d.unpacked) if d.unpacked is not None else None,
                    "subclass": "block-structured (PATTERN_A/B repeats)" if structured else "non-repeating high entropy",
                    "mod16_eq_8_framing": bool(reg.blocks["len_minus_8_mod_16_zero"]),
                    "stored_bytes_authenticated_by": list(reg.integrity_coverage),
                    "inner_range_crc_covers_stored": reg.stored_range_authenticated,
                    "exact_blocker": exact,
                    "missing_requirements": missing,
                    "ruled_out": ruled_out,
                    "validation_oracle": oracle,
                    "per_module_digest_unresolved": bool(reg.digest_audit and not reg.digest_audit["verified"]),
                    "raw_evidence": f"segments/raw/{name}.bin (sha256 {reg.input_sha256})",
                }
            )

    # -- external reference & tool study (offline findings) ----------------- #

    def _record_external_contracts(self) -> None:
        self.reference_contracts = [
            {
                "id": "REF-ECHOLINK-SPHE15",
                "source": "https://github.com/FrenchPythonLover/echolink_hacking (SPHE1506A/1507A reference image)",
                "sample_sha256": "a99772d0b3c3b2d7287a7b3fd09576d30cc5ecd962cc28cb83306c0f11ef9424",
                "size_bytes": 0xE4E000,
                "relevance": (
                    "Same SPHE15 / descriptor+subentry / LOADER / TFTP-metadata container family, but "
                    "application modules are NOT outer-encrypted. Provides known-good MIPS32 LE targets and "
                    "in-firmware CRC and decompression code; it is a different receiver, never mixed into THDPl outputs."
                ),
                "verified_ranges": [
                    {
                        "field": "SPHE+0xFC",
                        "range": "SPHE[0:0xFC] @ 0x770000",
                        "algorithm": "CRC-32/MPEG-2",
                        "value": "0x747FAE40",
                    },
                    {
                        "field": "SPHE+0x08",
                        "range": "[0x80000, 0x770000) (0x6F0000 B)",
                        "algorithm": "CRC-32/MPEG-2",
                        "value": "0x3E12D876",
                    },
                    {
                        "field": "LOADER+0x0E",
                        "range": "[0x10000, 0x59A9D) (0x49A9D B); LOADER aligned at 0x59AA0",
                        "algorithm": "CRC-32/MPEG-2",
                        "value": "0x8BAACCF6",
                    },
                ],
                "lzma_modules": [
                    {
                        "module": "rec1_sub0",
                        "stored": "[0x25800, +0x3429D)",
                        "header": "5d 00 00 80 00 + u64le(0x88570) (lc=3, lp=0, pb=2, dict=8 MiB)",
                        "unpacked_size": "0x88570",
                        "unpacked_sha256": "324b11ff2a6165583ebebf6e7d54bbe57187a0440c87644ea8bc2e30fc887cea",
                        "vma": "0x8174F458",
                    },
                    {
                        "module": "rec2_main",
                        "stored": "[0x81000, +0x7D041)",
                        "header": "5d 00 00 80 00 + u64le(0x13DFD8) (lc=3, lp=0, pb=2, dict=8 MiB)",
                        "unpacked_size": "0x13DFD8",
                        "unpacked_sha256": "bd36b291687c73d8add3560087b9a52221654bdc118d11c89669a7411c889456",
                        "vma": "0x80010000",
                    },
                    {
                        "module": "rec2_sub0",
                        "stored": "[0xFF000, +0x66FFDE)",
                        "header": "5d 00 00 00 01 + u64le(0x285C240) (lc=3, lp=0, pb=2, dict=16 MiB)",
                        "unpacked_size": "0x285C240",
                        "unpacked_sha256": "a3ad1712c7634fe3fc0a92034a3752e0a564f580e9267db506faf8b6eaea2f75",
                        "vma": "0x8249A5C0",
                    },
                ],
                "code_anchors": [
                    {
                        "image": "rec2_main",
                        "va": "0x80098620",
                        "file_off": "+0x88620",
                        "finding": "Table-driven bytewise CRC-32/MPEG-2 (init FFFFFFFF, no xorout); caller +0x6EB24 checks SPHE[0:0xFC] vs SPHE+0xFC.",
                    },
                    {
                        "image": "rec1_sub0",
                        "va": "0x817B7FD0",
                        "file_off": "+0x68B78",
                        "finding": "Identical calc_crc(buf,len); CheckCRC(buf,len,exp) at 0x817B9E3C (+0x6A9E4) verifies MAIN_HEAD.crc32 (+0x6B20C) and LOADER_HEAD.crc32 (+0x6B300) over stored spans.",
                    },
                    {
                        "image": "rec1_sub0",
                        "va": "0x817B7658..0x817B79A0",
                        "file_off": "+0x681F8..+0x68540 (system_others.c bootLambo86)",
                        "finding": (
                            "Loader copies 0x1C-byte m_info; attr/type low 2 bits select raw copy (0), "
                            "LZMA unzip 0x81620244 from staging 0x83800000 (1), or HWGZIP unzip 0x81621938 (2); "
                            "flushes cache and jumps to m_info.vma."
                        ),
                    },
                ],
                "remaining_reference_unknown": (
                    "Reference rec1_boot [0x10400, +0x15244) @ 0x81600000 starts 'SP 00 C0' (H=7.9973) and "
                    "rejects stdlib zlib/deflate/bzip2/LZMA; descriptor +0x00 / sub +0x08 match no tested "
                    "stored or unpacked byte/word-permuted CRC in either reference or THDPl."
                ),
            }
        ]
        self.tool_findings = [
            {
                "tool": "takitr/mycode:rom_parse (rom_header.cpp, insert_file.cpp, lzma_op.py, g8.sh)",
                "url": "https://github.com/takitr/mycode/tree/master/rom_parse",
                "contract": (
                    "Defines MAIN_HEAD_t / LOADER_HEAD_t (rtc_head <H5B, OUI[3], model/version words), "
                    "bytewise CRC-32/MPEG-2, stdlib-compatible FORMAT_ALONE lzma_op.py, and fix order "
                    "module lma_size -> LOADER.crc32 & MAIN_HEAD.crc32 -> MAIN_HEAD.ui32HeaderCrc. "
                    "Note: its module_header_t(0x10)/module_info_t(0x1C) table is a later layout variant; "
                    "THDPl/reference descriptors use the 0x20-byte header + (type,rsvd,cksum,off,len,vma,unpacked) "
                    "0x1C-byte subentries parsed in PHASE 03, and firmware disassembly proves ui32HeaderCrc at +0xFC."
                ),
                "blocker": "g8.sh calls proprietary '../tools/m_config fileencrypt 000012 <in> <out> en|de'; neither m_config nor its cipher/key derivation is present in any public takitr repository.",
            },
            {
                "tool": "xlghost90-sudo/ashraf-studio-web (app.py)",
                "url": "https://github.com/xlghost90-sudo/ashraf-studio-web",
                "contract": "Patches 5 customer-ID bytes at SPHE+0x17 (OUI[3]+sw_model) and rewrites LE CRC-32/MPEG-2 at SPHE+0xFC; contains no payload decryptor.",
                "blocker": "Confirms header CRC only; cannot open THDPl payloads.",
            },
            {
                "tool": "Team-Proton/linux-sunplus-15xx regfile.h + vicyap/sony-xav-ax100 regmap_1506.inc",
                "url": "https://github.com/Team-Proton/linux-sunplus-15xx",
                "contract": (
                    "Names SPI_SCRAMBLE1..3 at 0xBFFE0BAC/0xBB0/0xBB4, HB_OTP_DATA0..7 at 0xBFFE0380..0x39C, "
                    "and CPS_* key/protection registers at 0xBFFE3B10..0x3CAC. Reference rec2_main contains "
                    "no 0xBFFE accesses to these blocks."
                ),
                "blocker": "No public register-level descramble algorithm or THDPl OTP/key values; any SPI/CPS descramble happens in ROM/zeroBoot/secondBoot/hardware before eCos.",
            },
            {
                "tool": "PHASE 04 key/CRC research probes (scratch only, stdlib deliverables independent)",
                "url": None,
                "contract": (
                    "14,177-key AES/SM4/Camellia/ARIA/SEED ECB sweep vs PATTERN_A (00*16 / FF*16) -> 0 hits; "
                    "multi-polynomial MSB/LSB CRC sweep and GF(2) linear solves over >=3 independent fields -> "
                    "no fit for descriptor +0x00 / sub +0x08 (2-item linear fits rejected as underdetermined)."
                ),
                "blocker": "Does not rule out OTP-derived keys, non-ECB modes, byte/word-permuted cipher conventions, or hardware scrambling.",
            },
            {
                "tool": "Matching-version search (Troy HD Platinum v1.2.9 / same-board samples)",
                "url": "https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum",
                "contract": (
                    "Public listings reference v1.2.9 (2025-03) and v1.3.0 (2025-03-26); GitHub code/repository "
                    "search finds only this repository (and archive URL indexes), not a v1.2.9 binary."
                ),
                "blocker": "Absent same-board v1.2.9 binary in the offline/allowed source set: differential block-diff analysis awaits a user-supplied, hash-recorded v1.2.9 image.",
            },
        ]

    # -- evidence ledger ---------------------------------------------------- #

    def _build_evidence(self) -> None:
        main, ldr, tr = self.main_header, self.loader_header, self.trailer
        pa = self.whole_image_patterns
        self.evidence = [
            {
                "id": "T01",
                "offsets": [hexs(tr.offset)] if tr else [],
                "observation": f"8x00 + !BCV + BE CRC-32/ISO-HDLC {u32_hex(tr.stored_crc)} over [0, {hexs(tr.offset)})" if tr else "trailer missing",
                "method": "struct.unpack '>I' + zlib.crc32 over all preceding bytes",
                "confidence": "confirmed" if tr and tr.verified else "failed",
            },
            {
                "id": "T02",
                "offsets": [hexs(main.offset + 0xFC)] if main else [],
                "observation": f"SPHE+0xFC = {u32_hex(main.stored_header_crc)} equals CRC-32/MPEG-2(SPHE[0:0xFC])" if main else "SPHE15 not verified",
                "method": "MPEG-2 table CRC + target rec1_sub0 0x817B7FD0 / rec2_main 0x80098620 callers (+0x6AB98, +0x6EB24)",
                "confidence": "confirmed" if main and main.header_verified else "failed",
            },
            {
                "id": "T03",
                "offsets": [hexs(main.span_start), hexs(main.span_end), hexs(main.offset + 8)] if main else [],
                "observation": f"SPHE+0x08 = {u32_hex(main.stored_span_crc)} over [{hexs(main.span_start)}, {hexs(main.span_end)}) ({main.file_len:,} B)" if main else "main span not verified",
                "method": "MPEG-2 over stored main span + CheckCRC caller rec1_sub0 +0x6B20C + rom_header.cpp",
                "confidence": "confirmed" if main and main.span_verified else "failed",
            },
            {
                "id": "T04",
                "offsets": [hexs(ldr.span_start), hexs(ldr.offset), hexs(ldr.offset + 0x0E)] if ldr else [],
                "observation": f"LOADER+0x0E (unaligned u32le) = {u32_hex(ldr.stored_span_crc)} over [{hexs(ldr.span_start)}, {hexs(ldr.offset)}) ({ldr.file_len:,} B)" if ldr else "loader span not verified",
                "method": "MPEG-2 over stored loader span + CheckCRC caller rec1_sub0 +0x6B300 (lwl/lwr unaligned +0x0E/+0x12) + rom_header.cpp",
                "confidence": "confirmed" if ldr and ldr.span_verified else "failed",
            },
            {
                "id": "T05",
                "offsets": [hexs(ldr.offset - ldr.file_len)] if ldr else [],
                "observation": (
                    f"LOADER span covers payload-2 + mid-payload; SPHE span covers payload-3 + bulk-tail + pre-header; "
                    f"[0x10000, {hexs(ldr.span_start)}) and pre-descriptor blocks have outer !BCV only"
                    if ldr
                    else "coverage unavailable"
                ),
                "method": "interval containment of all 16 carved segments against verified CRC ranges",
                "confidence": "confirmed",
            },
            {
                "id": "T06",
                "offsets": [hexs(main.offset + 0x100), hexs(self.metadata_copy.offset)] if main and self.metadata_copy else [],
                "observation": (
                    f"u16le({main.net.declared_length}) + URL/user/secret block at SPHE+0x100 duplicated byte-for-byte "
                    f"at {hexs(self.metadata_copy.offset)} (bounded by 0xFF flash)"
                    if main and main.net and self.metadata_copy
                    else "TFTP metadata copy missing"
                ),
                "method": "length-prefix + 3 NUL-terminated ASCII strings + exact cross-copy comparison",
                "confidence": "confirmed" if main and main.net and self.metadata_copy else "failed",
            },
            {
                "id": "T07",
                "offsets": [str(pa["pattern_b"].get("first_file_offset", "n/a"))],  # type: ignore[index]
                "observation": (
                    f"PATTERN_A x{pa['pattern_a_total']} all 16-aligned; 8-byte halves occur {pa['pattern_a_paired_halves']}x "
                    f"and are paired 100% of the time; PATTERN_B x{pa['pattern_b']['count']} in 0x30-stride records"  # type: ignore[index]
                ),
                "method": "whole-image exact match + 8-byte half pairing + 48-byte lane census",
                "confidence": "confirmed (structure) / probable (ECB zero/fill interpretation)",
            },
            {
                "id": "T08",
                "offsets": [d.name for d in self.segment_defs if d.name in MOD16_EQ_8_SEGMENTS],
                "observation": "Six opaque regions satisfy (len - 8) % 16 == 0; four carry PATTERN_A/B repeats, five have <=1 other aligned repeat",
                "method": "per-region 16-byte aligned census + length congruence",
                "confidence": "confirmed (observed geometry; semantic cause unresolved)",
            },
            {
                "id": "T09",
                "offsets": ["rec1_sub0+0x68B78", "rec2_main+0x88620"],
                "observation": "Unencrypted SPHE15 reference uses known-size LZMA-Alone (5d 00008000 / 5d 00000001) + HWGZIP/raw loader paths and bytewise MPEG-2",
                "method": "offline stdlib FORMAT_ALONE unpack + Capstone MIPS32 LE disassembly + string xrefs",
                "confidence": "confirmed (on reference sample; THDPl payloads reject the same stdlib probes)",
            },
            {
                "id": "T10",
                "offsets": [b["region"] for b in self.blockers],
                "observation": f"{len(self.blockers)} regions remain inaccessible; per-descriptor +0x00 / sub-entry +0x08 digests unresolved across {len(self.digest_audits)} audited fields",
                "method": "strict stdlib probes + stored digest audit + GF(2)/multi-poly and 14,177-key ECB negatives",
                "confidence": "unresolved (explicit blockers recorded per region)",
            },
            {
                "id": "T11",
                "offsets": ["decoded/fixtures/synthetic-lzma-mips-fixture.lzma"],
                "observation": "Synthetic known-size LZMA-Alone (dict 8 MiB) -> 0x800-byte MIPS32 LE fixture round-trips with strict EOF/size/digest/opcode checks",
                "method": "stdlib lzma encode + decode_lzma_alone + validate_synthetic_mips_payload",
                "confidence": "confirmed (positive control; not firmware bytes)" if self.fixture.get("roundtrip_verified") else "failed",
            },
        ]

    # -- checks ------------------------------------------------------------- #

    def checks(self) -> list[dict[str, object]]:
        self.analyze()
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

        tr, main, ldr = self.trailer, self.main_header, self.loader_header
        add(
            "mpeg2-standard-check-vector",
            "crc32_mpeg2('123456789') == 0x0376E6E7 and empty == 0xFFFFFFFF",
            f"check={u32_hex(crc32_mpeg2(b'123456789'))} empty={u32_hex(crc32_mpeg2(b''))}",
            crc32_mpeg2(b"123456789") == CRC32_MPEG2_CHECK and crc32_mpeg2(b"") == 0xFFFFFFFF,
        )
        add(
            "outer-bcv-trailer-verified",
            "8x00 + '!BCV' + BE CRC-32/ISO-HDLC over [0, size-16)",
            f"magic_ok={tr.magic_ok} stored={u32_hex(tr.stored_crc)} calc={u32_hex(tr.computed_crc)} over [0,{hexs(tr.offset)})"
            if tr
            else "missing",
            bool(tr and tr.verified),
        )
        add(
            "sphe-header-crc-verified",
            "SPHE15 found; crc32_mpeg2(SPHE[0:0xFC]) == u32le(SPHE+0xFC)",
            f"off={hexs(main.offset)} stored={u32_hex(main.stored_header_crc)} calc={u32_hex(main.computed_header_crc)}"
            if main
            else "not found",
            bool(main and main.header_verified),
        )
        add(
            "sphe-main-span-crc-and-extent-verified",
            "bsz*0x1000 + file_len == SPHE offset and crc32_mpeg2(main span) == u32le(SPHE+0x08)",
            f"[{hexs(main.span_start)}, {hexs(main.span_end)}) stored={u32_hex(main.stored_span_crc)} calc={u32_hex(main.computed_span_crc)}"
            if main
            else "not found",
            bool(main and main.span_verified and main.extent_self_consistent),
        )
        add(
            "loader-span-crc-and-extent-verified",
            "LOADER offset - file_len is descriptor record 2 and crc32_mpeg2(loader span) == u32le(LOADER+0x0E)",
            f"[{hexs(ldr.span_start)}, {hexs(ldr.span_end)}) stored={u32_hex(ldr.stored_span_crc)} calc={u32_hex(ldr.computed_span_crc)}"
            if ldr
            else "not found",
            bool(
                ldr
                and ldr.span_verified
                and ldr.extent_self_consistent
                and ldr.span_start in {r.offset for r in self.records}
            ),
        )
        identity_ok = bool(
            main
            and ldr
            and main.rtc.is_plausible
            and ldr.rtc.is_plausible
            and main.rtc == ldr.rtc
            and main.oui_hex == ldr.oui_hex
            and (main.sw_model, main.hw_model, main.hw_version) == (ldr.sw_model, ldr.hw_model, ldr.hw_version)
        )
        add(
            "main-loader-identity-fields-agree",
            "RTC, OUI, sw_model, hw_model, hw_version and 5 demux bytes agree between SPHE15 and LOADER; RTC plausible",
            f"main=({main.rtc.iso()}, {main.oui_hex}, {main.sw_model}, {main.hw_model}, {main.hw_version}, {main.demux_bytes_hex}) "
            f"loader=({ldr.rtc.iso()}, {ldr.oui_hex}, {ldr.sw_model}, {ldr.hw_model}, {ldr.hw_version}, {bytes(ldr.demux_bytes).hex()})"
            if main and ldr
            else "missing",
            identity_ok and bool(main and ldr and main.demux_bytes_hex == bytes(ldr.demux_bytes).hex()),
        )
        add(
            "tftp-metadata-copies-verified",
            "SPHE+0x100 and secondary copy at 0x7F01C are length-consistent, 3-string NUL-terminated and byte-identical",
            f"sphe={main.net.as_dict() if main and main.net else None} copy_off={hexs(self.metadata_copy.offset) if self.metadata_copy else None}",
            bool(main and main.net and self.metadata_copy and self.metadata_copy.body == main.net.body),
        )
        by_name = {r.definition.name: r for r in self.regions}
        add(
            "all-sixteen-regions-classified",
            "16 carved regions: 7 validated plaintext + 9 explicitly inaccessible, 0 failed",
            f"total={len(self.regions)} decoded={sum(r.status == 'decoded-verified' for r in self.regions)} "
            f"inaccessible={sum(r.status == 'inaccessible' for r in self.regions)} failed={sum(r.status == 'failed' for r in self.regions)}",
            len(self.regions) == 16
            and sum(r.status == "decoded-verified" for r in self.regions) == 7
            and sum(r.status == "inaccessible" for r in self.regions) == 9
            and not any(r.status == "failed" for r in self.regions),
        )
        add(
            "no-unvalidated-decoded-output",
            "every materialised firmware output is a verified verbatim plaintext slice; opaque regions emit no output",
            f"artifacts={len(self.artifacts)} (7 firmware + 2 synthetic)",
            all(
                r.output == "" and r.output_sha256 is None
                for r in self.regions
                if r.status == "inaccessible"
            )
            and len([a for a in self.artifacts if a.source_offset is not None]) == 7,
        )
        add(
            "opaque-regions-reject-stdlib-compressors",
            "all 9 opaque regions reject zlib/gzip/raw-deflate/bzip2/xz/strict LZMA-Alone",
            str(
                {
                    r.definition.name: [k for k, v in r.probes.items() if v.startswith(("accepted", "candidate"))]
                    for r in self.regions
                    if r.status == "inaccessible"
                }
            ),
            all(not any_compressor_candidate(r.probes) for r in self.regions if r.status == "inaccessible"),
        )
        expected_inner = {"payload-2", "mid-payload", "payload-3", "bulk-tail", "pre-header"}
        inner_obs = {r.definition.name for r in self.regions if r.definition.name in OPAQUE_SEGMENTS and r.stored_range_authenticated}
        outer_only = {"head-block-1", "head-block-2", "config-area", "payload-1"}
        outer_obs = {r.definition.name for r in self.regions if r.definition.name in OPAQUE_SEGMENTS and not r.stored_range_authenticated}
        add(
            "opaque-stored-bytes-coverage-mapped",
            "5 opaque regions inside verified MPEG-2 spans; 4 pre-descriptor/rec1 regions covered by !BCV only",
            f"inner={sorted(inner_obs)} outer_only={sorted(outer_obs)}",
            inner_obs == expected_inner and outer_obs == outer_only
            and all(r.integrity_coverage for r in self.regions),
        )
        pa = self.whole_image_patterns
        add(
            "pattern-a-pairing-and-alignment",
            "1,064 PATTERN_A blocks, all mod16==0, every 8-byte half paired (no independent 64-bit half blocks)",
            f"total={pa['pattern_a_total']} phases={pa['pattern_a_alignment_phases']} "
            f"h0={pa['pattern_a_half0_8byte_aligned']} h1={pa['pattern_a_half1_8byte_aligned']} paired={pa['pattern_a_paired_halves']}",
            pa["pattern_a_total"] == 1064
            and pa["pattern_a_alignment_phases"] == [0]
            and pa["pattern_a_half0_8byte_aligned"] == pa["pattern_a_half1_8byte_aligned"] == pa["pattern_a_paired_halves"] == 1064,
        )
        pb = pa["pattern_b"]
        lanes = pb.get("lane_counts", {}) if isinstance(pb, dict) else {}
        add(
            "pattern-b-stride-table-geometry",
            "37 PATTERN_B blocks in head-block-2 +0x330-based 0x30-stride records, lanes +0x00:+0x10:+0x20 = 16:16:5",
            f"count={pb.get('count')} lanes={lanes} span={pb.get('record_index_span')}",
            pb.get("count") == 37
            and lanes == {"0x0000000": 16, "0x0000010": 16, "0x0000020": 5}
            and all(by_name["head-block-2"].blocks["pattern_b_blocks"] == 37 for _ in (0,)),
        )
        mod_obs = {r.definition.name for r in self.regions if r.blocks["len_minus_8_mod_16_zero"]}
        add(
            "mod16-eq-8-opaque-framing",
            "exactly {head-block-1, payload-2, mid-payload, payload-3, bulk-tail, pre-header} have (len-8)%16==0",
            f"observed={sorted(mod_obs)}",
            mod_obs == set(MOD16_EQ_8_SEGMENTS),
        )
        struct_counts = {n: int(by_name[n].blocks["repeated_distinct"]) for n in ECB_STRUCTURED_SEGMENTS if n in by_name}
        nonrep_counts = {n: int(by_name[n].blocks["repeated_distinct"]) for n in NONREPEATING_OPAQUE_SEGMENTS if n in by_name}
        add(
            "block-structure-split-preserved",
            "head-block-2/config-area/payload-1 >= 40 repeated distinct blocks; pre-header == 1; non-repeating five <= 1",
            f"structured={struct_counts} nonrepeating={nonrep_counts}",
            all(struct_counts.get(n, 0) >= 40 for n in ("head-block-2", "config-area", "payload-1"))
            and struct_counts.get("pre-header") == 1
            and all(v <= 1 for v in nonrep_counts.values()),
        )
        add(
            "per-module-digests-honestly-unresolved",
            "5 non-zero declared payload digests + 2 stale empty-slot digests audited; 0 falsely claimed verified",
            f"audited={len(self.digest_audits)} verified={sum(bool(a['verified']) for a in self.digest_audits)}",
            len(self.digest_audits) == 7 and not any(a["verified"] for a in self.digest_audits),
            "Stored rec2/rec3 spans are nevertheless authenticated by LOADER+0x0E / SPHE+0x08 MPEG-2 CRCs.",
        )
        blockers_complete = all(
            b["exact_blocker"]
            and b["missing_requirements"]
            and b["ruled_out"]
            and b["validation_oracle"]
            and b["stored_bytes_authenticated_by"]
            for b in self.blockers
        )
        add(
            "every-inaccessible-region-has-explicit-blocker",
            "9 blockers, each with exact blocker, missing requirements, ruled-out transforms, coverage and oracle",
            f"blockers={len(self.blockers)} complete={blockers_complete}",
            len(self.blockers) == 9
            and {b["region"] for b in self.blockers} == set(OPAQUE_SEGMENTS)
            and blockers_complete,
        )
        carved_total = sum(d.length for d in self.segment_defs)
        gap_total = sum(int(g["length_dec"]) for g in self.gaps)
        add(
            "full-image-partition-preserved",
            "sum(16 segments) + sum(non-carve gaps) == image size; every gap is pure 0x00 or 0xFF",
            f"carved={carved_total} gaps={len(self.gaps)} gap_bytes={gap_total} total={carved_total + gap_total} size={self.size}",
            carved_total + gap_total == self.size and all(g["fill"] in ("0x00", "0xFF") for g in self.gaps),
        )
        add(
            "synthetic-lzma-mips-positive-control",
            "known-size 5d00008000 LZMA-Alone fixture decodes to 0x800 B with round-trip SHA-256 and MIPS checks",
            f"accepted={self.fixture['decoder']['accepted']} header={self.fixture['packed_header_hex']} "
            f"roundtrip={self.fixture['roundtrip_verified']} problems={self.fixture['mips_checks_failed']}",
            bool(
                self.fixture["roundtrip_verified"]
                and str(self.fixture["packed_header_hex"]).startswith("5d00008000")
            ),
        )
        return out

    # -- serialisation ------------------------------------------------------ #

    def summary(self) -> dict[str, object]:
        self.analyze()
        checks = self.checks()
        passed = sum(1 for c in checks if c["passed"])
        return {
            "size": self.size,
            "regions": len(self.regions),
            "decoded_verified_regions": sum(r.status == "decoded-verified" for r in self.regions),
            "inaccessible_regions": sum(r.status == "inaccessible" for r in self.regions),
            "materialised_files": len(self.artifacts),
            "non_carve_gaps": len(self.gaps),
            "solved_crc_checks": {
                "bcv_trailer": self.trailer.as_dict() if self.trailer else None,
                "sphe_header": u32_hex(self.main_header.stored_header_crc) if self.main_header else None,
                "sphe_main_span": u32_hex(self.main_header.stored_span_crc) if self.main_header else None,
                "loader_span": u32_hex(self.loader_header.stored_span_crc) if self.loader_header else None,
            },
            "opaque_with_inner_range_crc": sum(
                r.stored_range_authenticated for r in self.regions if r.status == "inaccessible"
            ),
            "opaque_outer_bcv_only": sum(
                not r.stored_range_authenticated for r in self.regions if r.status == "inaccessible"
            ),
            "pattern_a_blocks": self.whole_image_patterns["pattern_a_total"],
            "pattern_b_blocks": self.whole_image_patterns["pattern_b"]["count"],  # type: ignore[index]
            "per_module_digests_verified": sum(bool(a["verified"]) for a in self.digest_audits),
            "per_module_digests_audited": len(self.digest_audits),
            "blockers": len(self.blockers),
            "synthetic_fixture_roundtrip": bool(self.fixture["roundtrip_verified"]),
            "checks_passed": passed,
            "checks_total": len(checks),
        }

    def as_dict(self) -> dict[str, object]:
        self.analyze()
        return {
            "schema": EVIDENCE_SCHEMA,
            "phase": PHASE,
            "generated_by": "tools/decode_payloads",
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "verdict": (
                "Outer stored-range integrity is solved (CRC-32/MPEG-2 at SPHE+0x08, SPHE+0xFC and "
                "LOADER+0x0E plus big-endian CRC-32/ISO-HDLC in !BCV). Seven structural/plaintext regions "
                "are validated verbatim; nine opaque regions remain inaccessible because the payload "
                "cipher / SPI-descramble key or proprietary m_config fileencrypt 000012 transform is "
                "absent. No unvalidated plaintext is emitted."
            ),
            "summary": self.summary(),
            "integrity": {
                "trailer": self.trailer.as_dict() if self.trailer else None,
                "main_header": self.main_header.as_dict() if self.main_header else None,
                "loader_header": self.loader_header.as_dict() if self.loader_header else None,
                "secondary_net_metadata": (
                    {
                        **self.metadata_copy.as_dict(),
                        "boundary": "starts with u16le(0x004B); bounded before and after by erased 0xFF flash",
                        "identical_to_sphe_net_block": bool(
                            self.main_header
                            and self.main_header.net
                            and self.metadata_copy.body == self.main_header.net.body
                        ),
                    }
                    if self.metadata_copy
                    else None
                ),
                "repack_dependency_order": [
                    "1. (if module sizes move) update descriptor/sub-entry lma/off/len fields",
                    "2. LOADER+0x0E = CRC-32/MPEG-2([LOADER - file_len : LOADER])",
                    "3. SPHE+0x08   = CRC-32/MPEG-2([bsz*0x1000 : SPHE])",
                    "4. SPHE+0xFC   = CRC-32/MPEG-2(SPHE[0:0xFC])",
                    "5. size-4      = big-endian CRC-32/ISO-HDLC([0 : size-16])",
                ],
                "unresolved_for_repack": (
                    "Descriptor +0x00 and non-zero sub-entry +0x08 per-module digests are unresolved; "
                    "record 1 / payload-1 also lacks an inner range CRC. No signature is forged."
                ),
            },
            "regions": [r.as_dict() for r in self.regions],
            "non_carve_gaps": self.gaps,
            "whole_image_patterns": self.whole_image_patterns,
            "per_module_digest_audit": self.digest_audits,
            "synthetic_fixture": self.fixture,
            "blockers": self.blockers,
            "cross_cutting_unknowns": [
                {
                    "id": "X01",
                    "item": "Descriptor +0x00 / sub-entry +0x08 digest algorithm",
                    "detail": (
                        "Fails MPEG-2/ISO-HDLC (LE/BE, init 0/FFFFFFFF) on stored bytes in THDPl and on both "
                        "stored and unpacked bytes (with byte/word permutations) in the SPHE15 reference; "
                        "multi-polynomial sweep and >=3-field GF(2) solves found no consistent linear CRC. "
                        "Reference eCos checks MAIN_HEAD/LOADER_HEAD range CRCs and DB_SYS +0x1C MPEG-2 CRCs, "
                        "not per-descriptor +0x00 via that bytewise routine."
                    ),
                    "needed": "boot/ROM/m_config digest code or word-oriented hardware CRC specification",
                },
                {
                    "id": "X02",
                    "item": "Stale digests on empty slots",
                    "detail": "sub1 of record 2 (0x80EFD916) and sub1 of record 3 (0xA645B9CC) have off=len=0 but non-zero digests; preserved, never treated as payloads.",
                    "needed": "per-module digest algorithm + earlier build layout to confirm retired-slot origin",
                },
                {
                    "id": "X03",
                    "item": "SPHE15 sub76 LMA 0x9E000000 vs reference 0x98000000",
                    "detail": "SPHE header area is plaintext and dual-CRC verified; its declared load address remains a vendor-loader mapping hypothesis.",
                    "needed": "decrypted secondBoot/loader memory map (PHASE 05/06 after key recovery)",
                },
                {
                    "id": "X04",
                    "item": "Same-board differential sample",
                    "detail": "No Troy v1.2.9 binary is present in the allowed source set; only external download listings exist.",
                    "needed": "user-supplied v1.2.9 image recorded with size/SHA-256 for block-level diffing",
                },
            ],
            "reference_contracts": self.reference_contracts,
            "updater_and_tool_study": self.tool_findings,
            "evidence": self.evidence,
            "checks": self.checks(),
        }


# --------------------------------------------------------------------------- #
# Manifests, materialisation and Markdown report
# --------------------------------------------------------------------------- #

MANIFEST_FIELDS = [
    "region",
    "kind",
    "status",
    "offset",
    "length",
    "load_addr",
    "unpacked",
    "transform",
    "input_sha256",
    "output",
    "output_size",
    "sha256",
    "md5",
    "decoder_params",
    "validation",
    "confidence",
    "blocker_id",
]


def manifest_rows(analysis: TransformAnalysis) -> list[dict[str, object]]:
    """One manifest row per materialised artifact (7 firmware + 2 synthetic)."""
    import json

    analysis.analyze()
    rows: list[dict[str, object]] = []
    for art in analysis.artifacts:
        synthetic = art.source_offset is None
        rows.append(
            {
                "region": art.region,
                "kind": "synthetic-fixture" if synthetic else "verified-plaintext-slice",
                "status": "validated",
                "offset": "" if synthetic else hexs(art.source_offset),
                "length": "" if art.source_length is None else hexs(art.source_length),
                "load_addr": "",
                "unpacked": "",
                "transform": art.transform,
                "input_sha256": art.sha256 if synthetic and art.relpath.endswith(".bin") else (
                    next(
                        (r.input_sha256 for r in analysis.regions if r.definition.name == art.region),
                        "",
                    )
                ),
                "output": art.relpath,
                "output_size": art.size,
                "sha256": art.sha256,
                "md5": art.md5,
                "decoder_params": json.dumps(art.decoder_params, sort_keys=True, separators=(",", ":")),
                "validation": art.validation,
                "confidence": art.confidence,
                "blocker_id": "",
            }
        )
    return rows


def materialise_artifacts(analysis: TransformAnalysis, decoded_dir: Path) -> list[dict[str, object]]:
    """Write validated outputs only; return manifest-compatible file records."""
    analysis.analyze()
    written: list[dict[str, object]] = []
    expected_paths: set[Path] = set()
    for art in analysis.artifacts:
        if art.confidence == "failed":
            raise ValueError(f"refusing to write failed artifact {art.name}")
        # Re-validate every output against the source image before writing.
        if art.source_offset is not None and art.source_length is not None:
            src = analysis.data[art.source_offset : art.source_offset + art.source_length]
            if art.transform.startswith("none") and art.payload != src:
                raise ValueError(f"verbatim output {art.name} diverged from source slice")
        target = decoded_dir / Path(art.relpath).relative_to("decoded")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(art.payload)
        expected_paths.add(target.resolve())
        written.append(
            {
                "output": art.relpath,
                "path": str(target),
                "size": art.size,
                "sha256": art.sha256,
                "md5": art.md5,
            }
        )
    # Remove stale generated binaries so a dropped output cannot linger on disk.
    for pattern in ("*.bin", "fixtures/*.bin", "fixtures/*.lzma"):
        for stale in decoded_dir.glob(pattern):
            if stale.is_file() and stale.resolve() not in expected_paths:
                stale.unlink()
    return written


def render_markdown(analysis: TransformAnalysis) -> str:
    """Deterministic human-readable PHASE 04 report (no timestamps/host paths)."""
    analysis.analyze()
    s = analysis.summary()
    main, ldr, tr = analysis.main_header, analysis.loader_header, analysis.trailer
    pa = analysis.whole_image_patterns
    pb = pa["pattern_b"] if isinstance(pa["pattern_b"], dict) else {}
    lines: list[str] = []
    w = lines.append

    w("# PHASE 04 — Transform & integrity-layer pipeline")
    w("")
    w(f"- **Artifact:** `{analysis.path}` ({analysis.size:,} bytes / `{hexs(analysis.size)}`)")
    w(f"- **SHA-256:** `{analysis.sha256}`")
    w("- **Tool:** `tools/decode_payloads` (Python 3.11+ standard library only; read-only on `bin/`)")
    w(f"- **Checks:** {s['checks_passed']}/{s['checks_total']} passed")
    w("")
    w("## Verdict")
    w("")
    w("The image has **two separable protection layers**, and PHASE 04 solves one of them:")
    w("")
    w("1. **Stored-range integrity — solved and verified.** In addition to the")
    w("   PHASE 01 `!BCV` big-endian CRC-32/ISO-HDLC over the whole file, the")
    w("   `SPHE15` main header and `LOADER` record carry **CRC-32/MPEG-2**")
    w("   (`poly=0x04C11DB7`, `init=0xFFFFFFFF`, MSB-first, no reflection, `xorout=0`)")
    w("   over exact stored spans. All four recomputed values match the image.")
    w("2. **Payload confidentiality / obfuscation — still blocked.** Seven")
    w("   structural/plaintext regions need no cipher transform and are validated")
    w("   verbatim into `decoded/`. The remaining **nine regions** reject every")
    w("   stdlib compressor at offset 0 and remain inaccessible: four show strong")
    w("   16-byte block repetition (`PATTERN_A` / `PATTERN_B`, consistent with an")
    w("   ECB-style layer over zero/fill) and five are non-repeating high entropy.")
    w("   No unvalidated bytes are written to `decoded/`; each inaccessible region")
    w("   lists its exact blocker, missing requirement, ruled-out transforms and")
    w("   acceptance oracle below.")
    w("")
    w("High entropy alone is never treated as proof of encryption. Where structure")
    w("is inferred (`PATTERN_A` as probable `E_K(00*16)`), that interpretation is")
    w("labelled *probable*; the block counts and alignments themselves are *confirmed*.")
    w("")

    w("## 1. Solved integrity layers (recomputed on every run)")
    w("")
    w("| Field | Endianness | Algorithm | Covered stored range | Stored | Computed | Status |")
    w("|---|---|---|---|---|---|---|")
    if main:
        w(
            f"| `SPHE+0xFC` | LE u32 | CRC-32/MPEG-2 | `SPHE[0:0xFC]` (`{hexs(main.offset)}`..`{hexs(main.offset + 0xFC)}`) "
            f"| `{u32_hex(main.stored_header_crc)}` | `{u32_hex(main.computed_header_crc)}` | {'verified' if main.header_verified else 'FAIL'} |"
        )
        w(
            f"| `SPHE+0x08` | LE u32 | CRC-32/MPEG-2 | `[{hexs(main.span_start)}, {hexs(main.span_end)})` ({main.file_len:,} B) "
            f"| `{u32_hex(main.stored_span_crc)}` | `{u32_hex(main.computed_span_crc)}` | {'verified' if main.span_verified else 'FAIL'} |"
        )
    if ldr:
        w(
            f"| `LOADER+0x0E` | LE u32 (unaligned) | CRC-32/MPEG-2 | `[{hexs(ldr.span_start)}, {hexs(ldr.offset)})` ({ldr.file_len:,} B) "
            f"| `{u32_hex(ldr.stored_span_crc)}` | `{u32_hex(ldr.computed_span_crc)}` | {'verified' if ldr.span_verified else 'FAIL'} |"
        )
    if tr:
        w(
            f"| `size-4` (`!BCV`) | BE u32 | CRC-32/ISO-HDLC | `[0x0000000, {hexs(tr.offset)})` ({tr.offset:,} B) "
            f"| `{u32_hex(tr.stored_crc)}` | `{u32_hex(tr.computed_crc)}` | {'verified' if tr.verified else 'FAIL'} |"
        )
    w("")
    w("### Cross-validation")
    w("")
    w("- **Standard check vector:** `crc32_mpeg2(b\"123456789\") == 0x0376E6E7`,")
    w("  `crc32_mpeg2(b\"\") == 0xFFFFFFFF`. `crc32_mpeg2` uses slicing-by-4 over")
    w("  big-endian words with a bytewise tail; unit tests cross-check it against")
    w("  the literal single-table recurrence on every tail length.")
    w("- **Independent unencrypted SPHE15 sample:** the same three fields verify")
    w("  on the ECHOLINK S1+ reference image (`SPHE+0xFC = 0x747FAE40`,")
    w("  `SPHE+0x08 = 0x3E12D876` over `[0x80000, 0x770000)`,")
    w("  `LOADER+0x0E = 0x8BAACCF6` over `[0x10000, 0x59A9D)`).")
    w("- **In-firmware code:** reference `rec2_main` `0x80098620` (`+0x88620`) and")
    w("  `rec1_sub0` `0x817B7FD0` (`+0x68B78`) implement the exact bytewise")
    w("  table recurrence; `CheckCRC` (`0x817B9E3C`, `+0x6A9E4`) is called at")
    w("  `+0x6B20C` for `MAIN_HEAD.crc32` (`+0x08`, length `+0x0C`) and at `+0x6B300`")
    w("  for `LOADER_HEAD.crc32` (unaligned `lwl/lwr` at `+0x0E`, length `+0x12`).")
    w("  Header checks at `rec1_sub0+0x6AB98` / `rec2_main+0x6EB24` pass length")
    w("  `0xFC` and compare against `SPHE+0xFC`.")
    w("- **Parser/repair source:** `takitr/mycode:rom_parse/rom_header.cpp` uses")
    w("  the same polynomial table and repair order. Its `MAIN_HEAD_t` declaration")
    w("  packs one byte short in `reserve[]`; the firmware's own `calc_crc(hdr, 0xFC)`")
    w("  / `lwl/lwr 0xFC` check fixes `ui32HeaderCrc` unambiguously at **`+0xFC`**.")
    w("")

    w("### Parsed plaintext headers")
    w("")
    if main:
        w(
            f"- **`SPHE15` @ `{hexs(main.offset)}`:** `bootloader_pages={main.bootloader_pages}` "
            f"(`{main.bootloader_pages} * 0x1000 = {hexs(main.span_start)}`), `file_len={hexs(main.file_len)}` "
            f"(ends exactly at the `SPHE15` header), build RTC `{main.rtc.iso()}`, "
            f"OUI `{main.oui_hex}`, `sw_model={main.sw_model}`, `sw_version={main.sw_version}`, "
            f"`hw_model={main.hw_model}`, `hw_version={main.hw_version}`."
        )
    if ldr:
        w(
            f"- **`LOADER` @ `{hexs(ldr.offset)}` (`0x80` B):** `main_ver={ldr.main_ver}`, "
            f"`sub_ver={ldr.sub_ver}`, `app_ver={ldr.app_ver}`, `bootloader_type={ldr.bootloader_type}`, "
            f"`file_len={hexs(ldr.file_len)}` (reaches back to descriptor `{hexs(ldr.span_start)}`), "
            f"RTC `{ldr.rtc.iso()}`, OUI `{ldr.oui_hex}`, models "
            f"`{ldr.sw_model}/{ldr.hw_model}/{ldr.hw_version}` — all matching `SPHE15`."
        )
    if main and main.net:
        w(
            f"- **TFTP net block @ `SPHE+0x100` (`{hexs(main.net.offset)}`):** `u16le = {main.net.declared_length}` "
            f"(`0x{main.net.declared_length:02X}`), exactly `{main.net.declared_length}` body bytes containing "
            f"`{main.net.tftp_url}`, `{main.net.login}`, `{main.net.secret}` (3 NUL terminators)."
        )
        w("  Note that `+0x100..+0x14C` lies **after** the `0xFC`-byte header CRC; it is")
        w("  validated by its length prefix, NUL layout, exact duplicate below, and `!BCV`.")
    if analysis.metadata_copy:
        w(
            f"- **Secondary copy @ `{hexs(analysis.metadata_copy.offset)}`:** byte-identical 77-byte block "
            f"starting with `u16le(0x004B)`, bounded before and after by erased `0xFF` flash."
        )
    w("")

    w("### Coverage and safe repack order")
    w("")
    w("- `LOADER+0x0E` authenticates descriptor 2, `payload-2` and `mid-payload`")
    w("  (including inter-payload `0xFF` padding) up to the `LOADER` record.")
    w("- `SPHE+0x08` authenticates descriptor 3, `payload-3`, `bulk-tail` and")
    w("  `pre-header` up to the `SPHE15` header.")
    w("- **Gap in inner coverage:** the pre-descriptor area (`0x0`..`0x10000`) and")
    w("  record 1 / `payload-1` (`[0x10000, 0x26400)`) are covered **only** by the")
    w("  outer `!BCV` CRC-32; neither inner MPEG-2 span includes them.")
    w("- Dependency order after any authorised scratch edit: update moved module")
    w("  offsets/sizes -> `LOADER+0x0E` -> `SPHE+0x08` -> `SPHE+0xFC` -> `!BCV` BE CRC.")
    w("  `repack_verified_crcs()` implements this **in memory only** for round-trip")
    w("  tests. It does **not** resolve descriptor `+0x00` / sub-entry `+0x08` words")
    w("  and does not create or bypass any authenticity signature. Nothing produced")
    w("  by this repository is safe to flash.")
    w("")

    w("## 2. Region-by-region transform decision")
    w("")
    w("Every one of the 16 PHASE 03 sections is classified independently. Multiple")
    w("layers are tracked separately: outer `!BCV`, inner `LOADER`/`SPHE` MPEG-2")
    w("range CRC, per-module digest, block framing, and inner compression.")
    w("")
    w("| Region | Offset | Length | LMA / unpacked | Classification | Inner range CRC | Output |")
    w("|---|---|---|---|---|---|---|")
    for r in analysis.regions:
        d = r.definition
        lma = f"`0x{d.load_addr:08X}` / `{hexs(d.unpacked)}`" if d.load_addr is not None and d.unpacked is not None else "—"
        inner = "yes" if r.stored_range_authenticated else "no (`!BCV` only)"
        out_cell = f"`{r.output}`" if r.output else f"none (`{r.blocker_id}`)"
        w(
            f"| `{d.name}` | `{hexs(d.offset)}` | `{hexs(d.length)}` | {lma} | "
            f"{r.classification} | {inner} | {out_cell} |"
        )
    w("")
    w("### Validated decoded outputs (`decoded/manifest.{csv,json}`)")
    w("")
    w("| File | Source | Size | Transform | SHA-256 (first 16) | Validation |")
    w("|---|---|---|---|---|---|")
    for art in analysis.artifacts:
        src = f"`{hexs(art.source_offset)}`+`{hexs(art.source_length)}`" if art.source_offset is not None and art.source_length is not None else "synthetic"
        w(
            f"| `{art.relpath}` | {src} | {art.size:,} | `{art.transform}` | "
            f"`{art.sha256[:16]}…` | {art.validation} |"
        )
    w("")
    w("Full input/output SHA-256 **and** MD5 digests, decoder parameters, validation")
    w("strings and blocker IDs are in `decoded/manifest.csv`, `decoded/manifest.json`")
    w("and `reports/transform-pipeline.json`. Generated `.bin`/`.lzma` files are")
    w("git-ignored (like `segments/raw/*.bin`) and regenerate byte-for-byte with")
    w("`make decode`; CI hashes every materialised file against the manifest.")
    w("")

    w("### Non-carve constant fill")
    w("")
    w(f"{len(analysis.gaps)} gaps between carved sections total "
      f"{sum(int(g['length_dec']) for g in analysis.gaps):,} bytes; each is pure `0x00` or pure `0xFF`.")
    w("Together with the 16 sections they partition all 13,352,976 bytes exactly.")
    w("")
    w("| After -> before | Range | Length | Fill |")
    w("|---|---|---|---|")
    for g in analysis.gaps:
        w(f"| `{g['after']}` -> `{g['before']}` | `[{g['offset']}, {g['end']})` | `{g['length']}` | `{g['fill']}` |")
    w("")

    w("## 3. Block structure and framing evidence")
    w("")
    w(
        f"- **`PATTERN_A` (`{PATTERN_A.hex()}`):** {pa['pattern_a_total']} occurrences whole-image, "
        f"**all** at `offset % 16 == 0` — `head-block-2` 11, `config-area` 953, "
        f"`payload-1` 39, `pre-header` 61. Longest runs: `config-area` 571 blocks at "
        f"`+0x5B30`, `config-area` 155 at `+0x1650`, `config-area` 122 at `+0x0860`, "
        f"`pre-header` 61 at `+0x30`, `payload-1` 21 at `+0x30`."
    )
    w(
        f"- **128-bit, not two 64-bit halves:** on 8-byte alignment, `A[0:8]` occurs "
        f"{pa['pattern_a_half0_8byte_aligned']} times and `A[8:16]` {pa['pattern_a_half1_8byte_aligned']} "
        f"times, paired as `A[0:8]||A[8:16]` {pa['pattern_a_paired_halves']} times "
        f"({pa['pattern_a_unaligned16_half0']} half-only hits). Under a block-cipher reading "
        f"that points to one 16-byte zero/fill block, not independent 8-byte blocks."
    )
    if pb:
        w(
            f"- **`PATTERN_B` (`{PATTERN_B.hex()}`):** {pb.get('count')} blocks, all inside "
            f"`head-block-2` (`{pb.get('first_file_offset')}`..`{pb.get('last_file_offset')}`), "
            f"16-byte aligned within `0x30`-byte records based at `{pb.get('record_base_file_offset')}` "
            f"(`head-block-2+0x330`): lane `+0x00` x16, `+0x10` x16, `+0x20` x5 across "
            f"{pb.get('records_in_span')} record slots (indices {pb.get('record_index_span')}). "
            f"A constant encrypted field in a 48-byte record table is probable; its plaintext is unknown."
        )
    w(
        "- **Mod-16 == 8 framing:** `head-block-1` (`0x318`), `payload-2` (`0x15058`), "
        "`mid-payload` (`0x18E78`), `payload-3` (`0x17CC58`), `bulk-tail` (`0xABAE68`) "
        "and `pre-header` (`0x508`) all satisfy `(len - 8) % 16 == 0`, consistent "
        "with an 8-byte prefix/trailer around 16-byte blocks or block-aligned "
        "scrambler framing; alignment alone does not prove a block cipher."
    )
    w(
        "- **Split:** `head-block-2`, `config-area` and `payload-1` each have >= 40 "
        "distinct non-fill repeated 16-byte blocks; `pre-header` has 1 (`PATTERN_A`); "
        "`head-block-1`, `payload-2`, `mid-payload`, `payload-3` have 0 and `bulk-tail` "
        "has 1 (`9c5e685f…` x2, chance level in 703k blocks)."
    )
    w("")

    w("## 4. Reference format & updater/service-tool study")
    w("")
    w("### Unencrypted SPHE15 reference contract (ECHOLINK S1+ NEW)")
    w("")
    w("Source: `FrenchPythonLover/echolink_hacking`, sample SHA-256")
    w("`a99772d0b3c3b2d7287a7b3fd09576d30cc5ecd962cc28cb83306c0f11ef9424`")
    w("(15,007,744 bytes). It shares `SPHE15`, `LOADER`, `demo_1500@sunmedia`")
    w("`rom_net_upgrade.bin` metadata and the `0x20` + `0x1C` descriptor geometry,")
    w("but has no `PATTERN_A`/`PATTERN_B` and no `!BCV` trailer. No bytes from this")
    w("third-party sample are copied into `decoded/` or committed.")
    w("")
    w("- Three modules are **known-size LZMA-Alone** streams decoded by stdlib")
    w("  `lzma.FORMAT_ALONE`: `rec1_sub0` `[0x25800,+0x3429D)` -> `0x88570` B")
    w("  (VMA `0x8174F458`, header `5d 00 00 80 00`), `rec2_main` `[0x81000,+0x7D041)`")
    w("  -> `0x13DFD8` B (VMA `0x80010000`, header `5d 00 00 80 00`), and `rec2_sub0`")
    w("  `[0xFF000,+0x66FFDE)` -> `0x285C240` B (VMA `0x8249A5C0`, header")
    w("  `5d 00 00 00 01`, 16 MiB dictionary). All use `lc=3, lp=0, pb=2`.")
    w("- `rec1_sub0` `system_others.c` (`bootLambo86`, `+0x681F8..+0x68540`) shows")
    w("  the loader contract: `m_info` is `0x1C` bytes; low type bits select raw")
    w("  copy (0), LZMA unzip `0x81620244` from staging `0x83800000` (1), or")
    w("  HWGZIP unzip `0x81621938` (2), followed by cache flush and `jr m_info.vma`.")
    w("  Sunplus HWGZIP is a hardware-assisted deflate path, not plain gzip framing.")
    w("- Even in this unencrypted reference, `rec1_boot` (`[0x10400,+0x15244)` @")
    w("  `0x81600000`) begins `53 50 00 C0` (`SP\\0\\xC0`, H=7.9973) and rejects")
    w("  stdlib zlib/raw-deflate/bzip2/LZMA; and descriptor `+0x00` / sub `+0x08`")
    w("  match no tested stored or unpacked CRC permutation.")
    w("")
    w("### Synthetic positive control (stdlib)")
    w("")
    fx = analysis.fixture
    w(
        f"`decode_payloads` builds a deterministic **non-vendor** 2 KiB MIPS32-LE "
        f"buffer (prologue/epilogue, `0x0376E6E7` MPEG-2 check constant, banner and "
        f"table), packs it with stdlib `FILTER_LZMA1` (`lc=3, lp=0, pb=2`, "
        f"`dict=8 MiB`) and a known-size `u64le` header (`{fx['packed_header_hex']}`), "
        f"then decodes it through `decode_lzma_alone`. Acceptance requires complete "
        f"EOS, zero trailing bytes, declared size `== 0x800`, round-trip SHA-256 "
        f"`{fx['unpacked_sha256'][:16]}…`, and all MIPS/banner/check-word assertions "
        f"(status: **{'PASS' if fx['roundtrip_verified'] else 'FAIL'}**)."
    )
    w("")

    w("### Tools and offline findings")
    w("")
    for item in analysis.tool_findings:
        w(f"- **{item['tool']}**" + (f" ({item['url']}):" if item["url"] else ":"))
        w(f"  {item['contract']}")
        w(f"  *Limit/blocker:* {item['blocker']}")
    w("")

    w("## 5. Per-module digest audit (still unresolved)")
    w("")
    w("Unlike the four verified container/range CRCs above, the per-descriptor")
    w("`+0x00` word and non-zero sub-entry `+0x08` words do **not** equal")
    w("CRC-32/MPEG-2 or CRC-32/ISO-HDLC (LE or BE) over their stored payload")
    w("bytes. Earlier blind multi-polynomial sweeps and GF(2) linear solves over")
    w("three or more independent fields also found no consistent linear CRC")
    w("(two-item linear 'fits' have 64 unknowns for <=32 equations and were")
    w("rejected as underdetermined). In the reference eCos image, `calc_crc`")
    w("verifies `SPHE`/`LOADER` ranges and `DB_SYS` `+0x1C` record CRCs rather")
    w("than descriptor `+0x00`, leaving a word-oriented, salted, packer-side or")
    w("hardware-assisted digest as open possibilities.")
    w("")
    w("| Segment / slot | Field | Stored digest | Stored MPEG-2 (LE) | Stored ISO-HDLC (LE) | Verified |")
    w("|---|---|---|---|---|---|")
    for a in analysis.digest_audits:
        obs = a.get("observed", {})
        w(
            f"| `{a['segment']}` | `{a['field']}` | `{a['expected']}` | "
            f"`{obs.get('crc32_mpeg2_le', 'n/a')}` | `{obs.get('crc32_iso_hdlc_le', 'n/a')}` | "
            f"{'yes' if a['verified'] else 'no (unresolved)'} |"
        )
    w("")
    w("Practical consequence: edits inside `[0x26400, 0x54A78)` or `[0x80000,")
    w("0xCBA000)` still have solved outer range checks, but standalone per-module")
    w("verification and any edit to record 1 / `payload-1` still need this digest")
    w("algorithm (or boot-code confirmation that it is ignored).")
    w("")

    w("## 6. Inaccessible regions — exact blockers and acceptance oracles")
    w("")
    for b in analysis.blockers:
        w(f"### `{b['id']}` — `{b['region']}` (`{b['offset']}` + `{b['length']}`)")
        w("")
        w(f"- **Subclass:** {b['subclass']}; `(len-8)%16==0`: `{b['mod16_eq_8_framing']}`"
          + (f"; LMA `{b['load_addr']}`, unpacked `{b['unpacked']}`" if b["load_addr"] else ""))
        w(f"- **Stored-byte integrity:** {'; '.join(b['stored_bytes_authenticated_by'])}")
        w(f"- **Exact blocker:** {b['exact_blocker']}")
        w("- **Missing requirements:**")
        for req in b["missing_requirements"]:
            w(f"  - {req}")
        w("- **Ruled out:**")
        for neg in b["ruled_out"]:
            w(f"  - {neg}")
        w(f"- **Validation oracle for any future decode:** {b['validation_oracle']}")
        w(f"- **Raw evidence:** `{b['raw_evidence']}`")
        w("")

    w("### Cross-cutting unknowns")
    w("")
    w("- **Stale empty-slot digests:** `record@0x26400 sub1+0x08 = 0x80EFD916` and")
    w("  `record@0x80000 sub1+0x08 = 0xA645B9CC` have `off=len=0`; preserved as")
    w("  retired/stale metadata, never carved.")
    w("- **`SPHE15` LMA:** sub76 declares `0x9E000000` in THDPl (`0x98000000` in the")
    w("  reference); the header bytes themselves are plaintext and verified, while")
    w("  the runtime mapping waits for decrypted loader code.")
    w("- **Matching version:** differential analysis against Troy v1.2.9 requires a")
    w("  same-board v1.2.9 binary supplied with size and SHA-256; none is bundled or")
    w("  fetched silently.")
    w("")

    w("## 7. Evidence ledger")
    w("")
    w("| ID | Offsets / anchors | Observation | Method | Confidence |")
    w("|---|---|---|---|---|")
    for e in analysis.evidence:
        offs = ", ".join(f"`{o}`" for o in e["offsets"][:4]) + ("…" if len(e["offsets"]) > 4 else "")
        w(f"| {e['id']} | {offs} | {e['observation']} | {e['method']} | {e['confidence']} |")
    w("")

    w("## 8. Exit-criterion audit")
    w("")
    w("- [x] **Every claimed decoded region has a reproducible transform and passes")
    w("      a meaningful validation check:** 7 verbatim plaintext regions pass")
    w("      magic + extent + length/duplicate and/or covering CRC checks; the")
    w("      synthetic LZMA-Alone fixture passes strict stream, size, round-trip")
    w("      digest and MIPS32-LE structural checks.")
    w("- [x] **Every inaccessible region is explicitly listed with precise remaining")
    w("      requirements:** all 9 opaque regions have a dedicated blocker record")
    w("      (`B-*`), negative-evidence list, covering-CRC status and validation")
    w("      oracle; per-module digests and the absent v1.2.9 sample are listed")
    w("      separately.")
    w("- [x] **No fabricated decodes / no forged signatures:** inaccessible regions")
    w("      emit no `decoded/*.bin`; `bin/` is read-only; repack math is confined")
    w("      to in-memory round-trip tests.")
    w("")
    w("| Check | Expected | Observed | Result |")
    w("|---|---|---|---|")
    for c in analysis.checks():
        obs = str(c["observed"]).replace("|", "\\|").replace("\n", " ")
        if len(obs) > 180:
            obs = obs[:177] + "..."
        w(
            f"| `{c['check']}` | {c['expected']} | {obs} | "
            f"{'PASS' if c['passed'] else 'FAIL'} |"
        )
    w("")
    w("## Handoff to PHASE 05+")
    w("")
    w("- Use `decoded/` for the verified `SPHE15`, `LOADER`, descriptor records,")
    w("  TFTP metadata and `!BCV` trailer structures immediately.")
    w("- Do **not** load `segments/raw/payload-{2,3}.bin`, `mid-payload.bin` or")
    w("  `bulk-tail.bin` into a disassembler as plaintext MIPS: their ISA/VMA pairs")
    w("  (`MIPS:LE:32` at `0x81600000`, `0x816B8B40`, `0x80010000`, `0x81EBC170`)")
    w("  apply **after** the blocker in section 6 is resolved.")
    w("- Highest-leverage next step for payload recovery: obtain either the")
    w("  board/OTP key or descramble path from zeroBoot/secondBoot/ROM or an")
    w("  official Troy/Sunmedia offline updater (`m_config fileencrypt 000012`")
    w("  equivalent), and/or a hash-recorded Troy v1.2.9 image for differential")
    w("  block analysis. Any candidate decoder must be added behind the per-region")
    w("  oracle above before its output enters `decoded/`.")
    w("")
    return "\n".join(lines)
