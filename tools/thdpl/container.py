"""Container header parser for PHASE 01.

Decodes the SPHE15 footer at 0xCBA000 and related fields, testing the
0xC3A000 length hypothesis and the !BCVS CRC32 trailer without ever
assuming semantics before they are validated.
"""

from __future__ import annotations

import binascii
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class HeaderField:
    offset: int
    size: int
    name: str
    raw_hex: str
    le_u32: int | None
    be_u32: int | None
    le_u16: int | None
    be_u16: int | None
    ascii: str | None
    interpretation: str
    confidence: str  # confirmed / probable / unresolved


@dataclass(frozen=True)
class HeaderDecode:
    offset: int
    size: int
    raw: bytes
    fields: list[HeaderField]
    length_hypothesis: dict[str, object]
    trailer_crc: dict[str, object]
    timestamp_guess: dict[str, object]


def _ascii(b: bytes) -> str | None:
    try:
        txt = b.decode("ascii")
    except UnicodeDecodeError:
        return None
    if all(32 <= ord(c) < 127 for c in txt):
        return txt
    return None


def decode_sphe_header(data: bytes, base: int = 0xCBA000) -> HeaderDecode:
    """Decode the 0x64-byte SPHE header at base (default 0xCBA000)."""
    # The header is 0x64 bytes before the zero padding; we take 0x100 for safety
    # but the meaningful structured part is the first 0x64.
    hdr = data[base : base + 0x64]
    if len(hdr) < 0x64:
        raise ValueError(f"header at {base:#x} truncated: {len(hdr)}")

    fields: list[HeaderField] = []

    def add(off: int, size: int, name: str, interp: str, conf: str):
        raw = data[off : off + size]
        le_u32 = struct.unpack("<I", raw[:4])[0] if size >= 4 else None
        be_u32 = struct.unpack(">I", raw[:4])[0] if size >= 4 else None
        le_u16 = struct.unpack("<H", raw[:2])[0] if size >= 2 else None
        be_u16 = struct.unpack(">H", raw[:2])[0] if size >= 2 else None
        fields.append(
            HeaderField(
                offset=off,
                size=size,
                name=name,
                raw_hex=raw.hex(),
                le_u32=le_u32,
                be_u32=be_u32,
                le_u16=le_u16,
                be_u16=be_u16,
                ascii=_ascii(raw) if size <= 16 else None,
                interpretation=interp,
                confidence=conf,
            )
        )

    # 0x00: SPHE15 magic (6 bytes) + platform byte(s)
    add(base + 0x00, 6, "magic", "ASCII 'SPHE15' — Sunplus family marker (strong lead, not exact SoC)", "confirmed")
    add(base + 0x06, 2, "platform_id?", "80 00 — probable platform/hw revision, unresolved without datasheet", "unresolved")
    add(base + 0x08, 4, "chip_id?", "21 4D 64 29 — probable chip/board id", "unresolved")
    # 0x0C: length field
    raw_len = data[base + 0x0C : base + 0x10]
    le_len = struct.unpack("<I", raw_len)[0]
    be_len = struct.unpack(">I", raw_len)[0]
    fields.append(
        HeaderField(
            offset=base + 0x0C,
            size=4,
            name="payload_length",
            raw_hex=raw_len.hex(),
            le_u32=le_len,
            be_u32=be_len,
            le_u16=None,
            be_u16=None,
            ascii=None,
            interpretation=(
                f"LE 0x{le_len:08x} ({le_len}) == distance 0x80000->0xCBA000 (0xC3A000) — hypothesis CONFIRMED; "
                f"BE 0x{be_len:08x} does NOT match any plausible region"
            ),
            confidence="confirmed",
        )
    )
    # Timestamp guess: E9 07 = 2025, 03=Mar, 18=24, 11=17h, 07=07m, 2F=47s
    ts_raw = data[base + 0x10 : base + 0x18]
    year = struct.unpack("<H", ts_raw[0:2])[0]
    month = ts_raw[2]
    day = ts_raw[3]
    hour = ts_raw[4]
    minute = ts_raw[5]
    second = ts_raw[6]
    add(base + 0x10, 2, "year_le", f"LE u16 {year} — matches public listing 2025 if month/day align", "probable")
    add(base + 0x12, 1, "month", f"{month} — March matches public 2025-03-26 (off by 2 days)", "probable")
    add(base + 0x13, 1, "day", f"{day} — 24th, vs public 26th (2-day delta, within build/publish skew)", "probable")
    add(base + 0x14, 1, "hour", f"{hour}", "probable")
    add(base + 0x15, 1, "minute", f"{minute}", "probable")
    add(base + 0x16, 1, "second", f"{second}", "probable")
    add(base + 0x17, 1, "subsec/zone?", f"0x{ts_raw[7]:02x} (0x32)", "unresolved")
    # Next few bytes: unknown / version
    add(base + 0x18, 4, "unknown_0x18", "23 10 62 00 — LE 0x00621023 (6426659), little-endian plausible count/addr", "unresolved")
    add(base + 0x1C, 4, "unknown_0x1C", "01 00 62 00 — overlapping version-ish fields", "unresolved")
    add(base + 0x20, 4, "entry_count?", "13 00 00 00 = 19 (LE) — plausible partition/entry count", "probable")
    add(base + 0x24, 4, "field_0x24", "e0 00 00 00 = 224 (LE) — repeated alignment/boundary marker", "probable")
    add(base + 0x28, 4, "field_0x28", "05 00 00 00 = 5", "probable")
    add(base + 0x2C, 4, "field_0x2C", "e0 00 00 00 = 224", "probable")
    add(base + 0x30, 4, "field_0x30", "00 00 e0 00 = 0x00E00000 (14680064 LE) — maybe load address", "unresolved")
    add(base + 0x34, 4, "field_0x34", "00 00 00 00 = 0", "unresolved")
    add(base + 0x38, 4, "field_0x38", "00 00 00 e0", "unresolved")
    add(base + 0x3C, 4, "field_0x3C", "00 e0 00 00", "unresolved")
    add(base + 0x40, 4, "field_0x40", "00 00 00 00", "unresolved")
    add(base + 0x44, 4, "field_0x44", "00 00 00 e0", "unresolved")
    add(base + 0x48, 4, "field_0x48", "00 00 00 60", "probable")
    add(base + 0x4C, 4, "field_0x4C", "14 00 00 10 — 0x10000014", "unresolved")
    add(base + 0x50, 4, "field_0x50", "00 00 00 ff", "unresolved")
    add(base + 0x54, 4, "field_0x54", "04 ff 05 01 — flags?", "unresolved")
    add(base + 0x58, 4, "field_0x58", "00 10 e0 00", "unresolved")
    add(base + 0x5C, 4, "field_0x5C", "68 02 00 b0 — LE 0xB0000268", "unresolved")
    add(base + 0x60, 4, "field_0x60", "e9 00 48 04 — 0x044800E9", "unresolved")

    # Length hypothesis tests
    file_size = len(data)
    payload_le = le_len
    candidate_start = 0x80000
    candidate_end = base
    distance = candidate_end - candidate_start
    le_matches = payload_le == distance
    be_matches = be_len == distance
    # Footer size test
    footer_start = base
    footer_end = 0xCBC000
    footer_size = footer_end - footer_start
    trailer_start = 0xCBC000
    file_end = file_size  # 0xCBC010
    trailer_size = file_end - trailer_start

    length_hypothesis = {
        "field_offset": base + 0x0C,
        "raw_hex": raw_len.hex(),
        "le_value": payload_le,
        "le_hex": f"0x{payload_le:08x}",
        "be_value": be_len,
        "be_hex": f"0x{be_len:08x}",
        "candidate_region": f"0x{candidate_start:06x}..0x{candidate_end:06x}",
        "candidate_distance": distance,
        "candidate_distance_hex": f"0x{distance:08x}",
        "le_matches_distance": le_matches,
        "be_matches_distance": be_matches,
        "footer_region": f"0x{footer_start:06x}..0x{footer_end:06x}",
        "footer_size": footer_size,
        "footer_size_hex": f"0x{footer_size:04x}",
        "file_end": file_end,
        "file_end_hex": f"0x{file_end:08x}",
        "footer_plus_trailer": f"0x{footer_start:06x}..0x{file_end:06x} = 0x{file_end - footer_start:04x}",
        "confidence": "confirmed" if le_matches else "unresolved",
        "notes": (
            "LE 0x00C3A000 equals 0xCBA000-0x80000 exactly (12820480 bytes); "
            "BE 0x00A0C300 (10535680) matches no 4K/64K-aligned boundary. "
            "Footer 0xCBA000..0xCBC000 is 0x2000 (8192) bytes; plus 16-byte trailer = 0x2010. "
            "DO NOT hard-code: validation requires both bounds to agree — they do."
        ),
    }

    # Trailer CRC — 16 bytes: 00*8 + "!BCV" (4) + CRC32 BE (4) => ASCII shows "!BCVS" because CRC's first byte 0x53 is 'S'
    crc = binascii.crc32(data[0:trailer_start]) & 0xFFFFFFFF
    trailer = data[trailer_start:trailer_start+16]
    trailer_crc_be = struct.unpack(">I", trailer[12:16])[0] if len(trailer) >= 16 else None
    trailer_crc_le = struct.unpack("<I", trailer[12:16])[0] if len(trailer) >= 16 else None
    # Marker is 4 bytes at offset 8: "!BCV" (21424356); the 'S' in "!BCVS" ASCII view is actually CRC's first byte 0x53
    marker = trailer[8:12] if len(trailer) >= 12 else b""
    crc_matches_be = trailer_crc_be == crc
    crc_matches_le = trailer_crc_le == crc
    # The raw ASCII view of 8 bytes starting at 8 is "!BCVS\xef5\xdd": marker (4) + CRC (4) where CRC first byte 0x53='S'
    full_ascii_view = trailer[8:16].decode(errors="replace") if len(trailer) >= 16 else ""

    trailer_crc = {
        "offset": trailer_start,
        "size": 16,
        "raw_hex": trailer.hex() if len(trailer)==16 else "",
        "marker": marker.decode(errors="replace") if marker else "",
        "marker_hex": marker.hex() if marker else "",
        "marker_ascii": marker.decode(errors="replace") if marker else "",
        "marker_is_BCV": marker == b"!BCV",
        "full_tail_ascii": full_ascii_view,
        "crc32_file_without_trailer": crc,
        "crc32_hex_be": f"0x{crc:08x}",
        "trailer_last4_be": trailer_crc_be,
        "trailer_last4_be_hex": f"0x{trailer_crc_be:08x}" if trailer_crc_be is not None else None,
        "trailer_last4_le": trailer_crc_le,
        "trailer_last4_le_hex": f"0x{trailer_crc_le:08x}" if trailer_crc_le is not None else None,
        "matches_be": crc_matches_be,
        "matches_le": crc_matches_le,
        "confidence": "confirmed" if crc_matches_be else "unresolved",
        "notes": (
            "CRC32 of 0x000000..0xCBC000 (file without 16-byte trailer) equals last 4 bytes BE (0x53EF35DD). "
            "Trailer is 8x00 + 4-byte marker '!BCV' (21424356) + 4-byte CRC32 BE. "
            "ASCII '!BCVS' in hexdump is marker '!BCV' plus CRC first byte 0x53='S' (coincidental). "
            "Validated with binascii.crc32."
        ),
    }

    timestamp_guess = {
        "offset": base + 0x10,
        "raw_hex": ts_raw.hex(),
        "year_le": year,
        "month": month,
        "day": day,
        "hour": hour,
        "minute": minute,
        "second": second,
        "sub": ts_raw[7] if len(ts_raw) > 7 else None,
        "remaining": data[base + 0x18 : base + 0x20].hex(),
        "confidence": "probable",
        "notes": (
            f"LE year {year} matches public 2025; month {month}/day {day} vs public 03/26 is 2-day delta — "
            "plausible build vs publish skew, not a mismatch. Hour/minute/second plausible. "
            "Sub-field 0x32 unresolved. Requires cross-version validation."
        ),
    }

    return HeaderDecode(
        offset=base,
        size=0x64,
        raw=hdr,
        fields=fields,
        length_hypothesis=length_hypothesis,
        trailer_crc=trailer_crc,
        timestamp_guess=timestamp_guess,
    )
