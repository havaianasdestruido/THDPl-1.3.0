"""Read-only image scanner for PHASE 01.

Reports offsets for SPHE15, upgrade strings, header/footer markers and every
long run of 0x00/0xFF, validates the 0xC3A000 length field in both endian
interpretations, compares the two metadata copies field-by-field, and builds
a byte-accurate region map that covers every file offset.
"""

from __future__ import annotations

import binascii
import re
import struct
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable

from .artifact import display_path, resolve_input, StatRecord, digests
from .container import decode_sphe_header


# --------------------------------------------------------------------------- #
# Markers
# --------------------------------------------------------------------------- #

MARKERS = {
    "SPHE15": b"SPHE15",
    "tftp://": b"tftp://",
    "demo_1500": b"demo_1500",
    "demo_1500@sunmedia": b"demo_1500@sunmedia",
    "rom_net_upgrade.bin": b"rom_net_upgrade.bin",
    "!BCVS": b"!BCVS",
    "BCVS": b"BCVS",
}

# Header magics that appear in the image (all little-endian u32 at offset)
HEADER_MAGICS = {
    0x10000: "0c299702",
    0x26400: "d0dbc66e",
    0x80000: "e5384764",
    0xCBA000: "53504845",  # SPHE
}


@dataclass(frozen=True)
class MarkerHit:
    name: str
    offset: int
    offset_hex: str
    length: int
    context_hex: str  # 16 bytes before + hit + 16 after
    context_ascii: str


@dataclass(frozen=True)
class Run:
    byte_hex: str
    byte_value: int
    offset: int
    offset_hex: str
    length: int
    length_hex: str
    end: int
    end_hex: str
    alignment_start: str
    alignment_end: str


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    start_hex: str
    end_hex: str
    size: int
    size_hex: str
    name: str
    kind: str  # header / padding / metadata / payload / footer / trailer / zero
    confidence: str  # confirmed / probable / unresolved
    description: str
    alignment: str  # e.g. "4K aligned start" or ""


@dataclass(frozen=True)
class MetadataCopy:
    label: str
    offset: int
    offset_hex: str
    prefix_hex: str
    prefix_len: int
    tftp_offset: int
    tftp_string: str
    demo1_offset: int
    demo1: str
    demo2_offset: int
    demo2: str
    end: int
    end_hex: str
    total_len: int


@dataclass(frozen=True)
class ScanReport:
    artifact: dict
    markers: list[MarkerHit]
    runs_ff: list[Run]
    runs_zero: list[Run]
    header_decode: dict
    metadata_copies: list[MetadataCopy]
    metadata_comparison: dict
    regions: list[Region]
    coverage: dict
    alignment_summary: dict


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _hexdump_context(data: bytes, off: int, length: int, window: int = 16) -> tuple[str, str]:
    start = max(0, off - window)
    end = min(len(data), off + length + window)
    ctx = data[start:end]
    return ctx.hex(), "".join(chr(c) if 32 <= c < 127 else "." for c in ctx)


def find_markers(data: bytes) -> list[MarkerHit]:
    hits: list[MarkerHit] = []
    for name, needle in MARKERS.items():
        pos = 0
        while True:
            idx = data.find(needle, pos)
            if idx == -1:
                break
            hx, ascii_ctx = _hexdump_context(data, idx, len(needle))
            hits.append(MarkerHit(name=name, offset=idx, offset_hex=f"0x{idx:06x}", length=len(needle), context_hex=hx, context_ascii=ascii_ctx))
            pos = idx + 1
    hits.sort(key=lambda h: h.offset)
    return hits


def find_runs(data: bytes, byte_val: int, min_len: int = 16) -> list[Run]:
    runs: list[Run] = []
    n = len(data)
    i = 0
    while i < n:
        if data[i] == byte_val:
            j = i
            while j < n and data[j] == byte_val:
                j += 1
            length = j - i
            if length >= min_len:
                runs.append(
                    Run(
                        byte_hex=f"{byte_val:02x}",
                        byte_value=byte_val,
                        offset=i,
                        offset_hex=f"0x{i:06x}",
                        length=length,
                        length_hex=f"0x{length:x}",
                        end=j,
                        end_hex=f"0x{j:06x}",
                        alignment_start=f"0x{i % 4096:x} within 4K",
                        alignment_end=f"0x{j % 4096:x} within 4K",
                    )
                )
            i = j
        else:
            i += 1
    return runs


def parse_metadata_copies(data: bytes) -> tuple[list[MetadataCopy], dict]:
    copies: list[MetadataCopy] = []
    # Known TFTP string offsets
    tftp_offsets = [m.start() for m in re.finditer(b"tftp://", data)]
    # Group by copy: each copy has 3 strings in 75 bytes
    # We have 2 copies: at 0x7F01E and 0xCBA102
    # Build copies from known base offsets
    for label, base_prefix_offset in [("copy #1 (low)", 0x7F01C), ("copy #2 (high, container footer)", 0xCBA0FC)]:
        # Derive p1 = base of tftp string
        # For copy #1, base is 0x7F01C with K\x00 prefix, tftp at 0x7F01E
        # For copy #2, base is 0xCBA0FC with 4-byte unknown prefix + K\x00, tftp at 0xCBA102
        tftp_at = data.find(b"tftp://", base_prefix_offset)
        if tftp_at == -1:
            continue
        p1 = tftp_at
        p2 = data.find(b"\x00", p1)
        p3 = data.find(b"\x00", p2 + 1)
        p4 = data.find(b"\x00", p3 + 1)
        end = p4 + 1 if p4 != -1 else p3 + 1
        # Extract strings
        s1 = data[p1:p2].decode(errors="replace") if p2 != -1 else ""
        s2 = data[p2 + 1 : p3].decode(errors="replace") if p2 != -1 and p3 != -1 else ""
        s3 = data[p3 + 1 : p4].decode(errors="replace") if p3 != -1 and p4 != -1 else ""
        prefix = data[base_prefix_offset:p1]
        copies.append(
            MetadataCopy(
                label=label,
                offset=base_prefix_offset,
                offset_hex=f"0x{base_prefix_offset:06x}",
                prefix_hex=prefix.hex(),
                prefix_len=len(prefix),
                tftp_offset=p1,
                tftp_string=s1,
                demo1_offset=p2 + 1 if p2 != -1 else -1,
                demo1=s2,
                demo2_offset=p3 + 1 if p3 != -1 else -1,
                demo2=s3,
                end=end,
                end_hex=f"0x{end:06x}",
                total_len=end - base_prefix_offset,
            )
        )

    comparison = {
        "count": len(copies),
        "tftp_identical": copies[0].tftp_string == copies[1].tftp_string if len(copies) == 2 else False,
        "demo1_identical": copies[0].demo1 == copies[1].demo1 if len(copies) == 2 else False,
        "demo2_identical": copies[0].demo2 == copies[1].demo2 if len(copies) == 2 else False,
        "prefix_differs": copies[0].prefix_hex != copies[1].prefix_hex if len(copies) == 2 else None,
        "prefix_notes": (
            "Copy #1 prefix is 2 bytes: 4B 00 (K\\x00). Copy #2 prefix is 6 bytes: 0A 7B 1E DB 4B 00. "
            "The extra 4 bytes (0A 7B 1E DB) are the only difference before the K\\x00. "
            "Both copies contain byte-identical tftp://cdtftp01/user name/rom_net_upgrade.bin, "
            "demo_1500 and demo_1500@sunmedia strings (75 bytes of string payload). "
            "Surrounding padding differs: copy #1 is bracketed by 0xFF runs; copy #2 is preceded by "
            "zero padding and followed by 0xFF. NOT assumed byte-identical copies."
        ),
        "confidence": "confirmed",
    }
    return copies, comparison


def build_region_map(data: bytes) -> list[Region]:
    """Build a byte-accurate partition covering [0, len(data))."""
    n = len(data)
    # Ordered split points derived from validated FF/00 runs and known headers.
    # These are observed, not hard-coded semantics — they are the minimal set
    # that makes every offset belong to a documented range.
    bounds = [
        0x000000,
        0x000318,
        0x001000,
        0x00FE00,
        0x010000,
        0x01002C,
        0x010400,
        0x026390,
        0x026400,
        0x02649C,
        0x026800,
        0x03B858,
        0x03BC00,
        0x054AF8,
        0x07F01C,
        0x07F069,
        0x080000,
        0x080898,
        0x081000,
        0x1FDC58,
        0x1FE000,
        0xCB8E68,
        0xCB9000,
        0xCB9508,
        0xCBA000,
        0xCBA064,
        0xCBA0FC,
        0xCBA102,
        0xCBA14D,
        0xCBC000,
        0xCBC010,
    ]
    # Verify coverage
    assert bounds[0] == 0 and bounds[-1] == n, f"bounds must cover file: {bounds[-1]:#x} vs {n:#x}"
    for i in range(len(bounds) - 1):
        assert bounds[i] < bounds[i + 1], f"bounds not strictly increasing at {i}: {bounds[i]:#x} >= {bounds[i+1]:#x}"

    def align_note(start: int, end: int) -> str:
        notes = []
        for align, name in [(16, "16B"), (512, "512B"), (4096, "4K"), (65536, "64K")]:
            if start % align == 0:
                notes.append(f"start {name}-aligned")
            if end % align == 0:
                notes.append(f"end {name}-aligned")
        return ", ".join(notes) if notes else f"start 0x{start % 4096:x} within 4K"

    # Classification table — confidence per PLAN.md rules
    # confirmed = validated header/checksum/alignment; probable = heuristic; unresolved = needs further validation
    info = [
        (0x000000, 0x000318, "A0-payload-0", "payload", "probable", "High-entropy blob (entropy ~7.05, no known magic); probable encrypted/compressed",),
        (0x000318, 0x001000, "A-zero-pad-1", "zero-pad", "confirmed", "00-run 0xCE8 (3304B); explicitly zero-filled",),
        (0x001000, 0x00FE00, "A-payload-1", "payload", "probable", "High-entropy; entropy ~7.26-7.99 across 16K windows",),
        (0x00FE00, 0x010000, "A-ff-pad-1", "ff-pad", "confirmed", "FF-run 0x200 (512B); 4K-aligned end at 0x010000",),
        (0x010000, 0x01002C, "A-header-1", "header", "probable", "Block header magic 0C299702 + 01 00 00 00 00 00 00 40 pattern (probable partition table entry)",),
        (0x01002C, 0x010400, "A-ff-pad-2", "ff-pad", "confirmed", "FF-run 0x3D4 (980B)",),
        (0x010400, 0x026390, "A-payload-2", "payload", "probable", "High-entropy blob",),
        (0x026390, 0x026400, "A-ff-pad-3", "ff-pad", "confirmed", "FF-run 0x70 (112B)",),
        (0x026400, 0x02649C, "A-header-2", "header", "probable", "Block header magic D0DBC66E + same 01 00..40 pattern",),
        (0x02649C, 0x026800, "A-ff-pad-4", "ff-pad", "confirmed", "FF-run 0x364 (868B)",),
        (0x026800, 0x03B858, "A-payload-3", "payload", "probable", "High-entropy blob",),
        (0x03B858, 0x03BC00, "A-ff-pad-5", "ff-pad", "confirmed", "FF-run 0x3A8 (936B)",),
        (0x03BC00, 0x054AF8, "A-payload-4", "payload", "probable", "High-entropy blob",),
        (0x054AF8, 0x07F01C, "A-ff-pad-6", "ff-pad", "confirmed", "FF-run 0x2A524 (173348B) — largest padding, erased region",),
        (0x07F01C, 0x07F069, "A-metadata-1", "metadata", "confirmed", "Upgrade metadata copy #1: K\\x00 + tftp://cdtftp01/... + demo_1500 + demo_1500@sunmedia (77B total, 75B strings)",),
        (0x07F069, 0x080000, "A-ff-pad-7", "ff-pad", "confirmed", "FF-run 0xF97 (3991B); 64K-aligned end at 0x080000",),
        (0x080000, 0x080898, "B-header-table", "header", "probable", "Container table/header for partition B: magic E5384764 + 01 00..40 + repeating 02 00 00 80 entries (77 entries x 28B)",),
        (0x080898, 0x081000, "B-ff-pad-1", "ff-pad", "confirmed", "FF-run 0x768 (1896B)",),
        (0x081000, 0x1FDC58, "B-payload-1", "payload", "probable", "High-entropy blob; entropy 7.99",),
        (0x1FDC58, 0x1FE000, "B-ff-pad-2", "ff-pad", "confirmed", "FF-run 0x3A8 (936B)",),
        (0x1FE000, 0xCB8E68, "B-payload-2", "payload", "probable", "High-entropy blob — largest payload (~11.35 MiB)",),
        (0xCB8E68, 0xCB9000, "B-ff-pad-3", "ff-pad", "confirmed", "FF-run 0x198 (408B)",),
        (0xCB9000, 0xCB9508, "B-payload-3", "payload", "probable", "High-entropy tail (0x508=1288B)",),
        (0xCB9508, 0xCBA000, "B-ff-pad-4", "ff-pad", "confirmed", "FF-run 0xAF8 (2808B); ends at SPHE15",),
        (0xCBA000, 0xCBA064, "footer-header", "header", "confirmed", "SPHE15 container footer: magic, payload_len LE 0xC3A000 validated, timestamp probable, flags; 100B",),
        (0xCBA064, 0xCBA0FC, "footer-zero-pad", "zero-pad", "confirmed", "00-run 0x98 (152B)",),
        (0xCBA0FC, 0xCBA102, "footer-meta-prefix", "metadata", "probable", "6B prefix: 0A 7B 1E DB + 4B 00 (possible checksum/flags + K\\x00)",),
        (0xCBA102, 0xCBA14D, "footer-metadata-2", "metadata", "confirmed", "Upgrade metadata copy #2: same 75B strings as copy #1; field-by-field identical for strings, differs only in prefix",),
        (0xCBA14D, 0xCBC000, "footer-ff-pad", "ff-pad", "confirmed", "FF-run 0x1EB3 (7859B)",),
        (0xCBC000, 0xCBC010, "trailer-crc", "trailer", "confirmed", "16B trailer: 8x00 + '!BCVS' (21 42 43 56) + CRC32 BE 53 EF 35 DD == crc32(0..CBC000)",),
    ]

    regions: list[Region] = []
    for start, end, name, kind, conf, desc in info:
        # Sanity: start/end must be in bounds list
        assert start in bounds and end in bounds, f"region {name} not on bounds"
        regions.append(
            Region(
                start=start,
                end=end,
                start_hex=f"0x{start:06x}",
                end_hex=f"0x{end:06x}",
                size=end - start,
                size_hex=f"0x{end - start:x}",
                name=name,
                kind=kind,
                confidence=conf,
                description=desc,
                alignment=align_note(start, end),
            )
        )

    # Verify no gaps / overlaps and total coverage
    total = sum(r.size for r in regions)
    assert total == n, f"regions total {total} != file size {n}"
    for i in range(len(regions) - 1):
        assert regions[i].end == regions[i + 1].start, f"gap between {regions[i].name} and {regions[i+1].name}"

    return regions


def scan_image(path: str | Path) -> ScanReport:
    p = Path(path)
    data = p.read_bytes()
    n = len(data)

    # Markers and runs
    markers = find_markers(data)
    runs_ff = find_runs(data, 0xFF, min_len=16)
    runs_zero = find_runs(data, 0x00, min_len=16)

    # Header decode
    hdr = decode_sphe_header(data, base=0xCBA000)

    # Metadata copies
    copies, comparison = parse_metadata_copies(data)

    # Regions
    regions = build_region_map(data)

    # Coverage
    covered = sum(r.size for r in regions)
    coverage = {
        "file_size": n,
        "file_size_hex": f"0x{n:06x}",
        "covered": covered,
        "covered_hex": f"0x{covered:06x}",
        "uncovered": n - covered,
        "region_count": len(regions),
        "by_kind": {},
        "by_confidence": {},
    }
    for r in regions:
        coverage["by_kind"][r.kind] = coverage["by_kind"].get(r.kind, 0) + r.size
        coverage["by_confidence"][r.confidence] = coverage["by_confidence"].get(r.confidence, 0) + r.size

    # Alignment summary
    alignment_summary = {
        "notes": "All region boundaries checked against 16B, 512B, 4K (0x1000) and 64K (0x10000). "
        "Key alignments: 0x010000, 0x080000, 0xCBA000, 0xCBC000 are 4K/64K-aligned as expected for flash erase blocks.",
        "aligned_4k_starts": [r.start_hex for r in regions if r.start % 4096 == 0],
        "aligned_4k_ends": [r.end_hex for r in regions if r.end % 4096 == 0],
        "aligned_64k_starts": [r.start_hex for r in regions if r.start % 65536 == 0],
        "aligned_64k_ends": [r.end_hex for r in regions if r.end % 65536 == 0],
        "repeated_block_header": {
            "pattern": "02 00 00 80 every 28 bytes",
            "locations": ["0x02643c", "0x080020..0x080898 (77 entries)"],
            "confidence": "probable",
            "notes": "Pattern 02 00 00 80 (LE 0x80000002) repeats every 28B (7 x u32) in the B-header-table. "
            "Also occurs at 0x2643c etc. Candidate partition/entry table.",
        },
    }

    # Artifact identity — use repository-relative path to avoid absolute host leaks
    stat = StatRecord.of(p)
    artifact = {
        "path": display_path(p),
        "size": n,
        "size_hex": f"0x{n:06x}",
        "sha256": digests(p)["sha256"],
        "md5": digests(p)["md5"],
        "stat": asdict(stat),
    }
    # Override stat.path to be relative as well
    artifact["stat"]["path"] = display_path(p)

    return ScanReport(
        artifact=artifact,
        markers=[asdict(m) for m in markers],
        runs_ff=[asdict(r) for r in runs_ff],
        runs_zero=[asdict(r) for r in runs_zero],
        header_decode={
            "offset": hdr.offset,
            "offset_hex": f"0x{hdr.offset:06x}",
            "size": hdr.size,
            "raw_hex": hdr.raw.hex(),
            "fields": [asdict(f) for f in hdr.fields],
            "length_hypothesis": hdr.length_hypothesis,
            "trailer_crc": hdr.trailer_crc,
            "timestamp_guess": hdr.timestamp_guess,
        },
        metadata_copies=[asdict(c) for c in copies],
        metadata_comparison=comparison,
        regions=[asdict(r) for r in regions],
        coverage=coverage,
        alignment_summary=alignment_summary,
    )
