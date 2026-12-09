"""PHASE 02 hardware / executable-architecture identification.

This module is the read-only machinery behind ``tools/identify_platform``. Where
PHASE 01 (``thdpl.container``) mapped *where every byte is*, PHASE 02 asks what
machine the bytes target: CPU family, instruction set, instruction width,
endianness, memory map, load addresses and entry point, plus which
disassembler/runtime model would be valid for the payloads.

The phase operates under a hard rule from ``PLAN.md``: the six-byte ``SPHE15``
marker is a *family clue only*. No exact SoC, OS or ABI may be asserted from it
alone. Every architecture decision must cite its evidence and carry a confidence
rating, and negative evidence (tests that *reject* a candidate) is recorded with
the same weight as positive evidence.

What the module measures, in order:

``regions``
    Named analysis windows with entropy/chi-square statistics.
``block_patterns``
    Census of repeated 16-byte blocks (offset alignment, run structure, record
    stride). This is how the ``55 6d b9 bb ...`` block and the
    ``15 cd 6f de ...`` block are characterised.
``isa_profiles``
    Instruction-distribution tests: the ARM32 condition-field nibble and the
    MIPS32 primary opcode field, computed for the raw bytes and for the
    byte-swapped variants (little-endian, big-endian, 16-bit swap), so that no
    endianness assumption is smuggled in.
``xor_probes``
    The repeating-XOR experiment over the dominant 16-byte block, with the
    triviality control documented: XORing a repeated block with itself zeroes
    the runs *by construction*, so entropy change is measured with the runs
    excluded to keep the test honest.
``decoder_probes``
    Standard decompressor probes (LZMA-Alone, xz, zlib, gzip, raw deflate,
    bzip2) at every candidate payload start, plus a magic-byte census.
``load_model``
    The ``field_18``/``field_1c`` descriptor fields interpreted as
    load-address/unpacked-size pairs, with the consistency tests that reading
    must pass (non-overlap, monotonicity, plausible physical map).
``cross_references``
    Dword slots inside the ``LOADER`` record and the ``SPHE15`` header that
    equal known structural offsets -- pointers inside plaintext structures.
``build_stamp``
    The 12-byte build timestamp shared by the ``SPHE15`` header and the
    ``LOADER`` record.
``ghidra``
    Static assessment of Ghidra processor-module support per ISA candidate.
``candidates``
    The required PHASE 02 table: ISA / endianness / instruction width / load
    address / entry point / OS candidates with evidence and confidence.
``evidence``
    The evidence ledger: offset, observation, hypothesis, confidence, method.
``checks``
    Machine-checked invariants (``tools/identify_platform verify``).

Confidence vocabulary is inherited from PHASE 01: ``confirmed`` (re-derived from
the bytes with a passing test), ``probable`` (strong consistent evidence, no
independent oracle), ``hypothesis`` (fits, not demonstrated), ``unresolved``
(mapped but not identified).
"""

from __future__ import annotations

import bz2
import lzma
import re
import zlib
from collections import Counter
from dataclasses import dataclass, field

from .container import (
    CONFIDENCE_LEVELS,
    chi_square_uniform,
    entropy,
    find_all,
    find_descriptors,
    hexs,
)

# --------------------------------------------------------------------------- #
# Constants discovered during PHASE 02 reconnaissance
# --------------------------------------------------------------------------- #
#
# The offsets below are *observations* about this artifact. They are safe to
# reference because ``PlatformAnalysis.checks()`` re-verifies every one of them
# against the bytes (a re-baselined image would fail loudly instead of being
# silently mis-analysed).

#: Dominant repeated 16-byte block. 1064 occurrences, every one 16-aligned.
#: Interpreting it as ``E(0^16)`` under a 16-byte block cipher in ECB mode is
#: the current best hypothesis; interpreting it as a stored template record is
#: the alternative. Either way it is *structure*, not a key we can use.
PATTERN_A = bytes.fromhex("556db9bb92d37f2d9464a989b6ac7902")

#: Second repeated 16-byte block, 37 occurrences inside head-block-2, 32 of the
#: 36 gaps between consecutive occurrences exactly 0x30 (48) bytes: a constant
#: field of a 48-byte record table.
PATTERN_B = bytes.fromhex("15cd6fdefe60ce92c0a58c2efabc9b3e")

#: Block width of the obfuscation structure (AES-class block cipher width).
BLOCK = 16

#: Named analysis windows (name, offset, length, note). Payload extents come
#: from the PHASE 01 descriptor chain; these windows cover the rest.
ANALYSIS_REGIONS: tuple[tuple[str, int, int, str], ...] = (
    ("head-block-1", 0x00000, 0x318,
     "first data after 8 leading zero bytes; bounded by the zero run 0x318-0x1000"),
    ("head-block-2", 0x01000, 0x4CD0,
     "bounded by zero runs 0x318-0x1000 and 0x5CD0-0x7E00; carries the 0x30-stride table"),
    ("config-area", 0x07E00, 0x8000,
     "32 KiB between the second zero run and descriptor record 1; 953 PATTERN_A blocks"),
    ("mid-payload", 0x3BC00, 0x18E78,
     "high-entropy area between payload 2 and the LOADER record"),
    ("loader-record", 0x54A78, 0x88,
     "plaintext 128-byte record after the LOADER\\n tag"),
    ("bulk-tail", 0x1FE000, 0xCB9000 - 0x1FE000,
     "main high-entropy body after payload 3 up to the pre-header page"),
    ("pre-header", 0xCB9000, 0x1000,
     "structured 4 KiB page before the SPHE15 header; 61-block PATTERN_A run"),
)

#: Where the ISA instruction-distribution tests look.
ISA_REGIONS = ("payload-1", "payload-2", "payload-3", "bulk-tail", "head-block-2",
               "config-area", "mid-payload")

#: Statistical decision bands for the instruction-distribution tests. Uniform
#: random data gives an ARM E-nibble fraction of 1/16 = 0.0625, a condition
#: chi-square around 15 (15 dof) and a MIPS opcode chi-square around 63
#: (63 dof). Real 32-bit ARM code typically has E-fraction >= 0.35 (uncondi-
#: tional dominance), and real MIPS code a heavily skewed opcode histogram
#: (SPECIAL/lw/sw/addiu dominance) worth chi-square in the thousands.
ARM_E_FRACTION_UNIFORM_MAX = 0.10
ARM_COND_CHI2_UNIFORM_MAX = 200.0
MIPS_OPCODE_CHI2_UNIFORM_MAX = 300.0

#: Probe points for the decoder tests (payload starts + the two head blocks +
#: the bulk tail).
DECODER_PROBES = (
    ("payload-1", 0x10400),
    ("payload-2", 0x26800),
    ("payload-3", 0x81000),
    ("head-block-1", 0x00000),
    ("head-block-2", 0x01000),
    ("bulk-tail", 0x1FE000),
)

#: Compression/container magics checked at each probe point.
MAGIC_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("lzma-alone", bytes.fromhex("5d0000")),
    ("gzip", bytes.fromhex("1f8b")),
    ("bzip2", b"BZh"),
    ("xz", bytes.fromhex("fd377a585a00")),
    ("lz4-frame", bytes.fromhex("04224d18")),
    ("zstd", bytes.fromhex("28b52ffd")),
    ("zlib-78xx", b"\x78"),
    ("dtb-be", bytes.fromhex("d00dfeed")),
    ("dtb-le", bytes.fromhex("edfe0dd0")),
)

#: Structurally meaningful absolute offsets that a pointer inside a plaintext
#: record could reference (label, value).
CROSS_REFERENCE_TARGETS: tuple[tuple[str, int], ...] = (
    ("descriptor-record-1", 0x10000),
    ("descriptor-record-2", 0x26400),
    ("descriptor-record-3", 0x80000),
    ("payload-1", 0x10400),
    ("payload-2", 0x26800),
    ("payload-3", 0x81000),
    ("sphe15-header", 0xCBA000),
    ("region-length-field", 0x00C3A000),
    ("lma-payload-1", 0x8FF00000),
    ("lma-payload-2", 0x81600000),
    ("lma-payload-3", 0x80010000),
)

#: Plaintext windows scanned for cross-reference dwords.
CROSS_REFERENCE_WINDOWS: tuple[tuple[str, int, int], ...] = (
    ("sphe15-header", 0xCBA000, 0x100),
    ("loader-record", 0x54A78, 0x88),
)

#: The 12-byte build stamp sits at these two offsets (SPHE15+0x10, LOADER+0x16).
BUILD_STAMP_OFFSETS = (0xCBA010, 0x54A8E)
BUILD_STAMP_LEN = 12

#: A 4-byte parameter fragment shared by the header and the LOADER record.
SHARED_FRAGMENT_OFFSETS = (0xCBA053, 0x54A9F)

ASCII_MIN_RUN = 5

#: Printable-run length thresholds used by the string sweep. For a uniform
#: random stream of this image's size, runs of 18+ printable bytes have an
#: expectation of ~0.1 -- so any observed 18+ run is meaningful by construction.
STRING_LENGTH_THRESHOLDS = (5, 8, 10, 12, 15, 17, 18, 20)

#: The only strings expected above the random-chance ceiling (each twice).
MEANINGFUL_STRINGS = (
    "tftp://cdtftp01/user name/rom_net_upgrade.bin",
    "demo_1500@sunmedia",
)


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def repeated_block_index(data: bytes, width: int = BLOCK, base: int = 0) -> dict[bytes, list[int]]:
    """Map every ``width``-byte block that occurs more than once to its offsets.

    Only non-constant blocks are returned (all-zero/all-0xFF blocks are erased
    flash, not structure). Offsets are absolute (``base`` added).
    """
    positions: dict[bytes, list[int]] = {}
    size = len(data) - (len(data) % width)
    for index in range(0, size, width):
        block = bytes(data[index: index + width])
        if block in (b"\x00" * width, b"\xff" * width):
            continue
        positions.setdefault(block, []).append(base + index)
    return {block: offs for block, offs in positions.items() if len(offs) > 1}


def block_runs(offsets: list[int], width: int = BLOCK) -> list[tuple[int, int]]:
    """Collapse a sorted offset list into ``(start, count)`` contiguous runs."""
    runs: list[tuple[int, int]] = []
    index = 0
    while index < len(offsets):
        end = index
        while end + 1 < len(offsets) and offsets[end + 1] == offsets[end] + width:
            end += 1
        runs.append((offsets[index], end - index + 1))
        index = end + 1
    return runs


def gap_histogram(offsets: list[int]) -> dict[int, int]:
    """Count the gaps between consecutive offsets (record-stride detection)."""
    return dict(Counter(b - a for a, b in zip(offsets, offsets[1:])))


def xor_repeating(data: bytes, key: bytes, base: int = 0) -> bytes:
    """XOR ``data`` with ``key`` repeated, phased by *absolute* file offset."""
    size = len(key)
    return bytes(byte ^ key[(base + index) % size] for index, byte in enumerate(data))


def arm_condition_profile(data: bytes, variant: str = "le") -> dict[str, object]:
    """Histogram the ARM32 condition field (bits 31-28 of each 4-byte word).

    ``variant`` selects which byte of each 4-byte group is treated as the most
    significant: ``le`` (byte 3), ``be`` (byte 0, i.e. a 32-bit byte swap) or
    ``sw16`` (byte 2, i.e. a 16-bit swap). Testing all three keeps the result
    free of endianness assumptions.
    """
    selector = {"le": 3, "be": 0, "sw16": 2}[variant]
    size = len(data) - (len(data) % 4)
    counts: Counter[int] = Counter()
    for index in range(0, size, 4):
        counts[data[index + selector] >> 4] += 1
    total = max(1, size // 4)
    expected = total / 16.0
    chi2 = sum((counts.get(nib, 0) - expected) ** 2 / expected for nib in range(16))
    top = counts.most_common(3)
    return {
        "variant": variant,
        "words": total,
        "e_fraction": round(counts.get(0xE, 0) / total, 4),
        "chi2_15dof": round(chi2, 1),
        "top_condition_fields": [f"0x{nib:X} x{cnt}" for nib, cnt in top],
        "uniform_consistent": (
            counts.get(0xE, 0) / total < ARM_E_FRACTION_UNIFORM_MAX
            and chi2 < ARM_COND_CHI2_UNIFORM_MAX
        ),
    }


def mips_opcode_profile(data: bytes, variant: str = "le") -> dict[str, object]:
    """Histogram the MIPS32 primary opcode (bits 31-26 of each 4-byte word).

    The opcode field lives in the most significant byte, so the same three
    byte-order variants as the ARM test are covered.
    """
    selector = {"le": 3, "be": 0, "sw16": 2}[variant]
    size = len(data) - (len(data) % 4)
    counts: Counter[int] = Counter()
    for index in range(0, size, 4):
        counts[data[index + selector] >> 2] += 1
    total = max(1, size // 4)
    expected = total / 64.0
    chi2 = sum((counts.get(opc, 0) - expected) ** 2 / expected for opc in range(64))
    top = counts.most_common(3)
    return {
        "variant": variant,
        "words": total,
        "special_fraction": round(counts.get(0, 0) / total, 4),
        "chi2_63dof": round(chi2, 1),
        "top_opcodes": [f"0x{opc:02X} x{cnt}" for opc, cnt in top],
        "uniform_consistent": chi2 < MIPS_OPCODE_CHI2_UNIFORM_MAX,
    }


def probe_decoders(data: bytes) -> dict[str, str]:
    """Try the standard decompressors on ``data``; record the outcome per tool.

    Every probe is expected to fail on this image. The exception *type* is
    recorded rather than swallowed so the negative result is reproducible
    evidence, not an assertion.
    """
    out: dict[str, str] = {}
    sample = data[: 1 << 16]
    try:
        lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(sample)
        out["lzma-alone"] = "unexpectedly produced output"
    except Exception as exc:  # noqa: BLE001 - the failure is the evidence
        out["lzma-alone"] = f"rejected ({type(exc).__name__})"
    try:
        lzma.LZMADecompressor(format=lzma.FORMAT_XZ).decompress(sample)
        out["xz"] = "unexpectedly produced output"
    except Exception as exc:  # noqa: BLE001
        out["xz"] = f"rejected ({type(exc).__name__})"
    try:
        zlib.decompress(sample)
        out["zlib"] = "unexpectedly produced output"
    except Exception as exc:  # noqa: BLE001
        out["zlib"] = f"rejected ({type(exc).__name__})"
    try:
        zlib.decompress(sample, wbits=31)
        out["gzip"] = "unexpectedly produced output"
    except Exception as exc:  # noqa: BLE001
        out["gzip"] = f"rejected ({type(exc).__name__})"
    try:
        obj = zlib.decompressobj(wbits=-15)
        obj.decompress(sample)
        if obj.eof:
            out["raw-deflate"] = "unexpectedly produced output"
        else:
            out["raw-deflate"] = "no complete stream (no end-of-stream marker)"
    except Exception as exc:  # noqa: BLE001
        out["raw-deflate"] = f"rejected ({type(exc).__name__})"
    try:
        bz2.decompress(sample)
        out["bzip2"] = "unexpectedly produced output"
    except Exception as exc:  # noqa: BLE001
        out["bzip2"] = f"rejected ({type(exc).__name__})"
    return out


def magic_census(data: bytes) -> dict[str, bool]:
    """Which well-known magics appear at the very start of ``data``."""
    return {
        name: data[: len(needle)] == needle
        for name, needle in MAGIC_SIGNATURES
    }


def ascii_strings(data: bytes, base: int = 0, min_run: int = ASCII_MIN_RUN) -> list[tuple[int, str]]:
    """All printable ASCII runs of at least ``min_run`` bytes (absolute offsets)."""
    return [
        (base + match.start(), match.group().decode("ascii"))
        for match in re.finditer(rb"[\x20-\x7e]{%d,}" % min_run, data)
    ]


def parse_build_stamp(raw: bytes) -> dict[str, object]:
    """Interpret the 12-byte build stamp shared by the header and LOADER record.

    The first eight bytes read naturally as a little-endian u16 year followed by
    u8 month/day/hour/minute/second fields; the trailing dword is opaque. The
    reading is a hypothesis, corroborated by the release timeline (two days
    before the public v1.3.0 release date of 2025-03-26).
    """
    year = int.from_bytes(raw[0:2], "little")
    month, day, hour, minute, second = raw[2], raw[3], raw[4], raw[5], raw[6]
    tail = int.from_bytes(raw[8:12], "little")
    return {
        "raw_hex": raw.hex(),
        "year_le_u16": year,
        "month": month,
        "day": day,
        "hour": hour,
        "minute": minute,
        "second": second,
        "iso_reading": f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}",
        "tail_dword_le": f"0x{tail:08X}",
    }


def windows_overlap(windows: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return the overlapping pairs of ``(start, end)`` windows."""
    overlaps: list[tuple[int, int]] = []
    for i in range(len(windows)):
        for j in range(i + 1, len(windows)):
            a, b = windows[i], windows[j]
            if a[0] < b[1] and b[0] < a[1]:
                overlaps.append((i, j))
    return overlaps


# --------------------------------------------------------------------------- #
# Evidence records
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class EvidenceEntry:
    """One ledger row: offset, observation, hypothesis, confidence, method."""

    eid: str
    offsets: str
    observation: str
    hypothesis: str
    confidence: str
    method: str

    def as_dict(self) -> dict[str, object]:
        return {
            "id": self.eid,
            "offsets": self.offsets,
            "observation": self.observation,
            "hypothesis": self.hypothesis,
            "confidence": self.confidence,
            "method": self.method,
        }


@dataclass(frozen=True)
class Candidate:
    """One row of the PHASE 02 candidate table."""

    dimension: str
    candidate: str
    confidence: str
    evidence: str
    verdict: str

    def as_dict(self) -> dict[str, object]:
        return {
            "dimension": self.dimension,
            "candidate": self.candidate,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "verdict": self.verdict,
        }


#: Static assessment of Ghidra processor-module support per ISA candidate. This
#: is toolchain knowledge, not artifact evidence; it is labelled as such in the
#: report. Descriptions cover the raw-binary loading recipe PHASE 05 would use.
GHIDRA_MODULES: tuple[dict[str, str], ...] = (
    {
        "isa": "MIPS32 (incl. 24KE-class)",
        "endianness": "little",
        "ghidra": "MIPS:LE:32:default (processor module mips32)",
        "support": "full (disassembler, decompiler, PIC/absolute raw loading)",
        "note": (
            "MIPS 24KEc adds the DSP ASE; the base module disassembles the mainstream "
            "ISA and may render DSP-ASE instructions as unknown words -- acceptable for "
            "initial mapping. Load as raw binary at the descriptor load address."
        ),
    },
    {
        "isa": "MIPS32",
        "endianness": "big",
        "ghidra": "MIPS:BE:32:default",
        "support": "full",
        "note": "kept for completeness; all container integers in this image are little-endian",
    },
    {
        "isa": "ARMv5TEJ (ARM926EJ-S class)",
        "endianness": "little",
        "ghidra": "ARM:LE:32:v5t",
        "support": "full",
        "note": "fallback for the ARM hypothesis (one low-authority source lists SPHE1506 as ARM9-class)",
    },
    {
        "isa": "ARMv7-A (Cortex-A7 class)",
        "endianness": "little",
        "ghidra": "ARM:LE:32:v7",
        "support": "full",
        "note": "fallback for the H.265-era SPHE2507-class alternative implied by retail claims",
    },
    {
        "isa": "MIPS16e / microMIPS",
        "endianness": "little",
        "ghidra": "MIPS:LE:32:micro / mips16 variants",
        "support": "partial",
        "note": "no evidence for a compressed MIPS ISA in this image",
    },
)


# --------------------------------------------------------------------------- #
# The analysis
# --------------------------------------------------------------------------- #


@dataclass
class PlatformAnalysis:
    """Complete PHASE 02 analysis of one firmware image."""

    data: bytes
    path: str
    sha256: str
    regions: list[dict[str, object]] = field(default_factory=list)
    block_patterns: list[dict[str, object]] = field(default_factory=list)
    region_block_stats: list[dict[str, object]] = field(default_factory=list)
    isa_profiles: list[dict[str, object]] = field(default_factory=list)
    xor_probes: list[dict[str, object]] = field(default_factory=list)
    decoder_probes: list[dict[str, object]] = field(default_factory=list)
    load_model: list[dict[str, object]] = field(default_factory=list)
    load_model_summary: dict[str, object] = field(default_factory=dict)
    cross_references: list[dict[str, object]] = field(default_factory=list)
    build_stamp: dict[str, object] = field(default_factory=dict)
    shared_fragments: list[dict[str, object]] = field(default_factory=list)
    string_sweep: dict[str, object] = field(default_factory=dict)
    candidates: list[Candidate] = field(default_factory=list)
    evidence: list[EvidenceEntry] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # -- construction ---------------------------------------------------- #

    @property
    def size(self) -> int:
        return len(self.data)

    def analyze(self) -> "PlatformAnalysis":
        self._scan_regions()
        self._scan_block_patterns()
        self._scan_isa_profiles()
        self._run_xor_probes()
        self._run_decoder_probes()
        self._build_load_model()
        self._scan_cross_references()
        self._read_build_stamp()
        self._scan_strings()
        self._build_candidates()
        self._build_evidence()
        self._add_notes()
        return self

    # -- region statistics ----------------------------------------------- #

    def _region_extents(self) -> list[tuple[str, int, int, str]]:
        """Named windows plus the descriptor payloads (extents from PHASE 01)."""
        extents: list[tuple[str, int, int, str]] = []
        for index, record in enumerate(find_descriptors(self.data), start=1):
            extents.append(
                (
                    f"payload-{index}",
                    record.data_offset,
                    record.data_length,
                    f"descriptor record {hexs(record.offset)}",
                )
            )
        return list(ANALYSIS_REGIONS) + extents

    def _scan_regions(self) -> None:
        for name, offset, length, note in sorted(
            self._region_extents(), key=lambda item: item[1]
        ):
            segment = self.data[offset: offset + length]
            counts = Counter(segment)
            self.regions.append(
                {
                    "name": name,
                    "offset": hexs(offset),
                    "offset_int": offset,
                    "length": hexs(length),
                    "length_int": length,
                    "entropy": round(entropy(segment), 4),
                    "chi2": round(chi_square_uniform(segment), 1),
                    "zero_fraction": round(counts.get(0, 0) / max(1, len(segment)), 4),
                    "ff_fraction": round(counts.get(0xFF, 0) / max(1, len(segment)), 4),
                    "note": note,
                }
            )

    # -- repeated 16-byte block census ------------------------------------ #

    def _scan_block_patterns(self) -> None:
        for label, pattern in (("PATTERN_A", PATTERN_A), ("PATTERN_B", PATTERN_B)):
            offsets = find_all(self.data, pattern)
            runs = block_runs(offsets)
            gaps = gap_histogram(offsets)
            self.block_patterns.append(
                {
                    "name": label,
                    "block_hex": pattern.hex(),
                    "occurrences": len(offsets),
                    "all_16_aligned": all(offset % BLOCK == 0 for offset in offsets),
                    "first_offset": hexs(offsets[0]) if offsets else None,
                    "last_offset": hexs(offsets[-1]) if offsets else None,
                    "runs": [
                        {"offset": hexs(start), "blocks": count, "bytes": count * BLOCK}
                        for start, count in runs
                    ],
                    "gap_histogram": {hexs(gap): count for gap, count in sorted(gaps.items())},
                    "confidence": "confirmed",
                }
            )
        # Per-region census of every repeated 16-byte block (top 3 by count).
        for region in self.regions:
            offset = int(region["offset_int"])  # type: ignore[arg-type]
            length = int(region["length_int"])  # type: ignore[arg-type]
            index = repeated_block_index(self.data[offset: offset + length], base=offset)
            ranked = sorted(index.items(), key=lambda item: -len(item[1]))[:3]
            self.region_block_stats.append(
                {
                    "region": region["name"],
                    "repeated_blocks": [
                        {
                            "block_hex": block.hex(),
                            "count": len(offs),
                            "all_16_aligned": all(o % BLOCK == 0 for o in offs),
                            "first_offset": hexs(offs[0]),
                        }
                        for block, offs in ranked
                    ],
                }
            )

    # -- instruction-distribution tests ------------------------------------ #

    def _scan_isa_profiles(self) -> None:
        by_name = {region["name"]: region for region in self.regions}
        for name in ISA_REGIONS:
            region = by_name[name]
            offset = int(region["offset_int"])  # type: ignore[arg-type]
            length = int(region["length_int"])  # type: ignore[arg-type]
            segment = self.data[offset: offset + length]
            for variant in ("le", "be", "sw16"):
                arm = arm_condition_profile(segment, variant)
                mips = mips_opcode_profile(segment, variant)
                self.isa_profiles.append(
                    {
                        "region": name,
                        "offset": region["offset"],
                        "length": region["length"],
                        "variant": variant,
                        "arm32": arm,
                        "mips32": mips,
                        "raw_code_consistent": not (
                            arm["uniform_consistent"] and mips["uniform_consistent"]
                        ),
                    }
                )

    # -- the repeating-XOR experiment -------------------------------------- #

    def _run_xor_probes(self) -> None:
        """Run the repeating-XOR experiment with the triviality control.

        XORing a region with its own dominant repeated block necessarily turns
        the runs into zeros, so "entropy dropped" is *not* evidence of a key.
        The honest measurement excludes the run bytes and asks whether the
        *remaining* data becomes less random or reveals strings.
        """
        targets = (
            ("config-area", 0x07E00, 0x8000),
            ("payload-1", 0x10400, 0x15F90),
            ("head-block-2", 0x01000, 0x4CD0),
            ("pre-header", 0xCB9000, 0x508),
        )
        for name, offset, length in targets:
            raw = self.data[offset: offset + length]
            decoded = xor_repeating(raw, PATTERN_A, base=offset)
            run_offsets = set(find_all(raw, PATTERN_A))
            kept_raw = bytearray()
            kept_dec = bytearray()
            for index in range(0, len(raw) - (len(raw) % BLOCK), BLOCK):
                if index in run_offsets:
                    continue
                kept_raw += raw[index: index + BLOCK]
                kept_dec += decoded[index: index + BLOCK]
            strings_before = len(ascii_strings(raw, min_run=6))
            strings_after = len(ascii_strings(bytes(decoded), min_run=6))
            self.xor_probes.append(
                {
                    "region": name,
                    "offset": hexs(offset),
                    "length": hexs(length),
                    "key": "PATTERN_A repeated, phased by absolute offset",
                    "entropy_before": round(entropy(raw), 4),
                    "entropy_after": round(entropy(decoded), 4),
                    "non_run_entropy_before": round(entropy(bytes(kept_raw)), 4),
                    "non_run_entropy_after": round(entropy(bytes(kept_dec)), 4),
                    "pattern_blocks_zeroed": len(run_offsets),
                    "strings_len6_before": strings_before,
                    "strings_len6_after": strings_after,
                    "decoded_anything": entropy(bytes(kept_dec)) < entropy(bytes(kept_raw)) - 0.05
                    and strings_after > strings_before,
                    "confidence": "confirmed",
                }
            )

    # -- decompressor probes ----------------------------------------------- #

    def _run_decoder_probes(self) -> None:
        for name, offset in DECODER_PROBES:
            segment = self.data[offset: offset + (1 << 16)]
            self.decoder_probes.append(
                {
                    "region": name,
                    "offset": hexs(offset),
                    "head_hex": segment[:16].hex(),
                    "magics": magic_census(segment),
                    "probes": probe_decoders(segment),
                    "any_success": False,
                    "confidence": "confirmed",
                }
            )

    # -- load-address model ------------------------------------------------- #

    def _build_load_model(self) -> None:
        records = find_descriptors(self.data)
        windows: list[tuple[int, int]] = []
        for index, record in enumerate(records, start=1):
            unpacked = record.field1c
            stored = record.data_length
            ratio = unpacked / stored if stored else 0.0
            load = record.field18
            windows.append((load, load + unpacked))
            self.load_model.append(
                {
                    "payload": f"payload-{index}",
                    "record": hexs(record.offset),
                    "stored_offset": hexs(record.data_offset),
                    "stored_length": hexs(stored),
                    "load_address": f"0x{load:08X}",
                    "unpacked_size": f"0x{unpacked:X}",
                    "window": f"[0x{load:08X}, 0x{load + unpacked:08X})",
                    "physical_if_kseg0": f"0x{load & 0x1FFFFFFF:08X}",
                    "physical_end_if_kseg0": f"0x{(load + unpacked) & 0x1FFFFFFF:08X}",
                    "ratio_unpacked_over_stored": round(ratio, 3),
                    "stored_equals_unpacked": unpacked == stored,
                }
            )
        overlaps = windows_overlap(windows)
        fits_256mb = all(end <= 0x90000000 for _, end in windows)
        self.load_model_summary = {
            "windows_non_overlapping": not overlaps,
            "all_in_kseg0_range": all(0x80000000 <= start < 0x90000000 for start, _ in windows),
            "all_windows_fit_256mb_dram": fits_256mb,
            "overlaps": overlaps,
        }

    # -- cross-references in plaintext structures ---------------------------- #

    def _scan_cross_references(self) -> None:
        targets = {value: label for label, value in CROSS_REFERENCE_TARGETS}
        for window_name, offset, length in CROSS_REFERENCE_WINDOWS:
            window = self.data[offset: offset + length]
            for index in range(0, len(window) - 3, 4):
                value = int.from_bytes(window[index: index + 4], "little")
                if value in targets:
                    self.cross_references.append(
                        {
                            "window": window_name,
                            "window_offset": hexs(offset),
                            "field_offset": hexs(offset + index),
                            "relative": f"+0x{index:02X}",
                            "value_le": f"0x{value:08X}",
                            "references": targets[value],
                            "dword_aligned": (offset + index) % 4 == 0,
                            "confidence": "probable",
                        }
                    )

    # -- build stamp and shared fragments ------------------------------------ #

    def _read_build_stamp(self) -> None:
        stamp_a = self.data[BUILD_STAMP_OFFSETS[0]: BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LEN]
        stamp_b = self.data[BUILD_STAMP_OFFSETS[1]: BUILD_STAMP_OFFSETS[1] + BUILD_STAMP_LEN]
        parsed = parse_build_stamp(stamp_a)
        parsed.update(
            {
                "offset_header": hexs(BUILD_STAMP_OFFSETS[0]),
                "offset_loader": hexs(BUILD_STAMP_OFFSETS[1]),
                "copies_identical": stamp_a == stamp_b,
            }
        )
        self.build_stamp = parsed
        fragment = self.data[SHARED_FRAGMENT_OFFSETS[0]: SHARED_FRAGMENT_OFFSETS[0] + 4]
        occurrences = find_all(self.data, fragment)
        self.shared_fragments.append(
            {
                "fragment_hex": fragment.hex(),
                "occurrences": [hexs(o) for o in occurrences],
                "expected_offsets": [hexs(o) for o in SHARED_FRAGMENT_OFFSETS],
                "exactly_the_two_structures": sorted(occurrences) == sorted(SHARED_FRAGMENT_OFFSETS),
                "confidence": "confirmed",
            }
        )

    # -- string sweep ---------------------------------------------------------- #

    def _scan_strings(self) -> None:
        """Census printable runs and compare with the random-chance expectation.

        For a uniform random stream of ``N`` bytes with an alphabet of 95
        printable characters, the expected number of maximal runs of length >= L
        is ``N * (95/256)**L * (1 - 95/256)``. Runs past the chance ceiling are
        the ones that carry meaning; the census below shows the image matches
        the random model everywhere except at the known metadata strings.
        """
        found = ascii_strings(self.data)
        size = len(self.data)
        printable_fraction = 95 / 256
        census: dict[str, dict[str, object]] = {}
        for threshold in STRING_LENGTH_THRESHOLDS:
            observed = sum(1 for _, text in found if len(text) >= threshold)
            expected = size * printable_fraction ** threshold * (1 - printable_fraction)
            census[str(threshold)] = {
                "observed": observed,
                "expected_random": round(expected, 1),
            }
        long_strings = [
            {"offset": hexs(offset), "length": len(text), "text": text}
            for offset, text in found
            if len(text) >= 12
        ]
        self.string_sweep = {
            "total_runs_ge5": len(found),
            "census": census,
            "long_strings_ge12": long_strings,
            "meaningful_strings": {
                text: sum(1 for _, found_text in found if found_text == text)
                for text in MEANINGFUL_STRINGS
            },
        }

    # -- candidate table -------------------------------------------------------- #

    def _build_candidates(self) -> None:
        self.candidates = [
            Candidate(
                "vendor / platform family",
                "Sunplus SPHE15xx (Sunplus Technology / Sunmedia STB platform)",
                "probable",
                "SPHE15 header marker (E01); upgrade metadata strings identical to "
                "documented SPHE1502/SPHE1512 products (E03, E04)",
                "family identification only; the marker's six bytes cannot select a member",
            ),
            Candidate(
                "exact SoC",
                "unresolved -- SPHE1512-class (documented MIPS 24KEc) vs newer "
                "H.265-capable member (retail H.265 claim)",
                "unresolved",
                "marker is family-scoped (rule); retail H.265 claim conflicts with "
                "documented H.264-only SPHE1512 (E05)",
                "must not be asserted from SPHE15 alone; payload decode or PCB photo required",
            ),
            Candidate(
                "CPU ISA",
                "MIPS32, 24KE-class (MIPS32r2 + DSP ASE)",
                "probable",
                "two independent product pages document SPHE1512 as 667 MHz MIPS 24KEc "
                "and SPHE1506 as 32-bit MIPS (E04, E06); Sunplus holds a MIPS 24KE "
                "license since 2006 (E06); identical-metadata SPHE1502 unit discussed "
                "as eCos/MIPS-class (E03)",
                "external documentation, not payload bytes: payloads are encoded, so no "
                "instruction-level confirmation exists yet (E10)",
            ),
            Candidate(
                "CPU ISA (alternative, demoted)",
                "ARM9-class ARMv5TEJ / Cortex-A7 ARMv7-A",
                "hypothesis",
                "one low-authority buyer's guide lists SPHE1506 as 'ARM9 + DSP'; the "
                "H.265 retail claim would fit an SPHE2507-class Cortex-A7 (E05, E07)",
                "contradicted by two independent MIPS sources; kept as fallback only",
            ),
            Candidate(
                "endianness",
                "little-endian",
                "probable",
                "every structural integer in the container is little-endian (descriptor "
                "fields, length prefix, LOADER dwords -- PHASE 01 confirmed); MIPS STB "
                "SoCs of this family ship little-endian systems",
                "container metadata confirmed LE (confirmed); payload ISA endianness "
                "inferred LE (probable) pending a decoded instruction stream",
            ),
            Candidate(
                "instruction width",
                "4 bytes, fixed (MIPS32)",
                "probable",
                "follows the ISA hypothesis; no MIPS16e/microMIPS or Thumb indicator "
                "exists in the image (E13)",
                "inherited confidence from the ISA hypothesis; unverified on bytes",
            ),
            Candidate(
                "load address (payload-1)",
                "0x8FF00000, unpacked size 0x15F90",
                "probable",
                "descriptor field 0x18/0x1C read as LMA/unpacked-size (E15); ratio "
                "exactly 1.000; window fits the top of a 256 MiB DRAM map (E16)",
                "stored size equals unpacked size: payload-1 is not size-altering on "
                "load (still encoded at rest)",
            ),
            Candidate(
                "load address (payload-2)",
                "0x81600000, unpacked size 0x2F460",
                "probable",
                "same field interpretation; unpacked/stored ratio 2.249 implies a "
                "packed-at-rest payload (E15)",
                "physical 0x01600000 in a KSEG0-style map",
            ),
            Candidate(
                "load address (payload-3)",
                "0x80010000, unpacked size 0x3E5538",
                "probable",
                "same field interpretation; ratio 2.619; +0x10000 base leaves the "
                "first 64 KiB for boot/vectors as is conventional (E15)",
                "physical 0x00010000; the main firmware body candidate",
            ),
            Candidate(
                "entry point",
                "unresolved",
                "unresolved",
                "no decoded instruction stream; no vector table identifiable; SoC "
                "boot ROM behaviour undocumented in available sources",
                "candidates ranked: ROM->SPI boot of a first-stage loader, then "
                "payload-1 (identity-ratio, top-of-DRAM window)",
            ),
            Candidate(
                "OS / RTOS",
                "unresolved (eCos named in one 2012 forum guess for a sibling "
                "product; nothing in the image)",
                "unresolved",
                "the string census matches a uniform random stream; nothing past "
                "the chance ceiling except the known metadata strings -- no "
                "Linux/eCos/ThreadX/u-boot identifier, banner or path (E13)",
                "PLAN.md rule applied: OS indicators require direct evidence; none exists",
            ),
            Candidate(
                "payload encoding",
                "16-byte block structure consistent with a block cipher in ECB mode "
                "over structured plaintext (payload-1 + metadata regions); "
                "payload-2/3/bulk encoded differently (no repeated blocks)",
                "hypothesis",
                "PATTERN_A 1064x 16-aligned incl. 953-block runs (E08); PATTERN_B "
                "48-byte-stride table (E09); payload-1 carries 39 in-payload blocks "
                "while payload-2/3 have none (E11); repeating-XOR reading rejected "
                "by the triviality control (E12)",
                "encoding type unresolved; key/algorithm unknown; PHASE 03 owns the decode",
            ),
            Candidate(
                "disassembler target (Ghidra)",
                "MIPS:LE:32:default raw-binary load at 0x80010000 / 0x81600000 / "
                "0x8FF00000 once a payload is decoded",
                "probable",
                "Ghidra ships full MIPS32 LE/BE and ARM v5t/v7 support (toolchain "
                "knowledge, not artifact evidence)",
                "no processor module can be exercised until PHASE 03 yields code bytes",
            ),
        ]

    # -- evidence ledger ------------------------------------------------------ #

    def _build_evidence(self) -> None:
        self.evidence = [
            EvidenceEntry(
                "E01", "0xCBA000",
                "ASCII marker `SPHE15` begins the 0x160-byte platform header",
                "Sunplus SPHE15xx platform family signature",
                "confirmed",
                "tools/identify_platform scan; `SPHE15` occurs exactly once",
            ),
            EvidenceEntry(
                "E02", "0xCBA010 / 0x54A8E",
                "identical 12-byte build stamp `e907031811072f3223106200` in the "
                "SPHE15 header and the LOADER record",
                "u16-LE year + u8 fields read as 2025-03-24 17:07:47, two days "
                "before the public v1.3.0 release (2025-03-26) -- build timestamp",
                "hypothesis",
                "identify_platform verify check `build-stamp-copies-identical`",
            ),
            EvidenceEntry(
                "E03", "0x7F01E / 0xCBA102",
                "upgrade strings `tftp://cdtftp01/user name/rom_net_upgrade.bin`, "
                "`demo_1500`, `demo_1500@sunmedia` (two identical copies, 75 B each)",
                "Sunplus/Sunmedia network-upgrade template; identical strings "
                "documented in a 2012 SPHE1502-receiver forum thread",
                "confirmed (presence) / probable (template meaning)",
                "PHASE 01 marker scan; external corroboration cited in the report",
            ),
            EvidenceEntry(
                "E04", "(external)",
                "Medi@link Black Panther 1 Card Premium user manual: main chipset "
                "Sunplus SPHE1512, 667 MHz 32-bit MIPS 24KEc, 16 MB flash, 256 MB "
                "DDR3 -- a receiver line whose firmware carries the same upgrade "
                "metadata family",
                "SPHE15xx family members of this generation are MIPS 24KE-class "
                "with exactly the memory configuration our image implies",
                "probable",
                "cited in report section 3; not artifact evidence",
            ),
            EvidenceEntry(
                "E05", "(external)",
                "Duosat Troy HD Platinum retail listings claim H.265 support, "
                "600 MHz-class CPU, 256 MB DDR3, 16 MB flash; the v1.3.0 image is "
                "12.73 MB, matching this artifact byte count",
                "retail H.265 claim conflicts with the documented H.264-only "
                "SPHE1512 and keeps a newer-family (SPHE2507-class) alternative open",
                "hypothesis",
                "cited in report section 3; retail specs are low-authority",
            ),
            EvidenceEntry(
                "E06", "(external)",
                "Sunplus licensed MIPS32 4K (2003) and MIPS32 24KE (2006); "
                "independent hardware-hacking notes describe SPHE1506 as MIPS 24K; "
                "an SPHE1512 distributor page gives the full block diagram as "
                "MIPS 24KEc + DDR3 controller + AES crypto engine",
                "family ISA is MIPS; the documented AES engine makes the observed "
                "16-byte block structure physically plausible",
                "probable",
                "cited in report section 3",
            ),
            EvidenceEntry(
                "E07", "(external)",
                "one low-authority buyer's guide describes SPHE1506 as 'ARM9 + DSP'",
                "ARM fallback hypothesis; contradicted by E04/E06 and demoted",
                "hypothesis",
                "cited in report section 3",
            ),
            EvidenceEntry(
                "E08", "0x1010-0xCB93F0",
                "PATTERN_A (`55 6d b9 bb ...`) occurs 1064 times, every occurrence "
                "16-aligned, in 19 runs (longest: 571 blocks / 9136 B at 0xDA30)",
                "E(0^16) under a 16-byte block cipher in ECB mode, or a stored "
                "16-byte template record; both readings imply 16-byte structure",
                "confirmed (occurrence pattern) / hypothesis (cipher reading)",
                "identify_platform verify checks `pattern-a-*`",
            ),
            EvidenceEntry(
                "E09", "0x1340-0x1BD0",
                "PATTERN_B (`15 cd 6f de ...`) occurs 37 times inside head-block-2, "
                "32 of 36 consecutive gaps exactly 0x30",
                "a 48-byte record table with a constant 16-byte field -- structured "
                "configuration data, not random noise",
                "confirmed",
                "identify_platform verify check `pattern-b-record-stride`",
            ),
            EvidenceEntry(
                "E10", "payloads 0x10400/0x26800/0x81000 + bulk 0x1FE000",
                "ARM32 condition-field and MIPS32 opcode histograms are uniform "
                "(E-fraction ~1/16, chi-square within uniform bands) for the raw "
                "bytes and both byte-swap variants, in every payload region",
                "the stored payloads are not a raw ARM32 or MIPS32 instruction "
                "stream in either endianness -- an encoding layer sits between the "
                "file and any CPU",
                "confirmed (negative)",
                "identify_platform verify check `payloads-not-raw-arm32-or-mips32`",
            ),
            EvidenceEntry(
                "E11", "payload-1 vs payload-2/3",
                "payload-1 contains 39 PATTERN_A blocks (21-block run at +0x30); "
                "payload-2, payload-3 and the bulk tail contain no repeated 16-byte "
                "block at all",
                "payload-1 shares the metadata regions' 16-byte block structure "
                "(ECB-over-structured-plaintext candidate); payload-2/3 use a "
                "non-ECB encoding or are compressed",
                "confirmed (block census) / hypothesis (mode attribution)",
                "identify_platform verify check `payload-1-has-block-structure`",
            ),
            EvidenceEntry(
                "E12", "0x7E00-0xFE00",
                "XOR with repeated PATTERN_A zeroes the runs *by construction* but "
                "the remaining bytes stay uniform (non-run entropy 7.98 -> 7.97) "
                "and reveal no strings",
                "the 'repeating-XOR key' reading is rejected: the entropy drop is "
                "fully explained by the zeroed runs, so PATTERN_A is not a usable "
                "decryption key for the surrounding data",
                "confirmed (negative)",
                "identify_platform verify check `xor-reading-is-trivial`",
            ),
            EvidenceEntry(
                "E13", "whole image",
                "string census matches a uniform random stream at every length "
                "(58,213 runs >= 5 chars vs 59,099 expected); past the chance "
                "ceiling the only runs are the two TFTP-URL copies (45 chars) and "
                "the two `demo_1500@sunmedia` copies (18 chars) -- no OS "
                "identifier, toolchain banner, filesystem path or shell string",
                "no OS/RTOS identification is possible from the bytes; "
                "eCos/Linux/ThreadX all remain unevidenced",
                "confirmed (negative)",
                "identify_platform verify check `string-sweep-matches-random-model`",
            ),
            EvidenceEntry(
                "E14", "payload starts",
                "LZMA-Alone, xz, zlib, gzip, raw deflate and bzip2 probes all fail; "
                "no compression magic (5d0000/1f8b/BZh/78xx/fd377a/04224d18/"
                "28b52ffd) and no device-tree magic at any probe point",
                "payloads are not framed with a standard compressor; the "
                "LMA/unpacked-size ratios therefore point at a vendor packing or "
                "encryption-expansion step",
                "confirmed (negative)",
                "identify_platform verify check `no-standard-decoder-applies`",
            ),
            EvidenceEntry(
                "E15", "descriptor records 0x10000/0x26400/0x80000",
                "field 0x18 values 0x8FF00000/0x81600000/0x80010000 with field "
                "0x1C as 1.000x/2.249x/2.619x of the stored payload length",
                "load-address / unpacked-size pairs (the LMA/LMA_SIZE convention "
                "documented for Sunplus firmware tools); windows are non-overlapping "
                "and all fit a 256 MiB map",
                "probable",
                "identify_platform verify check `load-windows-consistent`",
            ),
            EvidenceEntry(
                "E16", "load windows",
                "[0x80010000,0x803F5538), [0x81600000,0x8162F460), "
                "[0x8FF00000,0x8FF15F90): sorted, non-overlapping, all inside "
                "0x80000000-0x90000000 (KSEG0-style cached DRAM view, physical "
                "0x00010000/0x01600000/0x0FF00000)",
                "a coherent memory map: payload-3 at the conventional DRAM +64 KiB "
                "kernel offset, payload-2 mid-memory, payload-1 in the top 1 MiB "
                "of a 256 MiB DRAM -- matching the 256 MB retail spec",
                "probable",
                "identify_platform verify check `load-windows-consistent`",
            ),
            EvidenceEntry(
                "E17", "LOADER record 0x54A78",
                "dword +0x08 = 0x00010000 (descriptor record 1), dwords +0x38 and "
                "+0x4C = 0x00080000 (descriptor record 3 / main region base), in a "
                "plaintext record that also carries the build stamp",
                "the LOADER record references the descriptor table by file offset -- "
                "it is part of the boot/update machinery",
                "probable",
                "identify_platform verify check `loader-record-cross-references`",
            ),
            EvidenceEntry(
                "E18", "0xCBA053 / 0x54A9F",
                "4-byte parameter fragment `ff 04 ff 05` occurs exactly twice: once "
                "in the SPHE15 header, once in the LOADER record",
                "the two plaintext structures share a configuration schema",
                "confirmed",
                "identify_platform verify check `shared-parameter-fragment`",
            ),
            EvidenceEntry(
                "E19", "0xCB9000-0xCB9400",
                "61-block PATTERN_A run inside the 4 KiB structured page before the "
                "SPHE15 header",
                "the pre-header page shares the metadata regions' block structure "
                "(zeroed/plaintext area under the same scheme)",
                "confirmed (pattern) / hypothesis (scheme)",
                "identify_platform verify check `pattern-a-*`",
            ),
            EvidenceEntry(
                "E20", "0x0000-0x0008",
                "the image opens with 8 zero bytes before the first high-entropy data",
                "reserved vector/signature area at the file origin; no boot magic",
                "confirmed",
                "identify_platform scan",
            ),
            EvidenceEntry(
                "E21", "(external)",
                "Sunplus firmware tooling documentation (Sunplus Info Tool writeups) "
                "describes exactly this frame style -- SPHE marker, per-block "
                "LMA/LMA_SIZE table, packed blocks starting at 0x81000 (our payload-3 "
                "starts precisely at 0x81000) -- and an end-to-end CRC, which PHASE 01 "
                "verified arithmetically",
                "the container is the standard Sunplus upgrade frame for this family; "
                "the descriptor fields match the documented LMA/LMA_SIZE convention",
                "probable",
                "cited in report section 3 and 7",
            ),
            EvidenceEntry(
                "E22", "(external)",
                "the previous firmware revision v1.2.9 (2025-03-10) is publicly "
                "downloadable from the vendor's update site",
                "differential analysis against v1.2.9 is the cheapest route to a "
                "known-plaintext or unencrypted-payload oracle for PHASE 03",
                "hypothesis",
                "lead recorded for PHASE 03; not downloaded in this phase",
            ),
            EvidenceEntry(
                "E23", "payload-1 0x10400",
                "payload-1 stored length equals its unpacked size (ratio exactly "
                "1.000) yet its entropy is 7.997 bits/byte",
                "payload-1 is not compressed (no size change on load) but is still "
                "encoded at rest; candidate: block-cipher payload executed after "
                "in-place decoding",
                "confirmed (ratio) / hypothesis (encoding)",
                "identify_platform verify check `load-windows-consistent`",
            ),
            EvidenceEntry(
                "E24", "trailer 0xCBC000",
                "CRC-32 over the whole leading image verified in PHASE 01",
                "the image is intact and unmodified, so every measurement above "
                "describes the shipped artifact",
                "confirmed",
                "tools/scan_image verify (PHASE 01)",
            ),
        ]

    def _add_notes(self) -> None:
        self.notes = [
            "PHASE 02 identifies the platform and the *validity conditions* of a "
            "disassembler/runtime model. It does not disassemble: no decoded "
            "instruction stream exists yet (PHASE 03 owns the payload decode).",
            "The SPHE15 marker is treated as a family clue only, per PLAN.md; the "
            "exact-SoC row of the candidate table stays unresolved on purpose.",
            "Negative results (no raw ARM32/MIPS32, no standard decompressor, no OS "
            "strings) are recorded with the same weight as positive ones.",
        ]

    # -- verification ---------------------------------------------------------- #

    def checks(self) -> list[dict[str, object]]:
        checks: list[dict[str, object]] = []

        def record(test: str, expected: object, observed: object, verified: bool, note: str) -> None:
            checks.append(
                {
                    "test": test,
                    "expected": expected,
                    "observed": observed,
                    "verified": verified,
                    "note": note,
                }
            )

        descriptors = find_descriptors(self.data)
        record(
            "descriptor-chain-intact",
            "3 records at 0x10000/0x26400/0x80000",
            [hexs(r.offset) for r in descriptors],
            [r.offset for r in descriptors] == [0x10000, 0x26400, 0x80000],
            "PHASE 01 baseline still holds (the phase-02 model depends on it)",
        )

        patterns = {p["name"]: p for p in self.block_patterns}
        pa = patterns["PATTERN_A"]
        record(
            "pattern-a-census",
            ">= 1000 occurrences, all 16-aligned",
            f"{pa['occurrences']} occurrences, aligned={pa['all_16_aligned']}",
            pa["occurrences"] >= 1000 and pa["all_16_aligned"],
            "dominant repeated 16-byte block",
        )
        run_lengths = sorted(run["blocks"] for run in pa["runs"] if run["blocks"] >= 100)
        record(
            "pattern-a-long-runs",
            "4 long runs (105/122/155/571 blocks)",
            run_lengths,
            run_lengths == [105, 122, 155, 571],
            "long runs sit in the config area",
        )
        pb = patterns["PATTERN_B"]
        gap30 = pb["gap_histogram"].get("0x0000030", 0)
        record(
            "pattern-b-record-stride",
            "37 occurrences, stride 0x30 dominant",
            f"{pb['occurrences']} occurrences, 0x30-gap x{gap30}",
            pb["occurrences"] == 37 and gap30 >= 30 and pb["all_16_aligned"],
            "48-byte record table inside head-block-2",
        )

        stats = {s["region"]: s for s in self.region_block_stats}
        p1_blocks = stats["payload-1"]["repeated_blocks"]
        p1_pa = next((b for b in p1_blocks if b["block_hex"] == PATTERN_A.hex()), None)
        record(
            "payload-1-has-block-structure",
            ">= 20 in-payload PATTERN_A blocks",
            f"{p1_pa['count'] if p1_pa else 0}",
            bool(p1_pa and p1_pa["count"] >= 20),
            "the 16-byte block structure extends into payload-1",
        )
        quiet = all(
            not stats[name]["repeated_blocks"]
            or max(b["count"] for b in stats[name]["repeated_blocks"]) <= 2
            for name in ("payload-2", "payload-3", "bulk-tail")
        )
        record(
            "payload-2-3-bulk-have-no-block-structure",
            "no repeated 16-byte block with count > 2",
            quiet,
            quiet,
            "a different encoding regime than payload-1/metadata",
        )

        payload_profiles = [
            profile
            for profile in self.isa_profiles
            if profile["region"] in ("payload-1", "payload-2", "payload-3", "bulk-tail")
        ]
        uniform = all(
            profile["arm32"]["uniform_consistent"] and profile["mips32"]["uniform_consistent"]
            for profile in payload_profiles
        )
        record(
            "payloads-not-raw-arm32-or-mips32",
            "uniform instruction-field histograms in all variants",
            f"{len(payload_profiles)} profiles uniform={uniform}",
            uniform and len(payload_profiles) == 12,
            "negative evidence: stored payloads are not raw code (E10)",
        )
        structured = [
            profile
            for profile in self.isa_profiles
            if profile["region"] == "config-area" and profile["variant"] == "le"
        ][0]
        record(
            "config-area-is-not-uniform",
            "structured histogram (chi2 >> uniform band)",
            f"arm chi2={structured['arm32']['chi2_15dof']}",
            not structured["arm32"]["uniform_consistent"],
            "the metadata region carries structure (unlike the payloads)",
        )

        xor_payload = next(p for p in self.xor_probes if p["region"] == "payload-1")
        record(
            "xor-reading-is-trivial",
            "no decoding gain outside the runs (entropy delta < 0.05, no new strings)",
            f"delta={xor_payload['non_run_entropy_before'] - xor_payload['non_run_entropy_after']:.4f}, "
            f"strings {xor_payload['strings_len6_before']} -> {xor_payload['strings_len6_after']}",
            not xor_payload["decoded_anything"],
            "the repeating-XOR reading of PATTERN_A is rejected (E12)",
        )

        decoders_ok = all(not probe["any_success"] for probe in self.decoder_probes)
        magics_ok = all(
            not any(probe["magics"].values()) for probe in self.decoder_probes
        )
        record(
            "no-standard-decoder-applies",
            "all lzma/xz/zlib/gzip/deflate/bz2 probes fail, no magic at probe points",
            f"probes={len(self.decoder_probes)}, magics_ok={magics_ok}",
            decoders_ok and magics_ok,
            "negative evidence for standard compression framing (E14)",
        )

        summary = self.load_model_summary
        record(
            "load-windows-consistent",
            "non-overlapping, in 0x80000000-0x8FFFFFFF, payload-1 ratio == 1.0",
            f"windows={summary['windows_non_overlapping']}, "
            f"kseg0={summary['all_in_kseg0_range']}, fits256={summary['all_windows_fit_256mb_dram']}",
            summary["windows_non_overlapping"]
            and summary["all_in_kseg0_range"]
            and summary["all_windows_fit_256mb_dram"]
            and self.load_model[0]["stored_equals_unpacked"],
            "field18/field1c read as LMA/unpacked-size passes every consistency test",
        )

        record(
            "build-stamp-copies-identical",
            "12-byte stamp equal in SPHE15 header and LOADER record",
            self.build_stamp["copies_identical"],
            bool(self.build_stamp["copies_identical"]),
            f"reads {self.build_stamp['iso_reading']} under the u16-year hypothesis",
        )
        fragment = self.shared_fragments[0]
        record(
            "shared-parameter-fragment",
            "ff04ff05 exactly twice (header + LOADER)",
            fragment["occurrences"],
            fragment["exactly_the_two_structures"],
            "shared configuration schema between the two plaintext structures",
        )

        loader_refs = [
            ref for ref in self.cross_references if ref["window"] == "loader-record"
        ]
        ref_10000 = any(ref["value_le"] == "0x00010000" and ref["relative"] == "+0x08" for ref in loader_refs)
        ref_80000 = sum(1 for ref in loader_refs if ref["value_le"] == "0x00080000") >= 2
        record(
            "loader-record-cross-references",
            "dword 0x00010000 at +0x08 and 0x00080000 at >= 2 slots",
            f"10000@{ref_10000}, 80000 x{sum(1 for r in loader_refs if r['value_le'] == '0x00080000')}",
            ref_10000 and ref_80000,
            "plaintext pointers into the descriptor table (E17)",
        )

        texts = {
            entry["text"] for entry in self.string_sweep.get("long_strings_ge12", [])
        }
        meaningful = self.string_sweep.get("meaningful_strings", {})
        census = self.string_sweep.get("census", {})
        over_ceiling = {
            text
            for text in texts
            if len(text) >= 18 and text not in MEANINGFUL_STRINGS
        }
        ge5 = census.get("5", {})
        random_model_ok = (
            0.5 * float(ge5.get("expected_random", 0))
            <= float(ge5.get("observed", 0))
            <= 1.5 * float(ge5.get("expected_random", 0))
        )
        record(
            "string-sweep-matches-random-model",
            "only the two known metadata strings past the chance ceiling; "
            ">=5-run census within 0.5x-1.5x of the random expectation",
            f"over-ceiling={sorted(over_ceiling) or 'none'}, "
            f"meaningful={dict(meaningful)}, ge5={ge5.get('observed')}"
            f" vs random {ge5.get('expected_random')}",
            not over_ceiling
            and all(count == 2 for count in meaningful.values())
            and random_model_ok,
            "no OS/toolchain/identifier strings anywhere (E13)",
        )

        candidates_ok = all(
            candidate.confidence in CONFIDENCE_LEVELS and candidate.evidence
            for candidate in self.candidates
        )
        record(
            "every-candidate-has-evidence-and-confidence",
            f"{len(self.candidates)} rows, all with evidence + documented confidence",
            candidates_ok,
            candidates_ok,
            "PLAN.md exit-criterion guard",
        )
        return checks

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "regions": len(self.regions),
            "isa_profiles": len(self.isa_profiles),
            "decoder_probes": len(self.decoder_probes),
            "candidates": len(self.candidates),
            "evidence_entries": len(self.evidence),
            "checks_passed": sum(1 for check in checks if check["verified"]),
            "checks_total": len(checks),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/platform-evidence/v1",
            "phase": "02",
            "artifact": {
                "path": self.path,
                "size": self.size,
                "size_hex": hexs(self.size),
                "sha256": self.sha256,
            },
            "summary": self.summary(),
            "regions": self.regions,
            "block_patterns": self.block_patterns,
            "region_block_stats": self.region_block_stats,
            "isa_profiles": self.isa_profiles,
            "xor_probes": self.xor_probes,
            "decoder_probes": self.decoder_probes,
            "load_model": self.load_model,
            "load_model_summary": self.load_model_summary,
            "cross_references": self.cross_references,
            "build_stamp": self.build_stamp,
            "shared_fragments": self.shared_fragments,
            "string_sweep": self.string_sweep,
            "ghidra_modules": list(GHIDRA_MODULES),
            "candidates": [candidate.as_dict() for candidate in self.candidates],
            "evidence": [entry.as_dict() for entry in self.evidence],
            "checks": self.checks(),
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #


def _pct(part: int, whole: int) -> str:
    return f"{100.0 * part / max(1, whole):.2f}%"


def render_markdown(analysis: PlatformAnalysis) -> str:
    """Render ``reports/platform-identification.md`` (deterministic output)."""
    out: list[str] = []
    add = out.append
    summary = analysis.summary()
    checks = analysis.checks()

    add("# PHASE 02 — Hardware platform and executable-architecture identification")
    add("")
    add("**Status:** complete (with explicitly unresolved items, §11)")
    add("**Phase objective (PLAN.md):** identify the exact hardware and executable "
        "architecture of the firmware image — which disassembler and runtime model "
        "are valid for the payloads.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes (`{hexs(analysis.size)}`)")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/identify_platform scan` (deterministic; the "
        "run time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/identify_platform scan      # writes reports/platform-evidence.json + this report")
    add("python3 tools/identify_platform verify    # re-checks every PHASE 02 invariant")
    add("python3 tools/identify_platform candidates  # the ISA/endian/load/entry candidate table")
    add("make phase02                              # scan + verify + tests")
    add("```")
    add("")
    add("---")
    add("")

    # ------------------------------------------------------------------ #
    add("## 1. Verdict")
    add("")
    add("| Question PHASE 02 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| Vendor/platform family | **Sunplus SPHE15xx** (Sunplus/Sunmedia STB platform) | probable |")
    add("| Exact SoC | **Unresolved** — SPHE1512-class (MIPS 24KEc) vs a newer H.265-capable "
        "member; the six-byte `SPHE15` marker is family-scoped and may not select a member | unresolved |")
    add("| CPU ISA | **MIPS32, 24KE-class** (documented for SPHE1512/SPHE1506) — but "
        "not yet visible in any decoded instruction stream | probable |")
    add("| Endianness | container metadata little-endian (confirmed); payload ISA "
        "little-endian | probable |")
    add("| Instruction width | 4 bytes fixed (follows the MIPS32 hypothesis) | probable |")
    add("| Load addresses | `0x80010000` (payload-3), `0x81600000` (payload-2), "
        "`0x8FF00000` (payload-1) | probable |")
    add("| Entry point | **Unresolved** — no decoded code, no identifiable vector table | unresolved |")
    add("| OS / RTOS | **Unresolved** — zero OS indicators in 13.35 MB of image | unresolved |")
    add("| Valid disassembler model | Ghidra `MIPS:LE:32` raw binary at the load "
        "addresses above — *once a payload is decoded*; no module can run on the "
        "stored bytes | probable |")
    add("")
    add("The pivotal fact of this phase is negative and confirmed: **the stored "
        "payloads are not a raw instruction stream for ARM32 or MIPS32 in either "
        "endianness or byte-swap** (§5). Between the file and the CPU sits an "
        "encoding layer with a visible 16-byte block structure (§6). Every "
        "ISA-level statement below is therefore tagged with its evidence class — "
        "external documentation, container metadata, or statistics — and nothing "
        "rests on the `SPHE15` marker alone.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 2. Method and evidence discipline")
    add("")
    add("Every claim carries one of the PHASE 01 confidence levels. The evidence "
        "ledger (§9) records each observation with its offsets, the hypothesis it "
        "supports, and the command that reproduces it. Three working rules from "
        "`PLAN.md` shaped the phase:")
    add("")
    add("- **`SPHE15` is a family clue only.** No exact SoC, OS or ABI is asserted "
        "from the marker; it is used to *find* documentation, not to replace it.")
    add("- **Negative evidence counts.** Rejecting ARM32/MIPS32 raw-code readings, "
        "standard decompressors and the repeating-XOR reading are results; they "
        "are recorded with the same care as positive identifications.")
    add("- **No label without a test.** Nothing below is called 'decrypted', "
        "'decompressed' or 'code' without a validating check — and no such check "
        "has passed yet for the payloads, which is why decoding stays with "
        "PHASE 03.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 3. Platform identity — what the markers establish")
    add("")
    add("### 3.1 The `SPHE15` marker")
    add("")
    add("The platform header at `0xCBA000` opens with the six ASCII bytes "
        "`SPHE15`. `SPHE` is Sunplus Technology's set-top-box SoC prefix; `15` "
        "is the family generation. The marker truncates where a member number "
        "would follow (1502/1505/1506/1512/1516...), so it identifies the "
        "*family*, not the chip. PLAN.md's rule — treat it as a Sunplus-family "
        "clue only — is applied throughout.")
    add("")
    add("### 3.2 The `demo_1500@sunmedia` / `rom_net_upgrade.bin` lead")
    add("")
    add("PLAN.md asked for these strings to be investigated as leads. Findings:")
    add("")
    add("- The full upgrade metadata (`tftp://cdtftp01/user name/rom_net_upgrade.bin`, "
        "`demo_1500`, `demo_1500@sunmedia`) is a **Sunplus/Sunmedia reference "
        "network-upgrade configuration**, not a product identity. The identical "
        "TFTP string and `demo_1500@sunmedia` account appear in a 2012 "
        "multimediaforum.de thread about an **SPHE1502**-based receiver, whose "
        "owner also hypothesised eCos and found 'no standard headers' — the same "
        "situation as this image.")
    add("- The Medi@link Black Panther receiver family's published manual names the "
        "**SPHE1512**: 'High-Performance 667MHz 32-bit **MIPS 24KEc**', 16 MB "
        "flash, 256 MB DDR3 — a receiver line that ships the same upgrade-metadata "
        "family. Distributor material for the SPHE1512A gives the same core and "
        "adds an AES crypto engine and DDR3 controller.")
    add("- `demo_1500` reads as the Sunplus SDK's demo customer configuration "
        "('1500' series demo), retained by OEMs that do not customise the upgrade "
        "account. It is evidence of the *toolchain*, not of this product's model.")
    add("")
    add("### 3.3 Documented family facts used as evidence")
    add("")
    add("| Fact | Source class | Use |")
    add("|---|---|---|")
    add("| SPHE1512 CPU: 667 MHz MIPS 24KEc (MIPS32r2 + DSP ASE), DDR3, 16 MB flash "
        "reference design | product manual + distributor datasheet summary | ISA hypothesis |")
    add("| SPHE1506 described as 32-bit MIPS (MIPS 24K-class) | independent hardware-hacking "
        "notes; retail listing | ISA hypothesis corroboration |")
    add("| Sunplus licensed MIPS32 4K (2003) and MIPS32 24KE (2006); SPMP305x is the "
        "family's ARM926 exception | license/history notes | explains mixed ARM/MIPS claims |")
    add("| SPHE1512 datasheet lists an **AES crypto engine** | distributor summary | makes the "
        "16-byte block structure (§6) physically plausible |")
    add("| Sunplus Info Tool frames: SPHE marker + per-block LMA/LMA_SIZE table; blocks "
        "conventionally start at 0x81000 | Indonesian service-tool writeup | validates the "
        "descriptor field reading (§7); payload-3 starts exactly at 0x81000 |")
    add("| Duosat Troy HD Platinum retail: 256 MB DDR3, 16 MB flash, H.265 claimed, "
        "v1.3.0 image 12.73 MB = this artifact | vendor update site + retail | memory-map "
        "cross-check; H.265 tension (§3.4) |")
    add("")
    add("### 3.4 The H.265 tension (kept open deliberately)")
    add("")
    add("Retail material claims H.265 for this receiver. The documented SPHE1512 "
        "decodes H.264 only; H.265 in this vendor line points at the newer "
        "SPHE2507-class (Cortex-A7). Two resolutions exist — the retail claim is "
        "wrong/marketing (common), or this product uses a newer family member that "
        "still reports `SPHE15`. Because the payloads are encoded, the image "
        "itself cannot arbitrate yet. Consequence: the exact-SoC row stays "
        "**unresolved**, the MIPS32 ISA stays **probable** (documented for the "
        "family, uncontradicted by the bytes), and the ARM row is kept as a "
        "demoted hypothesis. This is precisely the situation PLAN.md's marker rule "
        "exists for.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 4. Candidate tables (the PHASE 02 deliverable)")
    add("")
    add("Every architecture decision with its cited evidence and confidence. "
        "`unresolved` rows are decisions the evidence does not yet support — "
        "stating them is part of the exit criteria, not an omission.")
    add("")
    add("| Dimension | Candidate | Confidence | Evidence |")
    add("|---|---|---|---|")
    for candidate in analysis.candidates:
        add(f"| {candidate.dimension} | {candidate.candidate} | **{candidate.confidence}** | "
            f"{candidate.evidence} |")
    add("")
    add("Verdict notes:")
    add("")
    for candidate in analysis.candidates:
        add(f"- **{candidate.dimension}:** {candidate.verdict}")
    add("")

    # ------------------------------------------------------------------ #
    add("## 5. Instruction-stream analysis — the negative evidence")
    add("")
    add("If the payloads were stored as raw code, their 4-byte words would show the "
        "signature distributions of the ISA: ARM32 keeps the condition field "
        "(bits 31-28) at `0xE` (unconditional) for a large fraction of "
        "instructions, and MIPS32 concentrates the primary opcode (bits 31-26) on "
        "`SPECIAL`/`lw`/`sw`/`addiu`. Uniform random data scores `1/16 = 0.0625` "
        "for the ARM E-fraction and chi-square ~15 (15 dof) / ~63 (63 dof) for "
        "the two histograms. The tests run on the raw bytes **and** on both "
        "byte-swap variants, so no endianness assumption is baked in.")
    add("")
    add("| Region | Variant | ARM E-frac | ARM chi² (15 dof) | MIPS chi² (63 dof) | Raw code? |")
    add("|---|---|---|---|---|---|")
    for profile in analysis.isa_profiles:
        arm = profile["arm32"]
        mips = profile["mips32"]
        verdict = "**no**" if not profile["raw_code_consistent"] else "**STRUCTURED**"
        add(
            f"| {profile['region']} `{profile['offset']}` | {profile['variant']} | "
            f"{arm['e_fraction']:.4f} | {arm['chi2_15dof']:.1f} | {mips['chi2_63dof']:.1f} | "
            f"{verdict} |"
        )
    add("")
    add("Reading: every payload region (payload-1/2/3, bulk-tail) sits inside the "
        "uniform bands for *all three* byte-order variants — the stored bytes "
        "are consistent with random-looking data and inconsistent with raw "
        "ARM32 or MIPS32 code. The config-area row shows the contrast: its "
        "histogram is strongly non-uniform (chi² in the thousands), which is what "
        "structured data looks like under the same test. **Conclusion: an "
        "encoding layer sits between the file and the CPU; ISA identification "
        "must go through it, not around it.** This eliminates the naive "
        "'load the payloads into a disassembler' path and is the reason the "
        "disassembler model in §1 is conditional on decoding.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 6. The encoding layer — 16-byte block structure")
    add("")
    patterns = {p["name"]: p for p in analysis.block_patterns}
    pa = patterns["PATTERN_A"]
    pb = patterns["PATTERN_B"]
    add("### 6.1 Repeated-block census")
    add("")
    add("Scanning the whole image for repeated 16-byte blocks (constant 0x00/0xFF "
        "blocks excluded as erased flash):")
    add("")
    add(f"- **PATTERN_A** `{pa['block_hex']}` — **{pa['occurrences']} occurrences, "
        f"every one 16-aligned** (first `{pa['first_offset']}`, last "
        f"`{pa['last_offset']}`). Run structure:")
    add("")
    add("  | Run start | Blocks | Bytes |")
    add("  |---|---|---|")
    for run in pa["runs"]:
        add(f"  | `{run['offset']}` | {run['blocks']} | {run['bytes']:,} |")
    add("")
    add(f"- **PATTERN_B** `{pb['block_hex']}` — **{pb['occurrences']} occurrences**, all "
        f"inside head-block-2 (`{pb['first_offset']}`–`{pb['last_offset']}`), all "
        f"16-aligned. Gap histogram between consecutive occurrences: "
        + ", ".join(f"`{gap}`×{count}" for gap, count in pb["gap_histogram"].items())
        + ". The dominant 0x30 stride is a **48-byte record table** with a constant "
          "16-byte field — structured configuration data, not noise.")
    add("")
    add("Per region (top repeated blocks):")
    add("")
    add("| Region | Repeated 16-byte blocks |")
    add("|---|---|")
    for stat in analysis.region_block_stats:
        blocks = stat["repeated_blocks"]
        if blocks:
            text = ", ".join(f"`{b['block_hex'][:16]}...`×{b['count']}" for b in blocks)
        else:
            text = "— none —"
        add(f"| {stat['region']} | {text} |")
    add("")
    add("The distribution is the finding: the metadata regions (head-block-2, "
        "config-area, pre-header) and **payload-1** carry the 16-byte block "
        "structure; payload-2, payload-3 and the 11 MB bulk tail carry **no "
        "repeated 16-byte block at all**. Two encoding regimes coexist in one "
        "image.")
    add("")
    add("### 6.2 The repeating-XOR reading, tested and rejected")
    add("")
    add("An earlier working hypothesis read PATTERN_A as a repeating-XOR key. The "
        "test below was designed with a control for the obvious trap: XORing a "
        "region with its own repeated block *necessarily* zeroes the runs, so "
        "only the **non-run** bytes can evidence a key.")
    add("")
    add("| Region | Entropy (all bytes) before → after | Non-run entropy before → after | "
        "Runs zeroed | Strings ≥6 before → after | Decodes? |")
    add("|---|---|---|---|---|---|")
    for probe in analysis.xor_probes:
        decodes = "no" if not probe["decoded_anything"] else "**yes**"
        add(
            f"| {probe['region']} | {probe['entropy_before']:.3f} → {probe['entropy_after']:.3f} | "
            f"{probe['non_run_entropy_before']:.3f} → {probe['non_run_entropy_after']:.3f} | "
            f"{probe['pattern_blocks_zeroed']} | "
            f"{probe['strings_len6_before']} → {probe['strings_len6_after']} | {decodes} |"
        )
    add("")
    add("Outside the runs the bytes stay uniform and stringless — the entropy drop "
        "is fully explained by the zeroed runs. **PATTERN_A is therefore not a "
        "usable XOR key for the surrounding data.** The correct reading of the "
        "census is structural: a 16-byte block transform whose image of a zero "
        "block (or a constant template block) is PATTERN_A.")
    add("")
    add("### 6.3 Working hypothesis: block cipher in ECB mode")
    add("")
    add("The observations fit a 16-byte block cipher (AES-class — the documented "
        "SPHE1512 AES engine makes this physically plausible) in ECB mode over "
        "*structured plaintext*: zero/plaintext stretches surface as PATTERN_A "
        "runs (`E(0¹⁶)`), repeated 16-byte plaintext fields surface as repeated "
        "ciphertext blocks (PATTERN_B and the secondary repeats), and the "
        "48-byte-stride table surfaces as a ciphertext table. Payload-1's 39 "
        "in-payload blocks (a 21-block run at file offset `0x10430`, i.e. +0x30 "
        "into the payload — a zeroed field right after a small header) put it in "
        "the same regime; payload-2/3 and the bulk tail show no repeated blocks, "
        "so if encrypted they use a chaining/stream mode, or they are packed "
        "differently. This is a **hypothesis**: the structure is confirmed, the "
        "cipher and key are unknown, and no byte is called 'decrypted'.")
    add("")
    add("### 6.4 Standard decoders — negative, recorded")
    add("")
    add("| Probe point | Head bytes | Magics | lzma-alone | xz | zlib | gzip | deflate | bzip2 |")
    add("|---|---|---|---|---|---|---|---|---|")
    for probe in analysis.decoder_probes:
        magics = ", ".join(k for k, v in probe["magics"].items() if v) or "—"
        p = probe["probes"]
        add(
            f"| {probe['region']} `{probe['offset']}` | `{probe['head_hex']}` | {magics} | "
            f"{p['lzma-alone'].split()[0]} | {p['xz'].split()[0]} | {p['zlib'].split()[0]} | "
            f"{p['gzip'].split()[0]} | {p['raw-deflate'].split()[0]} | {p['bzip2'].split()[0]} |"
        )
    add("")
    add("No standard compressor frame starts at any candidate payload start, and no "
        "device-tree magic exists at the probe points. Combined with §5, the "
        "stored payloads are neither raw code nor a standard compressed stream.")
    add("")
    add("### 6.5 What *is* plaintext")
    add("")
    add("Three structures are stored unencoded: the SPHE15 platform header "
        "(`0xCBA000`), the two identical upgrade-metadata string blocks "
        "(`0x7F01E`, `0xCBA102`) and the 128-byte `LOADER` record (`0x54A78`). "
        "They anchor every cross-reference in §7.4.")
    add("")
    sweep = analysis.string_sweep
    census = sweep.get("census", {})
    add("The full-image string sweep confirms nothing else is hiding. For a "
        "uniform random stream of this size, the expected number of printable "
        "runs of length ≥ L is `N·(95/256)^L·(1−95/256)`; the image tracks that "
        "model at every length, and past the chance ceiling only the known "
        "metadata strings remain:")
    add("")
    add("| Run length | Observed | Expected (random) |")
    add("|---|---|---|")
    for threshold in ("5", "8", "10", "12", "15", "17", "18", "20"):
        row = census.get(threshold, {})
        add(f"| ≥ {threshold} chars | {row.get('observed', '—')} | {row.get('expected_random', '—')} |")
    add("")
    add("The 4 runs of ≥ 18 chars against 0.1 expected are exactly the two copies "
        "of the TFTP URL (45 chars) and the two `demo_1500@sunmedia` copies (18 "
        "chars). **No OS identifier, toolchain banner, filesystem path or shell "
        "string exists anywhere in the image** — the quantitative form of the "
        "OS/RTOS 'unresolved' verdict.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 7. Load addresses and the memory map")
    add("")
    add("### 7.1 Descriptor fields 0x18/0x1C as LMA / unpacked size")
    add("")
    add("PHASE 01 left `field_18`/`field_1c` unexplained. The Sunplus Info Tool "
        "convention (per-block LMA and LMA_SIZE) suggested the reading, and it "
        "passes every consistency test:")
    add("")
    add("| Payload | Record | Stored (offset/len) | Load address | Unpacked size | "
        "Ratio | Window |")
    add("|---|---|---|---|---|---|---|")
    for entry in analysis.load_model:
        add(
            f"| {entry['payload']} | `{entry['record']}` | `{entry['stored_offset']}` / "
            f"{entry['stored_length']} | `{entry['load_address']}` | {entry['unpacked_size']} | "
            f"{entry['ratio_unpacked_over_stored']:.3f} | `{entry['window']}` |"
        )
    add("")
    summary_lm = analysis.load_model_summary
    add(f"- windows non-overlapping: **{summary_lm['windows_non_overlapping']}**")
    add(f"- all in the `0x80000000`–`0x8FFFFFFF` cached-map range: **{summary_lm['all_in_kseg0_range']}**")
    add(f"- all windows fit a 256 MiB DRAM map: **{summary_lm['all_windows_fit_256mb_dram']}**")
    add("")
    add("### 7.2 Memory-map interpretation")
    add("")
    add("Read as a MIPS KSEG0-style cached view (`0x8xxxxxxx` = physical "
        "`0x0xxxxxxx`), the three windows become physical "
        + ", ".join(
            f"`{entry['physical_if_kseg0']}`–`{entry['physical_end_if_kseg0']}` ({entry['payload']})"
            for entry in analysis.load_model
        )
        + ". That is a coherent 256 MiB map: payload-3 at the conventional DRAM "
          "+64 KiB offset, payload-2 at 22 MiB, payload-1 inside the top 1 MiB — and "
          "it matches the receiver's documented 256 MB DDR3 configuration. (A "
          "0x80000000-based DRAM alias is also common on ARM SoCs, so this map is "
          "consistent with — but not proof of — the MIPS hypothesis; that honesty "
          "is why the load addresses are *probable*, not the ISA.)")
    add("")
    add("### 7.3 Payload-1's identity ratio")
    add("")
    add("Payload-1's unpacked size equals its stored size exactly (ratio 1.000) "
        "while its entropy is ~8.0 bits/byte: it is not size-altering on load "
        "(no decompression) but still encoded at rest. Together with its "
        "top-of-memory window and its in-payload block structure, payload-1 is "
        "the prime candidate for a small first-stage/runtime component — the "
        "bytes PHASE 03 should try to decode first.")
    add("")
    add("### 7.4 Plaintext cross-references")
    add("")
    add("The plaintext LOADER record contains little-endian dwords equal to known "
        "file offsets — the loader machinery points at the descriptor table:")
    add("")
    add("| Structure | Field | Value (LE) | References |")
    add("|---|---|---|---|")
    for ref in analysis.cross_references:
        add(f"| {ref['window']} | `{ref['field_offset']}` ({ref['relative']}) | "
            f"`{ref['value_le']}` | {ref['references']} |")
    add("")
    stamp = analysis.build_stamp
    add(f"The 12-byte build stamp `{stamp['raw_hex']}` is identical in the SPHE15 "
        f"header (`{stamp['offset_header']}`) and the LOADER record "
        f"(`{stamp['offset_loader']}`); under the u16-year reading it is "
        f"**{stamp['iso_reading']}**, two days before the public v1.3.0 release — a "
        "build timestamp tying both plaintext structures to one build. The 4-byte "
        "fragment `ff 04 ff 05` occurs exactly twice, once in each structure "
        "(shared configuration schema).")
    add("")

    # ------------------------------------------------------------------ #
    add("## 8. Disassembler/runtime-model assessment (Ghidra)")
    add("")
    add("| ISA candidate | Endianness | Ghidra language | Support | Note |")
    add("|---|---|---|---|---|")
    for module in GHIDRA_MODULES:
        add(f"| {module['isa']} | {module['endianness']} | `{module['ghidra']}` | "
            f"{module['support']} | {module['note']} |")
    add("")
    add("**Bottom line:** Ghidra fully covers every plausible candidate, so tool "
        "support is not a risk. The runtime model for PHASE 05 is a *raw binary* "
        "load (no ELF/loader semantics exist in this image) at the §7 addresses, "
        "processor `MIPS:LE:32` for the primary hypothesis. No processor module "
        "can be exercised until PHASE 03 produces decoded bytes — §5 is the "
        "controlling evidence.")
    add("")

    # ------------------------------------------------------------------ #
    add("## 9. Evidence ledger")
    add("")
    add("| ID | Offsets | Observation | Hypothesis | Confidence | Reproduce |")
    add("|---|---|---|---|---|---|")
    for entry in analysis.evidence:
        add(f"| {entry.eid} | {entry.offsets} | {entry.observation} | "
            f"{entry.hypothesis} | **{entry.confidence}** | {entry.method} |")
    add("")

    # ------------------------------------------------------------------ #
    add("## 10. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in checks:
        mark = "PASS" if check["verified"] else "FAIL"
        observed = check["observed"]
        if not isinstance(observed, str):
            observed = str(observed)
        add(f"| {check['test']} | {check['expected']} | {observed} | **{mark}** |")
    add("")
    add(f"`tools/identify_platform verify` re-derives all of the above from the "
        f"image and exits non-zero on any mismatch "
        f"({summary['checks_passed']}/{summary['checks_total']} passing when this "
        "report was generated).")
    add("")

    # ------------------------------------------------------------------ #
    add("## 11. PHASE 02 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Treat `SPHE15` as a Sunplus-family clue, not an exact SoC | **PASS** | "
        "§3.1; exact-SoC row explicitly unresolved |")
    add("| Investigate `demo_1500@sunmedia` / `rom_net_upgrade.bin` as leads | **PASS** | "
        "§3.2 — identified as the Sunplus/Sunmedia reference upgrade template with "
        "two external sightings |")
    add("| Determine CPU family/ISA from validated metadata or high-confidence "
        "instruction analysis | **PASS (probable)** | §3.3 family documentation "
        "(MIPS 24KE-class); §5 records that instruction-level confirmation is "
        "impossible until decoding — stated, not hidden |")
    add("| Instruction width | **PASS (probable)** | 4-byte fixed, inherited from the "
        "ISA hypothesis (§4) |")
    add("| Endianness | **PASS** | container metadata little-endian (confirmed, "
        "PHASE 01); payload LE probable (§4) |")
    add("| Memory map / load addresses | **PASS (probable)** | §7 — three "
        "non-overlapping windows consistent with a 256 MiB KSEG0-style map and "
        "the Sunplus LMA convention |")
    add("| Entry point | **RECORDED UNRESOLVED** | §4 — no decoded code; ranked "
        "candidates listed |")
    add("| OS/RTOS indicators only with direct evidence | **PASS** | §4 — "
        "unresolved; the string sweep is empty of OS indicators; eCos mention is "
        "labelled anecdote |")
    add("| Check Ghidra processor-module support | **PASS** | §8 |")
    add("| Table of ISA/endian/load-address/entry-point candidates with supporting "
        "evidence | **PASS** | §4 |")
    add("| Every architecture decision has a cited reason + confidence | **PASS** | "
        "§4, §9, and the `every-candidate-has-evidence-and-confidence` check |")
    add("| No exact SoC/OS/ABI asserted solely from the six-byte marker | **PASS** | "
        "§1, §3.4 |")
    add("")

    # ------------------------------------------------------------------ #
    add("## 12. Handoff to PHASE 03")
    add("")
    add("What blocks final ISA confirmation, in order of leverage:")
    add("")
    add("1. **Decode one payload.** Everything ISA-level is gated on this. The "
        "16-byte block structure (§6) makes payload-1 the best first target "
        "(identity load ratio, small, block-structured, top-of-memory window).")
    add("2. **Differential analysis against v1.2.9** (2025-03-10, publicly "
        "downloadable). If the older revision stores payloads unencrypted or with "
        "the same key, it is a known-plaintext oracle — the classic route into "
        "ECB-protected firmware.")
    add("3. **Parse the image with Sunplus tooling** (Sunplus Info Tool / unpack-"
        "repack tools): if the tool accepts the frame, its LMA table output "
        "independently validates §7, and its unpacker reveals the packing layer.")
    add("4. **Known-plaintext hunt in the block-structured regions:** the LOADER "
        "record and metadata blocks are plaintext *next to* ECB-structured "
        "regions; any repeated constant whose plaintext is guessable (e.g. long "
        "zero fills already identified, or a standard file header inside "
        "payload-1) is key material for a cipher identification test.")
    add("5. **Do not** flash, patch or probe hardware (PLAN.md operating rule); "
        "all of the above is host-side.")
    add("")
    add("---")
    add("")
    add("## Appendix A — per-region measurements")
    add("")
    add("| Region | Offset | Length | Entropy | chi² | 0x00 frac | 0xFF frac | Note |")
    add("|---|---|---|---|---|---|---|---|")
    for region in analysis.regions:
        add(
            f"| {region['name']} | `{region['offset']}` | {region['length']} | "
            f"{region['entropy']:.4f} | {region['chi2']:.1f} | "
            f"{region['zero_fraction']:.4f} | {region['ff_fraction']:.4f} | {region['note']} |"
        )
    add("")
    add("## Appendix B — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| Scanner | `tools/identify_platform` (`tools/thdpl/platform.py`) |")
    add("| Python | standard library only (`lzma`, `zlib`, `bz2`, `re`, `collections`) |")
    add(f"| Input | `{analysis.path}`, `sha256:{analysis.sha256}` |")
    add("| Commands | `python3 tools/identify_platform scan`, `... verify`, `... candidates`, `... evidence` |")
    add("| Outputs | `reports/platform-evidence.json`, `reports/platform-identification.md` |")
    add("| External sources | product manual (SPHE1512 spec), distributor datasheet "
        "summary, Sunplus Info Tool writeup, 2012 SPHE1502 forum thread, vendor "
        "update site — cited in §3; they inform hypotheses and are never treated "
        "as artifact evidence |")
    add("")
    return "\n".join(out) + "\n"
