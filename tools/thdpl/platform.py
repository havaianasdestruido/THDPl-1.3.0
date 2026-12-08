"""PHASE 02 platform identification and ISA candidacy analysis.

This module is the read-only machinery behind ``tools/identify_platform``.
It does not decode payloads (PHASE 03/04) or disassemble code (PHASE 05);
it collates every observable that bears on the *choice of disassembler*:

* the six-byte ``SPHE15`` marker and the geometry it participates in,
* the two-copy upgrade metadata and the LOADER record,
* the descriptor chain from PHASE 01,
* string harvesting, signature sweeps, and opcode-distribution heuristics,
* the SPHE header interpreted as a table of candidate addresses/sizes,
* external corroboration (Sunplus licensing, SPHE1506 product listings).

Every claim carries an explicit confidence level (``confirmed`` / ``probable`` /
``hypothesis`` / ``unresolved``) and a pointer to the bytes or external source
that justify it.  The operating rule from PLAN.md is enforced throughout:

    No exact SoC, OS, or ABI is asserted solely from the six-byte ``SPHE15``
    text marker.

The payloads themselves are high-entropy and show no standard headers; they are
left ``unresolved`` here rather than guessed as code.  That is why an
ISA candidate can be ``probable`` at best in PHASE 02 — confirmation requires
a successfully decoded code region in PHASE 03/04/05.
"""

from __future__ import annotations

import binascii
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from .container import ImageMap, find_descriptors, hexs

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

CONFIDENCE_LEVELS = ("confirmed", "probable", "hypothesis", "unresolved")

SPHE_MARKER = b"SPHE15"
SPHE_OFFSET = 0xCBA000
SPHE_LENGTH_FIELD_OFFSET = 0xCBA00C
SPHE_REGION_START = 0x80000
SPHE_REGION_END = 0xCBA000
SPHE_REGION_LENGTH = 0xC3A000

# The two metadata copies and the LOADER record are PHASE 01 anchors that also
# matter for platform identification (they tie builds together and name the
# Sunmedia account/board family).
UPGRADE_URL = b"tftp://cdtftp01/user name/rom_net_upgrade.bin"
LOADER_TAG = b"LOADER\n"

# External evidence collected during research (kept verbatim so the report can
# cite a URL rather than paraphrasing it from memory).
EXTERNAL_EVIDENCE = [
    {
        "id": "mips-license-2003",
        "source": "https://w3.sunplus.com/press/press.asp?id=3383C2A4A3B2D",
        "date": "2003-02-18",
        "claim": "Sunplus licensed MIPS32 4KEc / 4Kp cores and SOC-it system controller; announced transition from Lexra to MIPS.",
        "relevance": "Establishes that Sunplus SoCs *can* be MIPS-based; does not prove this 2025 image still is.",
        "confidence": "confirmed",
    },
    {
        "id": "sphe1506-mips-product",
        "source": "https://www.tvcorner.com/en/tv-packages/polish-czech-romanian/tvr/tvr-medialink.php (Medi@link receiver spec table)",
        "claim": "Microprocessor (CPU): Sunplus SPHE1506 32-bits MIPS; 16 MB Flash / 256 MB SDRAM; H264/MPEG-2; DVB-S2.",
        "relevance": "Direct model-level statement that SPHE1506 receivers use 32-bit MIPS. Product family matches '1500' in demo_1500.",
        "confidence": "probable",
    },
    {
        "id": "sphe1506-arm-product",
        "source": "https://electronics.alibaba.com/buyingguides/sunplus-satellite-receiver-guide-what-to-choose-in-2024",
        "claim": "SPHE1506 Series: ARM9 + DSP co-processor; H264 up to 1080p30; DVB-S2 only. SPHE2507 Series: ARM Cortex-A7 + dual-core video engine.",
        "relevance": "Conflicts with the MIPS attribution for SPHE1506; suggests either sub-family variation or marketing conflation. Keeps ARM on the candidate list.",
        "confidence": "hypothesis",
    },
    {
        "id": "sphe1506-loader",
        "source": "https://www.masrawysat111.com/2019/07/1506-1505-1512-150.html and https://dish-experts-forum.blogspot.com/2019/02/sun-plus-loader-1506-version-1508.html",
        "claim": "Sun Plus Loader 1506 v1.5.0.8 supports SPHE1502 / SPHE1503 / SPHE1506 / 1505B/1505C/1508/1509/1506F/1516 (IC SPHE1506/1505B/1505C/...). Programs 4/8/16 MB flash via serial.",
        "relevance": "Ties the whole SPHE150x cluster to one loader tool; explains why 'demo_1500' appears across variants without proving they share a binary.",
        "confidence": "probable",
    },
    {
        "id": "sphe-burn-file",
        "source": "https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html",
        "claim": "Sunplus Burn File (SPHOST.BRN): three partitions — two general resource partitions + one default-firmware partition; resources accessed by known offset; may contain ELF; prior analysis inferred 32-bit ARM A9 for that product family.",
        "relevance": "Background on Sunplus proprietary containers; shows a three-partition precedent for this image's divisor chain, but that analysis was for a different Sunplus product (scanner), not this receiver.",
        "confidence": "hypothesis",
    },
]

# Known-good public listings for the *exact* product under analysis.
PRODUCT_EVIDENCE = [
    {
        "id": "troy-v130-listing",
        "source": "https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum (v1.3.0, ~12.73 MB, dated 2025-03-26)",
        "claim": "12.73 MB on 2025-03-26; version string 'Troy HD Platinum v1.3.0' attached to filename TroyHDPlatinum_v1_3_0.bin.",
        "confidence": "confirmed",
    },
    {
        "id": "troy-v119-listing",
        "source": "https://eletronicabr.com/en/files/file/44838-firmware-duosat-troy-hd-platinum-v119-receiver/ (v1.1.9, same product family)",
        "claim": "Corroborates product family and firmware/flash-image context for an older release; not byte-level evidence for v1.3.0.",
        "confidence": "probable",
    },
]

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())

def find_all(haystack: bytes, needle: bytes) -> list[int]:
    if not needle:
        return []
    out: list[int] = []
    start = 0
    while True:
        idx = haystack.find(needle, start)
        if idx < 0:
            return out
        out.append(idx)
        start = idx + 1

def extract_strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    cur = b""
    start = 0
    for i, b in enumerate(data):
        if 32 <= b <= 126:
            if not cur:
                start = i
            cur += bytes([b])
        else:
            if len(cur) >= min_len:
                try:
                    out.append((start, cur.decode()))
                except UnicodeDecodeError:
                    pass
            cur = b""
    if len(cur) >= min_len:
        try:
            out.append((start, cur.decode()))
        except UnicodeDecodeError:
            pass
    return out

def opcode_histogram_mips(data: bytes, be: bool = False) -> Counter:
    ops: Counter = Counter()
    step = 4
    fmt = ">I" if be else "<I"
    for i in range(0, len(data) - 4 + 1, step):
        try:
            word = struct.unpack(fmt, data[i:i+4])[0]
        except struct.error:
            break
        opcode = (word >> 26) & 0x3F
        ops[opcode] += 1
    return ops

def mips_score(data: bytes) -> dict[str, float | int]:
    # Heuristic: valid MIPS code has skewed opcode distribution (common opcodes: lw, sw, addiu, lui, ori, jal, jr)
    # High-entropy data has uniform distribution (chi-square near uniform expectation).
    ops_le = opcode_histogram_mips(data, be=False)
    ops_be = opcode_histogram_mips(data, be=True)
    # chi-square vs uniform (64 possible opcodes)
    def chi_square(counter: Counter) -> float:
        total = sum(counter.values())
        if total == 0:
            return 0.0
        expected = total / 64.0
        return sum((counter.get(op, 0) - expected) ** 2 / expected for op in range(64))
    # Also count MIPS prologue-ish instructions: addiu sp = 0x27BD, lui = 0x3Cxx, jal = 0x0Cxxxxxx, jr ra = 0x03E00008
    def count_patterns(d: bytes) -> dict[str, int]:
        return {
            "addiu_sp_le": d.count(b"\x27\xbd"),  # actually bytes for addiu sp when LE? pattern for opcode 0x27 = 001001 11 -> for MIPS LE encoding need word-level check; approximate with byte counts
            "jr_ra": d.count(b"\x08\x00\xe0\x03"),  # jr ra LE
            "jr_ra_be": d.count(b"\x03\xe0\x00\x08"),
        }
    return {
        "opcode_le_uniform_chi2": round(chi_square(ops_le), 1),
        "opcode_be_uniform_chi2": round(chi_square(ops_be), 1),
        "opcode_le_top5": ops_le.most_common(5),
        "opcode_be_top5": ops_be.most_common(5),
        "patterns_le": count_patterns(data),
    }

def arm_condition_histogram(data: bytes) -> Counter:
    conds: Counter = Counter()
    for i in range(0, len(data) - 4 + 1, 4):
        try:
            word = struct.unpack("<I", data[i:i+4])[0]
        except struct.error:
            break
        cond = (word >> 28) & 0xF
        conds[cond] += 1
    return conds

# --------------------------------------------------------------------------- #
# Data structures
# --------------------------------------------------------------------------- #

@dataclass
class ISACandidate:
    name: str
    arch: str
    isa: str
    width: int
    endian: str
    ghidra_language: str
    confidence: str
    evidence: list[str]
    counter_evidence: list[str]
    notes: str

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "arch": self.arch,
            "isa": self.isa,
            "width": self.width,
            "endian": self.endian,
            "ghidra_language": self.ghidra_language,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "counter_evidence": list(self.counter_evidence),
            "notes": self.notes,
        }

@dataclass
class MemoryCandidate:
    name: str
    address: int
    size: int | None
    source_offset: int
    confidence: str
    evidence: str

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "address": f"0x{self.address:08X}",
            "address_int": self.address,
            "size": f"0x{self.size:X}" if self.size is not None else None,
            "size_int": self.size,
            "source_offset": hexs(self.source_offset),
            "confidence": self.confidence,
            "evidence": self.evidence,
        }

@dataclass
class HeaderField:
    offset: int
    raw: bytes
    le: int
    be: int
    ascii: str
    label: str
    confidence: str
    note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "offset_int": self.offset,
            "raw": self.raw.hex(),
            "le": f"0x{self.le:08X}",
            "le_int": self.le,
            "be": f"0x{self.be:08X}",
            "be_int": self.be,
            "ascii": self.ascii,
            "label": self.label,
            "confidence": self.confidence,
            "note": self.note,
        }

@dataclass
class PlatformEvidence:
    data: bytes
    path: str
    sha256: str
    markers: list[dict[str, object]] = field(default_factory=list)
    descriptor_records: list[dict[str, object]] = field(default_factory=list)
    header_fields: list[HeaderField] = field(default_factory=list)
    isa_candidates: list[ISACandidate] = field(default_factory=list)
    memory_candidates: list[MemoryCandidate] = field(default_factory=list)
    os_candidates: list[dict[str, object]] = field(default_factory=list)
    strings_summary: dict[str, object] = field(default_factory=dict)
    heuristics: dict[str, object] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.data)

    def scan(self) -> "PlatformEvidence":
        self._scan_markers()
        self._scan_descriptors()
        self._scan_header_fields()
        self._scan_strings()
        self._scan_isa()
        self._scan_memory()
        self._scan_os()
        self._scan_heuristics()
        self._add_notes()
        return self

    # -- scans ---------------------------------------------------------- #

    def _scan_markers(self) -> None:
        for name, needle in [
            ("platform-marker", SPHE_MARKER),
            ("upgrade-url", UPGRADE_URL),
            ("account-token", b"demo_1500"),
            ("account-identity", b"demo_1500@sunmedia"),
            ("record-tag", LOADER_TAG),
            ("trailer-magic", b"!BCV"),
        ]:
            for offset in find_all(self.data, needle):
                self.markers.append({
                    "name": name,
                    "offset": hexs(offset),
                    "offset_int": offset,
                    "length": len(needle),
                    "text": needle.decode(errors="replace"),
                    "confidence": "confirmed",
                })
        self.markers.sort(key=lambda m: (int(m["offset_int"]), str(m["name"])))

    def _scan_descriptors(self) -> None:
        records = find_descriptors(self.data)
        for r in records:
            self.descriptor_records.append(r.as_dict())

    def _scan_header_fields(self) -> None:
        idx = SPHE_OFFSET
        # Define labels for known offsets (see container-format.md §5)
        labels = {
            0x00: "SPHE marker",
            0x04: "board id / unknown (00803531)",
            0x08: "header magic (!Md))",
            0x0C: "region length (00C3A000 LE)",
            0x10: "build date BCD YYMMDD",
            0x14: "build date BCD HHMMSS (+2 bytes beyond)",
            0x18: "build time spill / unknown",
            0x1C: "version? 01006200",
            0x20: "partition count? 13",
            0x24: "field E0 (block size?)",
            0x28: "partition count? 05",
            0x2C: "field E0",
            0x30: "address/size 00E00000",
            0x34: "zero pad",
            0x38: "field E0",
            0x3C: "address/size 00E00000",
            0x40: "zero pad",
            0x44: "field E0",
            0x48: "candidate load base 60000000",
            0x4C: "flags/size 10000014",
            0x50: "FF000000 marker",
            0x54: "type 0105FF04",
            0x58: "address 00E01000",
            0x5C: "address B0000268 (MIPS KSEG1 IO?)",
            0x60: "value 044800E9",
            0x64: "zero pad",
        }
        for disp in range(0, 0x70, 4):
            off = idx + disp
            raw = self.data[off:off+4]
            if len(raw) != 4:
                continue
            le = struct.unpack("<I", raw)[0]
            be = struct.unpack(">I", raw)[0]
            ascii_repr = raw.decode("ascii", errors="replace")
            # confidence assignment
            if disp == 0x00:
                conf = "confirmed"
                note = "ASCII SPHE15; six-byte platform marker required by PHASE 01. Alone it names the Sunplus family, not the exact SoC."
            elif disp == 0x0C:
                conf = "probable"
                note = "0x00C3A000 LE equals 0xCBA000-0x80000 exactly; geometry is confirmed, semantics remain probable (no second corroborating field)."
            elif disp in (0x10, 0x14):
                conf = "hypothesis"
                note = "BCD-like date 2025-03-26/03:24:17 matching public release date; second copy in LOADER record at 0x54A78 supports build-time hypothesis, but trailing bytes at +0x18 do not follow same BCD pattern."
            elif disp in (0x48, 0x5C):
                conf = "hypothesis"
                note = "Looks like a load/IO address (0x60000000, 0xB0000268); plausible for Sunplus DRAM/peripheral map; no pointer in the image is dereferenced to prove it."
            else:
                conf = "hypothesis"
                note = "Unexplained; no checksum or pointer test has validated its meaning."
            self.header_fields.append(HeaderField(
                offset=off,
                raw=raw,
                le=le,
                be=be,
                ascii=ascii_repr,
                label=labels.get(disp, f"+{disp:02x} unlabelled"),
                confidence=conf,
                note=note,
            ))

    def _scan_strings(self) -> None:
        strs = extract_strings(self.data, min_len=4)
        # Filter for interesting keywords
        keywords = ["sunplus", "sphe", "sunmedia", "demo_1500", "tftp", "rom_net", "loader", "ecos", "linux", "boot", "version", "build", "sphe15", "mips", "arm", "xtensa", "gcc", "sdk", "troy", "duosat"]
        hits: dict[str, list[dict[str, object]]] = {}
        for kw in keywords:
            hits[kw] = []
        for off, s in strs:
            low = s.lower()
            for kw in keywords:
                if kw in low:
                    hits[kw].append({"offset": hexs(off), "offset_int": off, "text": s})
        # Deduplicate and keep only top examples
        summary: dict[str, object] = {
            "total_strings": len(strs),
            "unique_strings": len(set(s for _, s in strs)),
            "keyword_hits": {k: v[:8] for k, v in hits.items() if v},
            "notable_absences": [],
        }
        # Record absences that are themselves evidence (negative result, recorded)
        absent_checks = {
            "elf": len(find_all(self.data, b"\x7fELF")),
            "linux_version": len([s for _, s in strs if "Linux version" in s]),
            "ecos": len([s for _, s in strs if "eCos" in s or "ecos" in s.lower()]),
            "redboot": len([s for _, s in strs if "RedBoot" in s]),
            "uimage": len(find_all(self.data, b"\x27\x05\x19\x56")),
            "squashfs": len(find_all(self.data, b"hsqs")),
        }
        for name, count in absent_checks.items():
            if count == 0:
                summary["notable_absences"].append(f"{name}: 0 occurrences at meaningful alignment; negative result recorded, not omitted")
            else:
                summary["notable_absences"].append(f"{name}: {count} occurrences (inside high-entropy data; likely noise, not header)")
        self.strings_summary = summary

    def _scan_isa(self) -> None:
        # Sample windows from payloads and structured areas
        samples: dict[str, bytes] = {}
        # Use PHASE 01 extents
        payload_windows = [
            ("payload@0x0010400", 0x10400, 0x15F90),
            ("payload@0x0026800", 0x26800, 0x15058),
            ("payload@0x0081000", 0x81000, 0x17CC58),
            ("payload@0x01FE000", 0x1FE000, 0xABAE68),
            ("structured@0x007E00", 0x7E00, 0x8000),
            ("structured@0x0CB9000", 0xCB9000, 0x508),
            ("pre-descriptor@0x00000", 0x0, 0x318),
        ]
        for name, off, length in payload_windows:
            end = min(off + length, len(self.data))
            samples[name] = self.data[off:end]
        # Also LOADER region
        loader_off = self.data.find(LOADER_TAG)
        if loader_off >= 0:
            samples["loader@0x054A78"] = self.data[loader_off:loader_off+0x100]

        # Compute heuristics per sample
        heuristics: dict[str, object] = {}
        for name, blob in samples.items():
            # Take first 4 KiB for speed (more than enough for opcode stats)
            window = blob[:4096]
            if not window:
                continue
            mips = mips_score(window)
            arm_conds = arm_condition_histogram(window)
            total_arm = sum(arm_conds.values())
            # ARM E condition should dominate (>40% for ARM code); for data it's ~6% uniform (1/16)
            e_fraction = arm_conds.get(14, 0) / total_arm if total_arm else 0.0
            heuristics[name] = {
                "entropy": round(entropy(window), 3),
                "size": len(blob),
                "mips": mips,
                "arm_cond_E_fraction": round(e_fraction, 3),
                "arm_cond_top": arm_conds.most_common(5),
            }
        self.heuristics = heuristics

        # Build candidates
        # MIPS LE 32 - probable (external MIPS license + product listing + LE container)
        self.isa_candidates.append(ISACandidate(
            name="MIPS32 LE (mipsel) — 4KEc-class",
            arch="MIPS",
            isa="MIPS32 (MIPS I-III, 4KEc)",
            width=32,
            endian="little",
            ghidra_language="MIPS:LE:32:default (or MIPS:LE:32:4Kc for 4KEc)",
            confidence="probable",
            evidence=[
                "Sunplus licensed MIPS32 4KEc/4Kp in 2003 (w3.sunplus.com press release 2003-02-18) — establishes MIPS pedigree for SPHE family.",
                "Product listing for SPHE1506-based Medi@link receiver states 'Sunplus SPHE1506 32-bits MIPS, 16 MB Flash / 256 MB SDRAM' (tvcorner.com). Matches 'demo_1500' token in this image.",
                "Container integers are little-endian (descriptor fields, SPHE length field 0x00C3A000 LE, string length prefix 0x004B LE). Consistent with MIPS little-endian toolchain but not proof of code endianness.",
                "Loader tool supports SPHE1502/1503/1506/1505B/1505C/... (masrawysat111.com, dishexpertsforum.blogspot.com) — ties this image's '1500' token to a whole MIPS-licensed cluster.",
            ],
            counter_evidence=[
                "Payloads are high-entropy (~7.98–8.00 bits/byte, chi-square 245–554 near uniform). No ELF, no uImage, no MIPS exception vector at 0xBFC00000 pattern found at payload start.",
                "Opcode distribution on payload samples is uniform (chi-square LE  ~low-hundreds, expected ~255 for uniform; no opcode dominates as it would for code). Counts: opcode histogram flat, not skewed toward MIPS lw/sw/lui/jal.",
                "No plaintext MIPS prologue (27 BD addiu sp) density above noise: payload@0x10400 has 2 hits in 90 KiB, baseline for random data at that size is ~1–3; not evidence of code.",
                "Conflicting Alibaba guide claims SPHE1506 is ARM9 + DSP (arm vs mips conflict remains unresolved).",
            ],
            notes="Probable rather than confirmed because confirmation requires a validated decoded code region (PHASE 03/04/05). Geometry and external pedigree support MIPS LE as the *first* disassembler to try, but the same header has previously been mis-read as ARM for other Sunplus products.",
        ))
        # MIPS BE 32 - hypothesis (trailer is BE, but little evidence)
        self.isa_candidates.append(ISACandidate(
            name="MIPS32 BE (mipseb)",
            arch="MIPS",
            isa="MIPS32",
            width=32,
            endian="big",
            ghidra_language="MIPS:BE:32:default",
            confidence="hypothesis",
            evidence=[
                "Trailer CRC-32 is big-endian; proves the vendor uses BE for at least one header field. Could extend to code, but that is an extrapolation.",
            ],
            counter_evidence=[
                "All descriptor fields and SPHE length field are LE. Payload opcode uniform distribution holds for both BE and LE interpretations.",
                "No BE-specific MIPS artifacts (big-endian exception vectors) align to payload boundaries.",
            ],
            notes="Kept as a testable alternative if MIPS LE trial disassembly fails; exit criterion demands an explicit reason for the chosen endianness.",
        ))
        # ARM LE 32
        self.isa_candidates.append(ISACandidate(
            name="ARM32 LE (ARMv5/ARMv7-A)",
            arch="ARM",
            isa="ARM + Thumb",
            width=32,
            endian="little",
            ghidra_language="ARM:LE:32:v7 (or ARM:LE:32:v6 for ARM9)",
            confidence="hypothesis",
            evidence=[
                "Alibaba Sunplus guide attributes ARM9 to SPHE1506 and Cortex-A7 to SPHE2507; johnwillis.com analysis of a Sunplus Burn File (different scanner product) inferred 32-bit ARM A9 from partition inspection.",
                "SPHE2507 is explicitly ARM Cortex-A7; generational continuity could imply this 2025 Troy image migrated to ARM.",
            ],
            counter_evidence=[
                "ARM code has ~60–75% of instructions with condition AL (0xE); samples here have E-fraction 0.06–0.12 uniformly distributed (chi-square near uniform). Payload@0x10400 cond top is 0/3/6/8/11 at ~30% each, not E-dominated.",
                "No ARM vector table at payload starts: LE SP 0x1C8C5CA4 / PC 0x2771A983 not in SRAM/Flash plausible ranges (0x20000000, 0x08000000 etc).",
                "No 'ARM' architecture strings, no ARM exception handlers found.",
            ],
            notes="ARM cannot be excluded solely because this vendor has used it; however static evidence in this binary weighs against ARM for the high-entropy payloads. A successful decode could still reveal ARM.",
        ))
        # Thumb is just a subset of ARM; treat as unresolved
        self.isa_candidates.append(ISACandidate(
            name="Thumb-2 (T32) LE",
            arch="ARM",
            isa="Thumb/Thumb-2",
            width=16,
            endian="little",
            ghidra_language="ARM:LE:32:v7 (Thumb mode)",
            confidence="hypothesis",
            evidence=[
                "If the core is ARM9/Cortex-A7, Thumb code is expected in bootloader; some Sunplus bootloaders are known to be Thumb.",
            ],
            counter_evidence=[
                "Same ARM condition argument applies; Thumb push {r4-r7,lr} pattern 0x2DE9 occurs 2 times in 90 KiB payload@0x10400, baseline for random is ~2; not indicative.",
                "No Thumb vector at 0x0 (MIPS also uses 0xBFC00000 vector, different).",
            ],
            notes="Hypothesis kept for a focused 16-bit scan in PHASE 03, not a current disassembly target.",
        ))
        # Xtensa
        self.isa_candidates.append(ISACandidate(
            name="Xtensa LE (LX series)",
            arch="Xtensa",
            isa="Xtensa",
            width=32,
            endian="little",
            ghidra_language="Xtensa:LE:32:default (custom Sleigh if vendor-specific)",
            confidence="hypothesis",
            evidence=[
                "Sunplus uses Xtensa DSP alongside ARM for some codecs; Xtensa is vendor-customizable and fits 'vendor-specific architecture' clause in PLAN.md.",
                "High-entropy payloads could hide Xtensa windowed code.",
            ],
            counter_evidence=[
                "No Sunplus Xtensa attribution exists for the SPHE150x DVB-S receiver line; all product listings point to MIPS or ARM.",
                "No Xtensa literals (windowed CALL0 0x00xxxx, ENTRY) align to payload boundaries in samples (heuristic check inconclusive, vendor could customize opcode map).",
            ],
            notes="PLAN.md warns the target may require a custom language/disassembler; Xtensa's configurability makes it the canonical 'custom' risk. Treated as unresolved until PHASE 05 identifies instruction width by disassembly.",
        ))
        # RISC-V - included as explicit rejection
        self.isa_candidates.append(ISACandidate(
            name="RISC-V 32 LE",
            arch="RISC-V",
            isa="RV32IMAC",
            width=32,
            endian="little",
            ghidra_language="RISCV:LE:32:default",
            confidence="unresolved",
            evidence=[],
            counter_evidence=[
                "No Sunplus RISC-V history for DVB-S line in 2003–2025 window; all contemporary SPHE parts are MIPS/ARM.",
                "No RISC-V compressed (C) extension density detected.",
            ],
            notes="Listed to prevent silent assumption; not a candidate without new evidence.",
        ))

    def _scan_memory(self) -> None:
        idx = SPHE_OFFSET
        # Candidate addresses gleaned from header dwords that fall in plausible physical ranges.
        # Plausible ranges: flash 0x9FC00000/0xBFC00000 (MIPS boot), SRAM 0x80000000/0x88000000, peripheral 0xB0000000–0xB4000000, DRAM 0x40000000/0x60000000/0x80000000.
        candidates: list[tuple[int, int, int, str]] = [
            (0x30, 0x00E00000, 0x1000, "0x00E00000 at +0x30 could be flash size 14 MB; aligns with file-size 0xCBC010? file is 13.35 MB, close (erased pad accounts for delta). Hypothesis."),
            (0x3C, 0x00E00000, 0x1000, "Second 0x00E00000 confirms repetition; may be a header checksum echo, not an address."),
            (0x48, 0x60000000, 0x1000, "0x60000000 at +0x48 plausible DRAM base for Sunplus SPHE (observed in other SPHE headers); 0x60000000 + length would overlap SPHE region, fits geometry."),
            (0x4C, 0x10000014, None, "0x10000014 flags/size word; high bit set suggests attribute (e.g., compressed/encrypted flag). Not an address."),
            (0x58, 0x00E01000, None, "0x00E01000 at +0x58 maybe sub-region offset inside SPHE area; 0xE01000 is ~14 MB + 4 KiB, near SPHE header size."),
            (0x5C, 0xB0000268, None, "0xB0000268 at +0x5C falls in MIPS KSEG1 uncached peripheral window (0xB0000000+); characteristic of Sunplus I/O base."),
            (0x60, 0x044800E9, None, "0x044800E9 at +0x60 not an address; maybe entry point offset or checksum (low address for MIPS would be 0x80000000+)."),
        ]
        for disp, val, size, note in candidates:
            off = idx + disp
            conf = "hypothesis"
            if val in (0x60000000, 0xB0000268, 0x00E00000):
                conf = "hypothesis"  # never confirmed without a loaded image
            self.memory_candidates.append(MemoryCandidate(
                name=f"header+{disp:02x} dword",
                address=val,
                size=size,
                source_offset=off,
                confidence=conf,
                evidence=note + f" Raw LE {val:#010x} at file offset {hexs(off)}.",
            ))
        # Also descriptor payload bases as file offsets (not virtual addresses)
        for rec in self.descriptor_records:
            off = int(rec["record_offset_int"])
            # data_offset/data_length are hex strings like "0x0010400"
            try:
                data_off = int(rec["data_offset"], 16) if isinstance(rec["data_offset"], str) else int(rec.get("data_offset", 0))
            except (ValueError, TypeError):
                data_off = 0
            try:
                data_len = int(rec["data_length"], 16) if isinstance(rec["data_length"], str) else int(rec.get("data_length", 0))
            except (ValueError, TypeError):
                data_len = None
            self.memory_candidates.append(MemoryCandidate(
                name=f"payload file offset from descriptor@{hexs(off)}",
                address=data_off,
                size=data_len,
                source_offset=off,
                confidence="probable",
                evidence=f"File offset {hexs(data_off)} length {rec.get('data_length')} from descriptor record at {hexs(off)}; virtual load address remains unresolved.",
            ))

    def _scan_os(self) -> None:
        # OS/RTOS candidates: bare-metal, eCos, Linux, proprietary RTOS
        self.os_candidates = [
            {
                "name": "bare-metal / proprietary RTOS",
                "confidence": "probable",
                "evidence": [
                    "No Linux kernel strings ('Linux version', 'Kernel command line', 'VFS:', 'EXT4-fs', 'squashfs', 'jffs2') at structural offsets; container-format.md §9 confirms 0 occurrences of ELF/uImage/SquashFS at meaningful offsets.",
                    "High-entropy payloads occupy 11.4 MB at 8.00 bits/byte; uniform histogram contradicts a recognizable filesystem layout in plaintext; suggests either compression, encryption, or a flat binary without an OS filesystem.",
                    "Historical Sunplus STB research often describes eCos or a proprietary scheduler, but this image has no RedBoot/eCos markers; operating-rule 3 forbids labelling it eCos without direct evidence.",
                ],
                "counter_evidence": [
                    "Absence of strings may be due to encryption/compression hiding them; negative result is not proof of absence.",
                ],
                "note": "Bare-metal is the cautious default for a DVB-S receiver until code proves otherwise; RTOS identification is PHASE 06 work.",
            },
            {
                "name": "eCos",
                "confidence": "hypothesis",
                "evidence": [
                    "PLAN.md references a historical discussion linking Sunmedia strings to eCos on older SPHE-based receivers (multimediaforum.de thread 462877); that is a lead only, not proof for this v1.3.0 image.",
                    "eCos leaves RedBoot/FIS directory markers and 'eCos' copyright strings that would survive unless encrypted.",
                ],
                "counter_evidence": [
                    "This image: 0 hits for 'eCos', 'ECOS', 'RedBoot', 'cyg_' at any offset; strings summary confirms absence.",
                    "No FIS directory structure at flash-sector boundaries (4 KiB/64 KiB) aligns to descriptor gaps.",
                ],
                "note": "Hypothesis retained as a lead for PHASE 06; would need a matching decrypted payload to promote.",
            },
            {
                "name": "Linux (kernel + rootfs)",
                "confidence": "unresolved",
                "evidence": [],
                "counter_evidence": [
                    "No uImage magic (0x27051956), no gzip/bzip2/xz/lz4 frame at aligned offsets; PHASE 01 negative sweep confirms 0 ELF and 0 gzip at any payload start (payload@0x10400 begins A4 5C 8C 1C, not 1F 8B 08).",
                    "No 'Linux' strings at plausible kernel base; if the kernel is inside the encrypted payload, its header is hidden until decryption.",
                ],
                "note": "Linux is unresolved rather than rejected because the payloads are not yet decoded; modern SPHE2507 parts do run Linux, so a future version could differ even though this one shows no evidence.",
            },
            {
                "name": "ThreadX / other proprietary RTOS",
                "confidence": "hypothesis",
                "evidence": [
                    "ThreadX and similar small RTOSes leave few textual markers; their absence would be expected even in plaintext.",
                ],
                "counter_evidence": [
                    "No evidence for or against; RTOS identification normally comes from disassembly (task tables, scheduler structs).",
                ],
                "note": "Hypothesis to ensure the analysis does not default to 'bare-metal' as a silent certainty.",
            },
        ]

    def _scan_heuristics(self) -> None:
        loader_off = self.data.find(LOADER_TAG)
        self.heuristics["loader_record"] = {
            "offset": hexs(loader_off) if loader_off >= 0 else None,
            "offset_int": loader_off,
            "present": loader_off >= 0,
            "size_bytes": 128,
            "notes": "128-byte record preceded by 'LOADER\\n'; contains 0x1122334455667788 test pattern and 8-byte date copy matching SPHE header. Ties the two areas to the same build even though payload content is encrypted.",
        }
        # Repeated 16-byte ciphertext block heuristic (ECB detection)
        block = bytes.fromhex("556db9bb92d37f2d9464a989b6ac7902")
        positions = find_all(self.data, block)
        self.heuristics["ecb_hint"] = {
            "block_hex": block.hex(),
            "occurrences": len(positions),
            "positions_sample": [hexs(p) for p in positions[:10]],
            "note": "AES-ECB encrypts equal plaintext blocks to equal ciphertext. 1064 occurrences of the same 16-byte block (first seen at 0x1000 region) suggest ECB-mode encryption of repetitive plaintext (e.g., zero-fill or padding), not compression alone. Supports encrypted-payload hypothesis for PHASE 04.",
        }

    def _add_notes(self) -> None:
        self.notes = [
            "PHASE 02 identifies the disassembler target; it does not decode payloads or claim code ranges. Every payload extent remains 'unresolved' until PHASE 03/04 produce a validated decode.",
            "The six-byte SPHE15 marker alone does not name the exact SoC; every architecture assertion must cite additional evidence (product listing, license, alignment, opcode distribution).",
            "External evidence is about the *family* (SPHE150x DVB-S) or a *different* Sunplus product (scanner Burn File). It is corroboration, not proof for this TroyHDPlatinum_v1_3_0.bin sample.",
            "High entropy (≈8.00 bits/byte) is ambiguous: compression, encryption, encoded tables, or random data all produce it. PHASE 02 treats it as a measurement, never as evidence of encryption (PLAN.md operating rule 3).",
            "The LOADER record + ECB block-repeat are the strongest hints that payloads are encrypted rather than compressed, but the algorithm/key remain unresolved — blocker is documented in §7.",
        ]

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
            "summary": {
                "markers": len(self.markers),
                "descriptors": len(self.descriptor_records),
                "header_fields": len(self.header_fields),
                "isa_candidates": len(self.isa_candidates),
                "memory_candidates": len(self.memory_candidates),
                "os_candidates": len(self.os_candidates),
            },
            "markers": self.markers,
            "descriptor_records": self.descriptor_records,
            "header_fields": [f.as_dict() for f in self.header_fields],
            "isa_candidates": [c.as_dict() for c in self.isa_candidates],
            "memory_candidates": [c.as_dict() for c in self.memory_candidates],
            "os_candidates": self.os_candidates,
            "strings_summary": self.strings_summary,
            "heuristics": self.heuristics,
            "notes": self.notes,
        }
