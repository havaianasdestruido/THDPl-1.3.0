"""PHASE 06: boot-flow, runtime-boundary and module-relationship reconstruction.

This module is the read-only machinery behind ``tools/map_bootflow``.  PHASE
01 mapped the container, PHASE 02 ranked the platform, PHASE 03 parsed the
payload directory and carved 16 sections, PHASE 04 determined each section's
transform, and PHASE 05 proved that **no stored region is executable code**.
PHASE 06 therefore has a very particular job: account for every boot stage,
module boundary and runtime interface that the bytes *do* support, and record
exactly which parts of the plan need decoded code before they can be answered.

What is genuinely reconstructible from this image:

Payload directory
    Three descriptor records (``find_descriptors``) plus their ``0x1C``-byte
    sub-entry tables (``parse_subentries``) declare **seven** loadable
    payloads, each with a stored offset/length, a load address, an unpacked
    size, an entry type and an unverified digest field.  That is the only
    module table in the image.  This phase turns it into a module map with
    file offsets, runtime windows, gaps and adjacency.

Cross-references
    Every little-endian field of every descriptor, plus a dictionary scan of
    all aligned dwords in the plaintext structures, becomes an explicit
    ``source field -> target`` edge.  Duplicate plaintext runs (metadata
    block, build stamp, parameter fragment), the verified whole-image CRC and
    the exact bulk/pre-header load-window adjacency are added as structural
    relations.  There are **no code cross-references**: no code is decoded.

Boot-flow graph
    A stage graph from power-on to recovery, with each edge labelled by what
    the bytes actually establish (``declared``, ``convergent``,
    ``external-convention`` or ``unresolved``).  The graph is exported as
    JSON and DOT, and rendered as Mermaid in the report.  The function-level
    call graph is exported with zero nodes/edges and status ``blocked`` --
    inventing callers or callees from ciphertext would violate PLAN.md.

Runtime boundaries
    File-offset space, the probable KSEG0-style DRAM view, its physical
    alias rule, the synthetic navigation window used by PHASE 05, the seven
    declared windows and their gaps, and the four boundaries that cannot be
    crossed with the available evidence (decode, execution, OS, hardware).

Confidence discipline
    Every stage, module, xref, category and coverage row carries one of
    ``confirmed`` / ``probable`` / ``hypothesis`` / ``unresolved``.  A claim
    that needs decoded code is never upgraded because a neighbouring field
    happens to be readable.  In particular: no OS/RTOS, no entry point, no
    driver/scheduler attribution, no global-state or function-pointer table,
    and no claim that the TFTP strings are live credentials or boot
    parameters.

The module writes nothing; ``tools/map_bootflow scan`` owns all I/O.  All
products are deterministic and contain no host-dependent values (no
timestamps, interpreter versions, absolute paths or libm-derived floats).
"""

from __future__ import annotations

import hashlib
import json
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .artifact import REPO_ROOT
from .carve import SubEntry, build_segment_defs, parse_subentries
from .container import DescriptorRecord, find_all, find_descriptors, hexs
from .disassembly import load_phase04_verdicts

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

PHASE = "06"
SCHEMA = "thdpl/boot-flow/v1"
CONFIDENCE_LEVELS = ("confirmed", "probable", "hypothesis", "unresolved")
STATUS_LEVELS = ("mapped", "partial", "blocked", "unresolved")

PHASE04_JSON = REPO_ROOT / "reports" / "transform-pipeline.json"
PHASE05_JSON = REPO_ROOT / "reports" / "executable-map.json"

TRAILER_OFFSET = 0x0CBC000
TRAILER_LENGTH = 0x10
SPHE_HEADER_OFFSET = 0x0CBA000
SPHE_HEADER_SCAN_LENGTH = 0x160
LOADER_OFFSET = 0x0054A78
LOADER_LENGTH = 0x80
BUILD_STAMP_OFFSETS = (SPHE_HEADER_OFFSET + 0x10, LOADER_OFFSET + 0x16)
BUILD_STAMP_LENGTH = 12
SHARED_FRAGMENT_OFFSETS = (SPHE_HEADER_OFFSET + 0x53, LOADER_OFFSET + 0x27)
SHARED_FRAGMENT_LENGTH = 4
#: Starts of the two structured metadata *regions* as PHASE 01 mapped them.
#: Copy 1 is the 77-byte `0x004B`-prefixed block; copy 2 is the 81-byte
#: region whose first dword is an unexplained context value.
METADATA_BLOCK_OFFSETS = (0x007F01C, SPHE_HEADER_OFFSET + 0xFC)
#: Offsets of the two `0x004B` length prefixes (derived from the URL copies).
METADATA_PREFIX_OFFSETS = (0x007F01C, SPHE_HEADER_OFFSET + 0x100)
#: Offsets of the dwords immediately before those prefixes.
METADATA_CONTEXT_OFFSETS = (0x007F018, SPHE_HEADER_OFFSET + 0xFC)
UPGRADE_URL = b"tftp://cdtftp01/user name/rom_net_upgrade.bin"

#: The receiver-function categories PHASE 06 asks about.  They are questions,
#: not assumed components; every row is answered from evidence in this phase.
RECEIVER_CATEGORIES: tuple[str, ...] = (
    "tuner / demodulator control",
    "transport-stream processing",
    "audio / video decode and output",
    "user interface / OSD",
    "remote control / front panel",
    "storage / filesystem",
    "networking",
    "firmware update / recovery",
    "configuration / persistent settings",
    "bootloader / startup",
)

#: Roles for the 16 carved sections.  Keyed by the *geometry-derived* names
#: from PHASE 03; the boundaries themselves are re-parsed from the image.
ROLE_TEXT: dict[str, tuple[str, str]] = {
    "head-block-1": (
        "undeclared block bounded by zero runs (content unresolved)", "unresolved"
    ),
    "head-block-2": (
        "undeclared block with a 0x30-stride record table (content unresolved)",
        "unresolved",
    ),
    "config-area": (
        "undeclared 32 KiB structured/ECB-like block (content unresolved)",
        "unresolved",
    ),
    "loader-record": (
        "plaintext LOADER parameter record referencing the descriptor table",
        "probable",
    ),
    "metadata-block-1": (
        "length-prefixed upgrade metadata, copy 1 (consumer unresolved)",
        "confirmed",
    ),
    "container-trailer": (
        "whole-image '!BCV' + CRC-32 integrity record", "confirmed",
    ),
    "payload-1": (
        "descriptor-declared loadable payload (identity load ratio)", "probable"
    ),
    "payload-2": (
        "descriptor-declared loadable payload", "probable"
    ),
    "mid-payload": (
        "sub-entry-declared loadable payload", "probable"
    ),
    "payload-3": (
        "descriptor-declared loadable payload at DRAM +64 KiB", "probable"
    ),
    "bulk-tail": (
        "sub-entry-declared loadable payload (largest stored section)", "probable"
    ),
    "pre-header": (
        "sub-entry-declared page immediately before the platform header",
        "probable",
    ),
    "sphe-header-area": (
        "platform header + upgrade metadata copy 2; also a sub-entry payload",
        "confirmed",
    ),
}

#: PHASE 06 task ledger -- one row per objective/task in PLAN.md PHASE 06.
TASKS: tuple[tuple[str, str, str, str, str, str], ...] = (
    # id, task, status, confidence, evidence ids, observation
    ("T01", "Locate startup / initialisation code", "blocked", "unresolved",
     "B01,B09", "No decoded instruction stream exists; PHASE 05 found zero "
     "exact instruction anchors in 3,289,531 words."),
    ("T02", "Locate exception and interrupt handling", "unresolved", "unresolved",
     "B01,B10", "No vector table, no decoded code, no exception strings."),
    ("T03", "Determine memory setup", "partial", "probable",
     "B03,B04,B05", "Seven LMA/unpacked-size pairs define six disjoint "
     "KSEG0-style windows and one out-of-map anomaly; the setup code is not "
     "decoded."),
    ("T04", "Locate drivers", "unresolved", "unresolved",
     "B01,B11", "No driver strings, no register references from code, no "
     "decoded code."),
    ("T05", "Determine scheduler / runtime initialisation", "unresolved",
     "unresolved", "B01,B12",
     "OS/RTOS is unevidenced; PHASE 02's string census found no OS banner."),
    ("T06", "Locate application entry points", "unresolved", "unresolved",
     "B01,B10", "Entry point unresolved since PHASE 02; no vector table or "
     "decoded branch target exists."),
    ("T07", "Determine overall image composition (bootloader / modules / "
     "partitions)", "mapped", "probable", "B02,B03,B06",
     "Vendor container: 3 descriptor records, 7 declared payloads, 16 carved "
     "sections, 1 verified trailer; all 16 sections accounted for."),
    ("T08", "Investigate receiver-function categories", "partial", "unresolved",
     "B07,B13", "All 10 categories are unresolved as code; only the "
     "update/network metadata is mapped as data, with no known consumer."),
    ("T09", "Build call graphs and data-flow maps from entry points", "blocked",
     "unresolved", "B01,B09",
     "Zero confirmed functions and zero call edges; a structural graph of "
     "container relations is exported instead."),
    ("T10", "Trace references to rom_net_upgrade.bin / demo_1500@sunmedia",
     "partial", "confirmed", "B07,B08",
     "Both copies located and parsed; zero little-endian dword references to "
     "their offsets anywhere in the image; no decoded consumer exists."),
    ("T11", "Fingerprint common libraries / RTOS services", "unresolved",
     "unresolved", "B01,B12",
     "No library banner, symbol table, syscall pattern or OS identifier in "
     "the image."),
    ("T12", "Document global state, structures and function-pointer tables",
     "partial", "probable", "B02,B03,B13",
     "The descriptor/sub-entry directory and LOADER record are documented as "
     "data structures; runtime global state and function-pointer tables are "
     "unresolved."),
    ("T13", "Document hardware registers", "unresolved", "unresolved",
     "B11,B13",
     "Unexplained parameter dwords in the SPHE15 header include MMIO-like "
     "values, but no code reference or datasheet identifies a register."),
    ("T14", "Document inter-module interfaces", "mapped", "probable",
     "B02,B03,B06,B08",
     "Descriptor fields, sub-entry fields, LOADER pointers, duplicate "
     "metadata runs, CRC coverage and load-window adjacency are exported as "
     "explicit xrefs."),
    ("T15", "Map the firmware-update path", "partial", "unresolved", "B07,B08",
     "Update template strings and an integrity trailer are present; the "
     "download, verification and write path needs decoded code."),
    ("T16", "Map failure / recovery paths", "unresolved", "unresolved",
     "B08,B12", "No error strings, no recovery banner, no decoded branch on "
     "CRC failure; the CRC's use as a gate is a hypothesis."),
)

#: Boot stages.  ``status`` is what the evidence supports; ``confidence`` is
#: the confidence of that status/reading, never of an unevidenced behaviour.
BOOT_STAGES: tuple[dict[str, object], ...] = (
    {
        "id": "S0", "label": "power-on / mask ROM", "kind": "external",
        "status": "unresolved", "confidence": "unresolved",
        "observation": "No boot ROM bytes are in this image; the image opens "
                       "with eight zero bytes and no boot magic.",
        "evidence": "B01,B10",
    },
    {
        "id": "S1", "label": "container integrity record", "kind": "structure",
        "status": "mapped", "confidence": "confirmed",
        "observation": "'!BCV' + big-endian CRC-32 at 0xCBC008 verifies over "
                       "[0x0, 0xCBC000). Whether firmware checks it before "
                       "boot is not evidenced.",
        "evidence": "B08",
    },
    {
        "id": "S2", "label": "descriptor chain (3 records)", "kind": "structure",
        "status": "mapped", "confidence": "probable",
        "observation": "Records at 0x10000 -> 0x26400 -> 0x80000 -> 0; the "
                       "LOADER record points at 0x10000 and 0x80000.",
        "evidence": "B02,B06",
    },
    {
        "id": "S3", "label": "payload directory (7 declared payloads)",
        "kind": "structure", "status": "mapped", "confidence": "probable",
        "observation": "Header fields declare 3 payloads; sub-entry tables "
                       "declare 4 more with LMA/unpacked-size pairs.",
        "evidence": "B02,B03",
    },
    {
        "id": "S4", "label": "transform / unpack boundary", "kind": "blocked",
        "status": "blocked", "confidence": "confirmed",
        "observation": "9 of 16 sections are encoded with no reproducible "
                       "decoder (PHASE 04); stored and unpacked sizes differ "
                       "for 5 of 7 payloads.",
        "evidence": "B04,B09",
    },
    {
        "id": "S5", "label": "DRAM placement", "kind": "runtime",
        "status": "partial", "confidence": "probable",
        "observation": "Six disjoint windows in a 256 MiB KSEG0-style view "
                       "plus one out-of-map 0x9E000000 window; bulk/pre "
                       "adjacency is exact.",
        "evidence": "B03,B04,B05",
    },
    {
        "id": "S6", "label": "execution transfer / entry point", "kind": "runtime",
        "status": "unresolved", "confidence": "unresolved",
        "observation": "No vector table, no decoded instruction, no entry "
                       "point field corroborated by another structure.",
        "evidence": "B10",
    },
    {
        "id": "S7", "label": "runtime services (scheduler, drivers, UI)",
        "kind": "runtime", "status": "unresolved", "confidence": "unresolved",
        "observation": "No OS identifier, library fingerprint, driver string "
                       "or function boundary survives the census.",
        "evidence": "B01,B11,B12,B13",
    },
    {
        "id": "S8", "label": "firmware update client", "kind": "runtime",
        "status": "partial", "confidence": "unresolved",
        "observation": "Two byte-identical length-prefixed TFTP/Sunmedia "
                       "blocks are data only; their consumer is unresolved.",
        "evidence": "B07,B08",
    },
    {
        "id": "S9", "label": "failure / recovery handling", "kind": "runtime",
        "status": "unresolved", "confidence": "unresolved",
        "observation": "No error strings, recovery path or CRC-failure branch "
                       "is recoverable from the stored bytes.",
        "evidence": "B08,B12",
    },
)

#: Edges of the structural boot graph.  ``kind`` is the strongest thing the
#: evidence supports; unresolved edges are drawn dashed in the DOT/Mermaid
#: renderings so a reader cannot mistake them for observed control flow.
BOOT_EDGES: tuple[dict[str, str], ...] = (
    {"source": "S0", "target": "S1", "kind": "external-convention",
     "confidence": "hypothesis", "label": "ROM reads flash (external)",
     "evidence": "B10"},
    {"source": "S1", "target": "S2", "kind": "convergent",
     "confidence": "probable", "label": "CRC covers the descriptor chain",
     "evidence": "B08,B02"},
    {"source": "S1", "target": "S9", "kind": "unresolved",
     "confidence": "unresolved", "label": "CRC-failure path (hypothetical)",
     "evidence": "B08"},
    {"source": "S2", "target": "S3", "kind": "declared",
     "confidence": "confirmed", "label": "records carry sub-entry tables",
     "evidence": "B02,B03"},
    {"source": "S2", "target": "S5", "kind": "convergent",
     "confidence": "probable", "label": "header LMA / unpacked fields",
     "evidence": "B04"},
    {"source": "S3", "target": "S4", "kind": "declared",
     "confidence": "confirmed", "label": "stored bytes need a transform",
     "evidence": "B04,B09"},
    {"source": "S4", "target": "S5", "kind": "convergent",
     "confidence": "probable", "label": "declared unpacked sizes",
     "evidence": "B04"},
    {"source": "S5", "target": "S6", "kind": "unresolved",
     "confidence": "unresolved", "label": "entry point unknown",
     "evidence": "B10"},
    {"source": "S6", "target": "S7", "kind": "unresolved",
     "confidence": "unresolved", "label": "runtime handoff unknown",
     "evidence": "B01"},
    {"source": "S7", "target": "S8", "kind": "unresolved",
     "confidence": "unresolved", "label": "update consumer unknown",
     "evidence": "B07"},
    {"source": "S8", "target": "S9", "kind": "unresolved",
     "confidence": "unresolved", "label": "failure handling unknown",
     "evidence": "B12"},
)

EVIDENCE: tuple[dict[str, str], ...] = (
    {"id": "B01", "offsets": "whole image / PHASE 05 census",
     "observation": "3,289,531 words, zero exact MIPS/ARM anchors in four "
                    "byte orders; zero confirmed executable regions",
     "reading": "no startup code, call graph, drivers or scheduler can be "
                "located from stored bytes", "confidence": "confirmed (negative)",
     "method": "reports/executable-map.json + tools/build_disassembly census"},
    {"id": "B02", "offsets": "0x10000 / 0x26400 / 0x80000 (+0x20)",
     "observation": "3 linked descriptor records, 82 sub-entry slots, 4 "
                    "non-empty sub-entries, 7 declared payloads in total",
     "reading": "the descriptor chain plus sub-entry tables are the image's "
                "payload directory", "confidence": "probable",
     "method": "find_descriptors + parse_subentries + build_segment_defs"},
    {"id": "B03", "offsets": "16 carved sections",
     "observation": "7 sections are descriptor-declared; 3 are descriptor "
                    "records, 1 LOADER, 1 metadata, 1 trailer and 3 are "
                    "bounded only by constant runs",
     "reading": "every module boundary is either declared, a container "
                "structure, or explicitly run-bounded", "confidence": "probable",
     "method": "segments/manifest.csv cross-checked against the image"},
    {"id": "B04", "offsets": "descriptor header +0x18/+0x1C, sub-entry "
                             "+0x14/+0x18",
     "observation": "7 (load address, unpacked size) pairs; 6 windows fit "
                    "0x80000000-0x8FFFFFFF and are pairwise disjoint",
     "reading": "LMA / unpacked-size fields define the runtime placement "
                "boundary (PHASE 02/03 reading)", "confidence": "probable",
     "method": "load-window arithmetic in tools/map_bootflow"},
    {"id": "B05", "offsets": "0x800034 / 0x808868 (sub-entry LMA fields)",
     "observation": "0x81EBC170 + 0x3EAB290 == 0x85D67400, exactly the "
                    "pre-header load address; the 0x9E000000 window is "
                    "outside the 256 MiB map",
     "reading": "at least two payloads are contiguous in DRAM; the platform "
                "header window has different load semantics",
     "confidence": "probable", "method": "exact 32-bit equality + range test"},
    {"id": "B06", "offsets": "0x54A80 / 0x54AB0 / 0x54AC4",
     "observation": "LOADER record holds aligned LE dwords 0x00010000 and "
                    "0x00080000 (twice), pointing at descriptor records 1 "
                    "and 3",
     "reading": "a plaintext loader parameter record references the "
                "descriptor directory", "confidence": "probable",
     "method": "aligned-dword dictionary scan in tools/map_bootflow"},
    {"id": "B07", "offsets": "0x7F01C / 0xCBA0FC (regions), 0x7F01E / "
                             "0xCBA102 (strings)",
     "observation": "two byte-identical 75-byte NUL-terminated string blocks "
                    "with the same 0x004B length prefix; zero LE dword "
                    "references to any block, prefix or string offset anywhere "
                    "in the image",
     "reading": "the TFTP/Sunmedia template is data with no identified "
                "consumer; it is not evidence of a live service or credential",
     "confidence": "confirmed (presence) / unresolved (use)",
     "method": "find_all + dword reference census + prefix parse"},
    {"id": "B08", "offsets": "0xCBC000 / 0x7F018 / 0xCBA0FC",
     "observation": "trailer CRC-32 verifies over [0x0, 0xCBC000); the "
                    "dwords adjacent to the two length prefixes "
                    "(0xFFFFFFFF, 0xDB1E7B0A) match no CRC-32/Adler-32/"
                    "sum/XOR probe over structurally meaningful ranges",
     "reading": "one verified integrity layer; its role as a boot gate and "
                "the metadata dwords' meaning stay unresolved",
     "confidence": "confirmed (CRC) / unresolved (semantics)",
     "method": "zlib.crc32 + checksum battery"},
    {"id": "B09", "offsets": "9 encoded sections",
     "observation": "PHASE 04: 0 decoded regions, 4 ECB-like + 5 "
                    "undetermined encodings, 5,183 decoder probes and 6,829 "
                    "key candidates all fail",
     "reading": "the stored-bytes -> runtime-bytes boundary cannot be crossed; "
                "it blocks call graphs, decompilation and runtime tests",
     "confidence": "confirmed (negative)",
     "method": "reports/transform-pipeline.json"},
    {"id": "B10", "offsets": "0x0-0x8 / whole image",
     "observation": "eight leading zero bytes, no boot magic, no vector "
                    "table, no entry-point field corroborated by a second "
                    "structure",
     "reading": "power-on flow and execution transfer are unresolved",
     "confidence": "confirmed (negative)", "method": "byte census + xref scan"},
    {"id": "B11", "offsets": "0xCBA020-0xCBA064",
     "observation": "15 nonzero aligned parameter dwords out of 17 slots, including "
                    "0x00E00000, 0x60000000 and 0xB0000268",
     "reading": "MMIO-like values exist in header parameters, but no decoded "
                "code references them and no datasheet identifies a register",
     "confidence": "unresolved", "method": "aligned-dword inventory"},
    {"id": "B12", "offsets": "whole image",
     "observation": "PHASE 02 string census: no OS identifier, toolchain "
                    "banner, filesystem path or shell string above the "
                    "random-chance ceiling",
     "reading": "OS/RTOS boundary, library attribution and failure messages "
                "are unevidenced", "confidence": "confirmed (negative)",
     "method": "reports/platform-evidence.json (E13)"},
    {"id": "B13", "offsets": "whole image",
     "observation": "PHASE 03 pointer census: high-entropy payloads contain "
                    "only chance-level pointer values; no address list or "
                    "jump table is visible in stored bytes",
     "reading": "global state, function-pointer tables and inter-module call "
                "interfaces cannot be recovered before decoding",
     "confidence": "confirmed (negative)",
     "method": "reports/signature-scan.md §8"},
)

# --------------------------------------------------------------------------- #
# Small deterministic helpers
# --------------------------------------------------------------------------- #


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ratio4(numerator: int, denominator: int) -> str:
    """Fixed-point 4-decimal ratio computed with integers (host-independent)."""
    if not denominator:
        return "0.0000"
    scaled = (numerator * 10000) // denominator
    return f"{scaled // 10000}.{scaled % 10000:04d}"


def _addr(value: int) -> str:
    return f"0x{value:08X}"


def _foff(value: int) -> str:
    """File offset in the report style (``0x0010400``, minimum 7 digits)."""
    return hexs(value)


def _range(start: int, end: int) -> str:
    return f"[{_addr(start)}, {_addr(end)})"


def _pct(part: int, whole: int) -> str:
    if not whole:
        return "0.00%"
    scaled = part * 10000 // whole
    return f"{scaled // 100}.{scaled % 100:02d}%"


def _confidence(value: object) -> bool:
    return value in CONFIDENCE_LEVELS


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #


@dataclass
class BootFlowAnalysis:
    """Everything PHASE 06 derives from the image and the committed products."""

    data: bytes
    path: str
    sha256: str
    size: int = 0
    records: list[DescriptorRecord] = field(default_factory=list)
    subentries: dict[int, list[SubEntry]] = field(default_factory=dict)
    subentry_terminators: dict[int, tuple[int, int]] = field(default_factory=dict)
    defs: list[object] = field(default_factory=list)
    verdicts: dict[str, object] = field(default_factory=dict)
    phase04_rows: dict[str, dict[str, object]] = field(default_factory=dict)
    phase05_regions: dict[str, dict[str, object]] = field(default_factory=dict)
    phase05_summary: dict[str, object] = field(default_factory=dict)
    modules: list[dict[str, object]] = field(default_factory=list)
    windows: list[dict[str, object]] = field(default_factory=list)
    gaps: list[dict[str, object]] = field(default_factory=list)
    xrefs: list[dict[str, object]] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)
    stages: list[dict[str, object]] = field(default_factory=list)
    edges: list[dict[str, object]] = field(default_factory=list)
    categories: list[dict[str, object]] = field(default_factory=list)
    coverage: list[dict[str, object]] = field(default_factory=list)
    runtime: dict[str, object] = field(default_factory=dict)
    call_graph: dict[str, object] = field(default_factory=dict)
    _check_rows: list[dict[str, object]] = field(default_factory=list)

    # -- loading / parsing -------------------------------------------------- #

    def _load_committed_products(self) -> None:
        self.verdicts = dict(load_phase04_verdicts(PHASE04_JSON))  # type: ignore[arg-type]
        payload4 = json.loads(PHASE04_JSON.read_text(encoding="utf-8"))
        self.phase04_rows = {
            str(row["segment"]): row for row in payload4.get("pipeline", [])
        }
        if not PHASE05_JSON.is_file():
            raise FileNotFoundError(
                f"PHASE 05 product missing: {PHASE05_JSON}. Run `make project05` "
                "before `tools/map_bootflow scan`."
            )
        payload5 = json.loads(PHASE05_JSON.read_text(encoding="utf-8"))
        self.phase05_regions = {
            str(row["region"]): row for row in payload5.get("regions", [])
        }
        self.phase05_summary = dict(payload5.get("summary", {}))

    def _parse_container(self) -> None:
        self.records = find_descriptors(self.data)
        for record in self.records:
            entries, terminator, ff_start = parse_subentries(
                self.data, record.offset, record.data_offset - record.offset
            )
            self.subentries[record.offset] = entries
            self.subentry_terminators[record.offset] = (terminator, ff_start)
        self.defs = list(build_segment_defs(
            self.data, self.records, self.subentries
        ))

    # -- module map --------------------------------------------------------- #

    def _declarations(self) -> dict[int, dict[str, object]]:
        """Map every declared payload's file offset to its declaring fields."""
        out: dict[int, dict[str, object]] = {}
        for index, record in enumerate(self.records, start=1):
            out[record.data_offset] = {
                "source": f"header@{hexs(record.offset)}",
                "entry_type": None,
                "entry_offset": hexs(record.offset),
                "digest_field": f"header@{hexs(record.offset)}+0x00",
                "digest_value": _addr(record.magic),
                "declared_by": "descriptor header",
            }
            for entry in self.subentries[record.offset]:
                if not entry.is_nonempty:
                    continue
                out[entry.file_off] = {
                    "source": f"sub{entry.index}@{hexs(entry.entry_offset)}",
                    "entry_type": f"0x{entry.entry_type:08X}",
                    "entry_offset": hexs(entry.entry_offset),
                    "digest_field": f"sub{entry.index}@{hexs(entry.entry_offset)}+0x08",
                    "digest_value": f"0x{entry.checksum:08X}",
                    "declared_by": "descriptor sub-entry",
                }
        return out

    def _build_modules(self) -> None:
        declarations = self._declarations()
        rows: list[dict[str, object]] = []
        for seg in self.defs:
            name = str(seg.name)  # type: ignore[attr-defined]
            offset = int(seg.offset)  # type: ignore[attr-defined]
            length = int(seg.length)  # type: ignore[attr-defined]
            decl = declarations.get(offset)
            verdict = self.verdicts.get(name)
            if verdict is None:
                raise ValueError(f"PHASE 04 verdict missing for carved region {name!r}")
            region = self.phase05_regions.get(name)
            if region is None:
                raise ValueError(f"PHASE 05 region missing for carved region {name!r}")
            if name.startswith("descriptor-record@"):
                role, role_conf = ("container payload directory", "probable")
            else:
                role, role_conf = ROLE_TEXT.get(
                    name, ("declared payload with unresolved function", "unresolved")
                )
            load_addr = seg.load_addr  # type: ignore[attr-defined]
            unpacked = seg.unpacked  # type: ignore[attr-defined]
            in_map = bool(
                load_addr is not None and unpacked is not None
                and 0x80000000 <= load_addr < 0x90000000
                and load_addr + unpacked <= 0x90000000
            )
            rows.append({
                "name": name,
                "offset": hexs(offset),
                "offset_dec": offset,
                "length": hexs(length),
                "length_dec": length,
                "end": hexs(offset + length),
                "kind": str(seg.kind),  # type: ignore[attr-defined]
                "parent": str(seg.parent),  # type: ignore[attr-defined]
                "declared": decl is not None,
                "declared_by": str(decl["declared_by"]) if decl else "not declared",
                "declaration_source": str(decl["source"]) if decl else "",
                "entry_type": decl["entry_type"] if decl else None,
                "digest_field": str(decl["digest_field"]) if decl else None,
                "digest_value": str(decl["digest_value"]) if decl else None,
                "digest_status": "unverified (algorithm unresolved)" if decl else None,
                "role": role,
                "role_confidence": role_conf,
                "load_addr": _addr(load_addr) if load_addr is not None else None,
                "unpacked": hexs(unpacked) if unpacked is not None else None,
                "runtime_window": _range(load_addr, load_addr + unpacked)
                if load_addr is not None and unpacked is not None else None,
                "physical_alias_if_kseg0": _addr(load_addr & 0x1FFFFFFF)
                if load_addr is not None else None,
                "in_256mb_dram_view": in_map,
                "unpacked_over_stored": _ratio4(unpacked, length)
                if unpacked is not None else None,
                "transform_verdict": str(verdict.verdict),  # type: ignore[attr-defined]
                "transform_confidence": str(verdict.confidence),  # type: ignore[attr-defined]
                "decode_status": str(verdict.decode_status),  # type: ignore[attr-defined]
                "blocker": str(verdict.blocker),  # type: ignore[attr-defined]
                "requirement": str(verdict.requirement),  # type: ignore[attr-defined]
                "executable": bool(region.get("executable", False)),
                "code_status": (
                    "blocked (encoded -- no code claim)"
                    if str(verdict.decode_status) == "blocked"  # type: ignore[attr-defined]
                    else "data / plaintext structure (not code)"
                ),
                "permissions": str(region.get("permissions", "")),
                "address_source": str(region.get("address_source", "")),
                "evidence": ["B02", "B03", "B09", f"PHASE04:{name}", f"PHASE05:{name}"],
            })
        self.modules = rows

    # -- runtime windows ---------------------------------------------------- #

    def _build_windows(self) -> None:
        rows: list[dict[str, object]] = []
        for module in self.modules:
            if module["load_addr"] is None or module["unpacked"] is None:
                continue
            start = int(str(module["load_addr"]), 16)
            size = int(str(module["unpacked"]), 16)
            end = start + size
            rows.append({
                "module": module["name"],
                "declared_by": module["declaration_source"],
                "entry_type": module["entry_type"],
                "load_address": _addr(start),
                "unpacked_size": hexs(size),
                "window": _range(start, end),
                "physical_alias_if_kseg0": _addr(start & 0x1FFFFFFF),
                "in_256mb_dram_view": 0x80000000 <= start and end <= 0x90000000,
                "stored_length": module["length"],
                "unpacked_over_stored": module["unpacked_over_stored"],
                "transform_verdict": module["transform_verdict"],
                "decode_status": module["decode_status"],
                "confidence": "probable",
            })
        rows.sort(key=lambda row: (int(str(row["load_address"]), 16), str(row["module"])))
        self.windows = rows
        dram = [row for row in rows if row["in_256mb_dram_view"]]
        gaps: list[dict[str, object]] = []
        for left, right in zip(dram, dram[1:]):
            left_end = int(str(left["window"]).split(", ")[1].rstrip(")"), 16)
            right_start = int(str(right["load_address"]), 16)
            gaps.append({
                "after": left["module"],
                "before": right["module"],
                "range": _range(left_end, right_start),
                "length": hexs(max(0, right_start - left_end)),
                "adjacent": right_start == left_end,
                "confidence": "probable",
            })
        self.gaps = gaps

    # -- cross-references --------------------------------------------------- #

    def _value_targets(self) -> dict[int, str]:
        """Values an aligned plaintext dword could legitimately point at."""
        targets: dict[int, list[str]] = {}

        def add(value: int, label: str) -> None:
            if value:
                targets.setdefault(value, [])
                if label not in targets[value]:
                    targets[value].append(label)

        for module in self.modules:
            add(int(module["offset_dec"]), f"module:{module['name']}")
            add(int(module["length_dec"]), f"size:{module['name']}")
        for record in self.records:
            if record.next_record:
                add(record.next_record, "next-descriptor-record")
            add(record.field18, "runtime-window-start (header field 0x18)")
            add(record.field1c, "unpacked-size (header field 0x1C)")
        for entries in self.subentries.values():
            for entry in entries:
                if not entry.is_nonempty:
                    continue
                add(entry.file_off, "sub-entry payload offset")
                add(entry.file_len, "sub-entry stored length")
                add(entry.load_addr, "sub-entry runtime-window-start")
                add(entry.unpacked, "sub-entry unpacked size")
        add(0x80000, "region-base:0x80000")
        add(0x00C3A000, "region-length:[0x80000,0xCBA000)")
        add(SPHE_HEADER_OFFSET, "module:sphe-header-area")
        add(TRAILER_OFFSET, "module:container-trailer")
        add(0x0CBC010, "image-size")
        return {value: "; ".join(sorted(labels)) for value, labels in targets.items()}

    def _build_xrefs(self) -> None:
        rows: list[dict[str, object]] = []
        parsed_offsets: set[int] = set()

        def add(
            source: str, field_offset: int, field: str, encoding: str,
            value: str, target: str, target_offset: str, relation: str,
            confidence: str, evidence: str, note: str = "",
        ) -> None:
            rows.append({
                "source": source,
                "field_offset": _foff(field_offset),
                "field_offset_dec": field_offset,
                "field": field,
                "encoding": encoding,
                "value": value,
                "target": target,
                "target_offset": target_offset,
                "relation": relation,
                "confidence": confidence,
                "evidence": evidence,
                "note": note,
            })

        for index, record in enumerate(self.records, start=1):
            source = f"descriptor-record-{index}"
            base = record.offset
            add(source, base + 0x00, "+0x00 digest", "u32-le",
                _addr(record.magic), f"module:payload-{index}",
                hexs(record.data_offset), "per-payload-digest (unverified)",
                "unresolved", "B02,B08",
                "algorithm unresolved; PHASE 04 tested 496 checksum trials")
            add(source, base + 0x0C, "+0x0C next_record", "u32-le",
                _addr(record.next_record),
                "descriptor-chain-terminator" if not record.next_record
                else f"module:descriptor-record@{hexs(record.next_record)}",
                hexs(record.next_record), "next-record",
                "probable", "B02")
            parsed_offsets.add(base + 0x0C)
            for delta, label, relation, target, target_offset, confidence in (
                (0x10, "+0x10 payload offset", "declares-payload-offset",
                 f"module:payload-{index}", hexs(record.data_offset), "probable"),
                (0x14, "+0x14 stored length", "declares-stored-length",
                 f"module:payload-{index}", hexs(record.data_offset), "probable"),
                (0x18, "+0x18 LMA (probable)", "declares-runtime-window-start",
                 f"runtime:{_addr(record.field18)}", _addr(record.field18), "probable"),
                (0x1C, "+0x1C unpacked size (probable)", "declares-unpacked-size",
                 f"runtime:{_addr(record.field18)}", hexs(record.field1c), "probable"),
            ):
                add(source, base + delta, label, "u32-le",
                    _addr(_u32(self.data, base + delta)), target, target_offset,
                    relation, confidence, "B02,B04")
                parsed_offsets.add(base + delta)

            for entry in self.subentries[record.offset]:
                if not entry.is_nonempty:
                    continue
                slot = f"sub{entry.index}@{hexs(entry.entry_offset)}"
                module_name = next(
                    (str(m["name"]) for m in self.modules
                     if int(m["offset_dec"]) == entry.file_off),
                    f"payload@{hexs(entry.file_off)}",
                )
                add(slot, entry.entry_offset + 0x00, "+0x00 entry type", "u32-le",
                    f"0x{entry.entry_type:08X}", f"module:{module_name}",
                    hexs(entry.file_off), "declares-entry-type",
                    "unresolved", "B02", "type semantics are not corroborated")
                add(slot, entry.entry_offset + 0x08, "+0x08 digest", "u32-le",
                    f"0x{entry.checksum:08X}", f"module:{module_name}",
                    hexs(entry.file_off), "per-payload-digest (unverified)",
                    "unresolved", "B08", "algorithm unresolved")
                for delta, label, relation, value, target_offset, confidence in (
                    (0x0C, "+0x0C file_off", "declares-payload-offset",
                     _addr(entry.file_off), hexs(entry.file_off), "probable"),
                    (0x10, "+0x10 file_len", "declares-stored-length",
                     hexs(entry.file_len), hexs(entry.file_off), "probable"),
                    (0x14, "+0x14 LMA (probable)", "declares-runtime-window-start",
                     _addr(entry.load_addr), _addr(entry.load_addr), "probable"),
                    (0x18, "+0x18 unpacked (probable)", "declares-unpacked-size",
                     hexs(entry.unpacked), _addr(entry.load_addr), "probable"),
                ):
                    add(slot, entry.entry_offset + delta, label, "u32-le", value,
                        f"module:{module_name}" if delta in (0x0C, 0x10)
                        else f"runtime:{_addr(entry.load_addr)}",
                        target_offset, relation, confidence, "B02,B04")
                    parsed_offsets.add(entry.entry_offset + delta)

        # Dictionary scan over the plaintext structures: any *additional*
        # aligned dword that equals a declared offset/size/address.
        windows: list[tuple[str, int, int]] = [
            (f"descriptor-record@{hexs(r.offset)}", r.offset,
             r.data_offset - r.offset) for r in self.records
        ]
        windows.extend([
            ("loader-record", LOADER_OFFSET, LOADER_LENGTH),
            ("sphe15-header", SPHE_HEADER_OFFSET, SPHE_HEADER_SCAN_LENGTH),
            ("metadata-block-1-prefix", METADATA_BLOCK_OFFSETS[0] - 20, 20),
            ("metadata-block-2-prefix", METADATA_BLOCK_OFFSETS[1] - 20, 20),
            ("container-trailer", TRAILER_OFFSET, TRAILER_LENGTH),
        ])
        targets = self._value_targets()
        for name, start, length in windows:
            for cursor in range(start, start + length - 3, 4):
                if cursor in parsed_offsets:
                    continue
                value = _u32(self.data, cursor)
                if value and value in targets:
                    relation = (
                        "geometric-region-length"
                        if value == 0x00C3A000 else "pointer-to-known-value"
                    )
                    add(name, cursor, f"+0x{cursor - start:02X}", "u32-le",
                        _addr(value), targets[value],
                        _addr(value) if value >= 0x10000 else hexs(value),
                        relation,
                        "probable" if value == 0x00C3A000 else "probable",
                        "B06" if name == "loader-record" else "B04,B08",
                        "aligned dword in a plaintext structure" if name != "sphe15-header"
                        else "0x80000 + 0xC3A000 == 0xCBA000; no field corroborates "
                             "the length semantics")

        # Structural relations that are not dword fields.
        add("metadata-block-1", METADATA_BLOCK_OFFSETS[0], "75-byte string block",
            "byte-run", "0x004B-prefixed", "metadata-block-2",
            hexs(METADATA_BLOCK_OFFSETS[1]), "duplicate-metadata-block",
            "confirmed", "B07",
            "strings byte-identical; copy 2 has an extra leading context "
            "dword and the two context dwords differ")
        add("loader-record", BUILD_STAMP_OFFSETS[1], "12-byte build stamp",
            "byte-run", self.data[BUILD_STAMP_OFFSETS[1]:BUILD_STAMP_OFFSETS[1] + 12].hex(),
            "sphe15-header", hexs(BUILD_STAMP_OFFSETS[0]),
            "duplicate-build-stamp", "confirmed", "B06",
            "same build stamp in both plaintext structures")
        add("loader-record", SHARED_FRAGMENT_OFFSETS[1], "4-byte parameter fragment",
            "byte-run", "ff04ff05", "sphe15-header",
            hexs(SHARED_FRAGMENT_OFFSETS[0]), "duplicate-parameter-fragment",
            "confirmed", "B06", "fragment occurs exactly twice in the image")
        add("container-trailer", TRAILER_OFFSET + 8, "'!BCV' + CRC-32",
            "crc32-be", _addr(int.from_bytes(self.data[-4:], "big")),
            "whole leading image", _range(0, self.size - TRAILER_LENGTH),
            "crc32-covers", "confirmed", "B08",
            "verified arithmetically over every preceding byte")
        bulk = next((w for w in self.windows if w["module"] == "bulk-tail"), None)
        pre = next((w for w in self.windows if w["module"] == "pre-header"), None)
        if bulk and pre:
            bulk_end = int(str(bulk["window"]).split(", ")[1].rstrip(")"), 16)
            pre_start = int(str(pre["load_address"]), 16)
            bulk_offset = int(next(
                m["offset_dec"] for m in self.modules if m["name"] == "bulk-tail"
            ))
            bulk_entry = next(
                (entry for entries in self.subentries.values() for entry in entries
                 if entry.is_nonempty and entry.file_off == bulk_offset),
                None,
            )
            if bulk_end == pre_start and bulk_entry is not None:
                add("bulk-tail", bulk_entry.entry_offset + 0x14,
                    f"sub{bulk_entry.index} LMA + unpacked",
                    "u32-le arithmetic", _addr(bulk_end), "pre-header",
                    _addr(pre_start), "runtime-window-adjacency",
                    "probable", "B05",
                    "two independently stored fields agree to the byte")

        rows.sort(key=lambda row: (
            int(row["field_offset_dec"]), str(row["relation"]), str(row["source"])
        ))
        for index, row in enumerate(rows, start=1):
            row["id"] = f"X{index:02d}"
            del row["field_offset_dec"]
        self.xrefs = rows

    # -- upgrade metadata --------------------------------------------------- #

    def _checksum_probes(self, value: int) -> list[dict[str, object]]:
        """Test a metadata context dword against cheap checksum families."""
        ranges = (
            ("[0x0,0x7F01C)", 0, METADATA_BLOCK_OFFSETS[0]),
            ("[0x0,0xCBA0FC)", 0, METADATA_BLOCK_OFFSETS[1]),
            ("[0x80000,0xCBA0FC)", 0x80000, METADATA_BLOCK_OFFSETS[1]),
            ("[0x0,0xCBA000)", 0, SPHE_HEADER_OFFSET),
            ("[0x0,0x80000)", 0, 0x80000),
            ("[0x0,0x10000)", 0, 0x10000),
        )
        out: list[dict[str, object]] = []
        for label, start, end in ranges:
            chunk = self.data[start:end]
            candidates = {
                "crc32": zlib.crc32(chunk) & 0xFFFFFFFF,
                "adler32": zlib.adler32(chunk) & 0xFFFFFFFF,
                "sum8": sum(chunk) & 0xFFFFFFFF,
                "xor8": _xor8(chunk),
            }
            for algorithm, computed in candidates.items():
                out.append({
                    "range": label, "algorithm": algorithm,
                    "computed": _addr(computed),
                    "matches": computed == value,
                })
        return out

    def _build_metadata(self) -> None:
        copies: list[dict[str, object]] = []
        occurrences = find_all(self.data, UPGRADE_URL)
        for index, string_offset in enumerate(occurrences, start=1):
            prefix_offset = string_offset - 2
            prefix = _u16(self.data, prefix_offset)
            block = self.data[string_offset:string_offset + prefix]
            strings = [
                item.decode("ascii", "replace")
                for item in block.split(b"\x00") if item
            ]
            context = _u32(self.data, prefix_offset - 4)
            copies.append({
                "copy": index,
                "prefix_offset": hexs(prefix_offset),
                "string_offset": hexs(string_offset),
                "length_prefix": f"0x{prefix:04X}",
                "block_length": len(block),
                "block_sha256": _sha256(block),
                "context_dword_offset": hexs(prefix_offset - 4),
                "context_dword": _addr(context),
                "strings": strings,
            })
        ref_counts: dict[str, object] = {}
        census_values = (
            ("metadata-block-1-region", METADATA_BLOCK_OFFSETS[0]),
            ("metadata-block-1-prefix", METADATA_PREFIX_OFFSETS[0]),
            ("metadata-block-1-strings", METADATA_PREFIX_OFFSETS[0] + 2),
            ("metadata-block-2-region", METADATA_BLOCK_OFFSETS[1]),
            ("metadata-block-2-prefix", METADATA_PREFIX_OFFSETS[1]),
            ("metadata-block-2-strings", METADATA_PREFIX_OFFSETS[1] + 2),
            ("metadata-block-1-context-dword", METADATA_CONTEXT_OFFSETS[0]),
            ("metadata-block-2-context-dword", METADATA_CONTEXT_OFFSETS[1]),
        )
        for value_name, value in census_values:
            ref_counts[value_name] = {
                "value_le_dword": _addr(value),
                "occurrences_in_image": len(find_all(self.data, value.to_bytes(4, "little"))),
                "chance_expectation_per_value": _ratio4(self.size, 2 ** 32),
            }
        context_values = [int(str(copy["context_dword"]), 16) for copy in copies]
        probes = [self._checksum_probes(value) for value in context_values]
        identical = len(copies) == 2 and copies[0]["block_sha256"] == copies[1]["block_sha256"]
        self.metadata = {
            "copies": copies,
            "blocks_byte_identical": identical,
            "length_prefixes_equal": len({copy["length_prefix"] for copy in copies}) == 1,
            "context_dwords_differ": len(set(context_values)) == len(context_values),
            "dword_reference_census": ref_counts,
            "context_dword_checksum_probes": [
                {"copy": index + 1, "stored": _addr(value),
                 "matches": sum(1 for row in probe if row["matches"]),
                 "trials": len(probe)}
                for index, (value, probe) in enumerate(zip(context_values, probes))
            ],
            "possible_roles": [
                {"role": "boot parameter", "status": "unresolved"},
                {"role": "download credentials / endpoint", "status": "unresolved"},
                {"role": "diagnostics / development template", "status": "unresolved"},
                {"role": "unused data", "status": "unresolved"},
            ],
            "verdict": (
                "Two identical length-prefixed data blocks are present, with no "
                "little-endian dword reference to any recorded block, prefix, "
                "string or context-dword offset anywhere in the image and no "
                "decoded code that could consume them. PLAN.md's four candidate "
                "roles therefore all stay unresolved; the strings are not "
                "evidence of a reachable host, live credentials, or an active "
                "update client."
            ),
            "confidence": "confirmed (presence) / unresolved (use)",
            "evidence": "B07,B08,B09",
        }

    # -- stages, categories, coverage, runtime, call graph ------------------ #

    def _build_stages(self) -> None:
        self.stages = [dict(stage) for stage in BOOT_STAGES]
        self.edges = [dict(edge) for edge in BOOT_EDGES]

    def _build_categories(self) -> None:
        rows: list[dict[str, object]] = []
        for category in RECEIVER_CATEGORIES:
            data_only = category in ("networking", "firmware update / recovery")
            rows.append({
                "category": category,
                "status": "data-only" if data_only else "unresolved",
                "code_evidence": "none (0 confirmed executable regions)",
                "string_evidence": (
                    "TFTP/Sunmedia template strings, 2 copies, no consumer"
                    if data_only else "none above the random-chance ceiling"
                ),
                "module_assignment": "unresolved",
                "confidence": "unresolved",
                "blocker": "no decoded code, no strings, no symbol table",
                "requirement": "recover the PHASE 04 transform (packer/key or "
                               "matching sample), then re-run PHASE 05/06",
                "evidence": "B01,B07,B12,B13" if data_only else "B01,B12,B13",
            })
        self.categories = rows

    def _build_coverage(self) -> None:
        rows: list[dict[str, object]] = []
        for task_id, task, status, confidence, evidence, observation in TASKS:
            blocked = status in ("blocked", "unresolved") or (
                status == "partial" and confidence == "unresolved"
            )
            rows.append({
                "task_id": task_id,
                "task": task,
                "status": status,
                "confidence": confidence,
                "observation": observation,
                "evidence": evidence,
                "blocker": (
                    "stored payloads are encoded; PHASE 04 found no decoder or key"
                    if task_id in ("T01", "T02", "T04", "T05", "T06", "T09",
                                   "T11", "T13", "T15", "T16")
                    else "consumer / semantics not corroborated by a second structure"
                    if blocked else ""
                ),
                "requirement": (
                    "recover the vendor unpacker or key (or an exact-hardware "
                    "differential sample), decode at least one payload, then "
                    "rebuild the call graph from the decoded instruction stream"
                    if task_id in ("T01", "T02", "T04", "T05", "T06", "T09",
                                   "T11", "T13", "T15", "T16")
                    else "an independent corroborating field, a matching "
                         "firmware revision, or a passive boot log"
                    if blocked else ""
                ),
            })
        self.coverage = rows

    def _build_runtime(self) -> None:
        dram = [w for w in self.windows if w["in_256mb_dram_view"]]
        anomaly = [w for w in self.windows if not w["in_256mb_dram_view"]]
        params: list[dict[str, object]] = []
        for offset in range(SPHE_HEADER_OFFSET + 0x20, SPHE_HEADER_OFFSET + 0x64, 4):
            value = _u32(self.data, offset)
            if not value:
                continue
            note = ""
            if 0xA0000000 <= value <= 0xBFFFFFFF:
                note = "KSEG1-like uncached address (MIPS); no code reference"
            elif value in (0x00E00000, 0x60000000):
                note = "MMIO-like high-half value; no code reference"
            params.append({
                "offset": hexs(offset), "value_le": _addr(value), "note": note,
            })
        declared_bytes = sum(
            int(str(w["unpacked_size"]), 16) for w in dram
        )
        self.runtime = {
            "address_spaces": [
                {"name": "file-offset space", "range": _range(0, self.size),
                 "meaning": "flash/upgrade image as supplied",
                 "confidence": "confirmed"},
                {"name": "runtime DRAM view", "range": "[0x80000000, 0x90000000)",
                 "meaning": "256 MiB KSEG0-style cached view implied by the "
                            "descriptor LMAs and the retail DDR3 spec",
                 "confidence": "probable"},
                {"name": "physical alias rule", "range": "addr & 0x1FFFFFFF",
                 "meaning": "conventional MIPS KSEG0 translation; not "
                            "independently verified for this SoC",
                 "confidence": "hypothesis"},
                {"name": "synthetic navigation window", "range": "0xE0000000 + file offset",
                 "meaning": "PHASE 05 address for sections without an LMA; "
                            "a navigation aid, not a runtime claim",
                 "confidence": "hypothesis"},
                {"name": "out-of-map SPHE window", "range": "[0x9E000000, 0x9E002000)",
                 "meaning": "flash-resident platform header; its LMA field "
                            "has different (unresolved) semantics",
                 "confidence": "hypothesis"},
            ],
            "declared_windows": self.windows,
            "dram_windows": dram,
            "dram_window_gaps": self.gaps,
            "out_of_map_windows": anomaly,
            "declared_unpacked_bytes_in_dram": declared_bytes,
            "declared_unpacked_bytes_in_dram_hex": hexs(declared_bytes),
            "dram_view_bytes": 0x10000000,
            "dram_window_share": _pct(declared_bytes, 0x10000000),
            "boundaries": {
                "decode_boundary": {
                    "status": "blocked", "confidence": "confirmed",
                    "observation": "9 of 16 sections encoded; 0 decoded; stored "
                                   "and unpacked sizes differ for 5 of 7 payloads",
                    "requirement": "vendor unpacker / key / differential sample",
                    "evidence": "B04,B09",
                },
                "execution_boundary": {
                    "status": "unresolved", "confidence": "unresolved",
                    "observation": "no entry point, no vector table, no decoded "
                                   "instruction, no branch target",
                    "requirement": "decoded payload containing startup code",
                    "evidence": "B01,B10",
                },
                "os_boundary": {
                    "status": "unresolved", "confidence": "unresolved",
                    "observation": "no OS/RTOS identifier, banner, syscall "
                                   "pattern or library fingerprint",
                    "requirement": "decoded runtime strings/code or a trusted "
                                   "matching boot log",
                    "evidence": "B12",
                },
                "hardware_boundary": {
                    "status": "unresolved", "confidence": "unresolved",
                    "observation": "unexplained parameter dwords in the SPHE15 "
                                   "header; no code reference or datasheet",
                    "requirement": "SoC datasheet and decoded driver code",
                    "evidence": "B11,B13",
                },
            },
            "vectors": {
                "reset_vector": "unresolved (not present in the image)",
                "exception_vector_table": "unresolved (not identified)",
                "interrupt_handlers": "unresolved (not identified)",
            },
            "global_state": "unresolved (no decoded data section)",
            "function_pointer_tables": "unresolved (no decoded address list)",
            "header_parameter_words": params,
            "inter_module_interfaces": [
                {"name": "descriptor chain", "kind": "next-record pointers",
                 "confidence": "probable", "evidence": "B02"},
                {"name": "descriptor header/sub-entry fields",
                 "kind": "stored offset + length + LMA + unpacked size",
                 "confidence": "probable", "evidence": "B02,B04"},
                {"name": "LOADER record", "kind": "pointers to descriptor records",
                 "confidence": "probable", "evidence": "B06"},
                {"name": "duplicate metadata / build stamp / parameter fragment",
                 "kind": "shared plaintext configuration schema",
                 "confidence": "confirmed", "evidence": "B06,B07"},
                {"name": "container trailer", "kind": "verified CRC-32 coverage",
                 "confidence": "confirmed", "evidence": "B08"},
                {"name": "bulk -> pre-header adjacency",
                 "kind": "exact runtime-window adjacency",
                 "confidence": "probable", "evidence": "B05"},
            ],
        }

    def _build_call_graph(self) -> None:
        self.call_graph = {
            "schema": "thdpl/call-graph/v1",
            "phase": PHASE,
            "artifact": {"path": self.path, "sha256": self.sha256},
            "status": "blocked",
            "function_nodes": [],
            "call_edges": [],
            "data_reference_edges": [],
            "unresolved_control_flow_edges": [],
            "coverage": {
                "confirmed_executable_regions": int(
                    self.phase05_summary.get("executable_regions", 0)
                ),
                "decoded_instructions": 0,
                "functions": 0,
                "call_edges": 0,
                "manually_reviewed_functions": 0,
            },
            "blockers": [
                "PHASE 04: 0 of 16 sections decoded (4 ECB-like, 5 "
                "undetermined encodings, no key or unpacker)",
                "PHASE 05: 0 executable regions, 0 exact instruction anchors "
                "in 3,289,531 words across four byte orders",
                "no OS/library/symbol information to supply indirect edges",
            ],
            "requirement": (
                "recover one payload's transform (vendor unpacker, key, or an "
                "exact-hardware differential sample), rebuild the PHASE 05 "
                "disassembly project, then derive functions and call edges "
                "from decoded branch/jal targets"
            ),
            "structural_graph": "analysis/boot-graph.json",
            "xref_export": "analysis/xrefs.json",
            "note": (
                "An empty call graph is the correct export for this image. "
                "Structural container edges are deliberately kept in a "
                "separate graph so they can never be read as function calls."
            ),
        }

    # -- checks ------------------------------------------------------------- #

    def _check(self, name: str, expected: object, observed: object,
               passed: bool, note: str = "") -> None:
        row: dict[str, object] = {
            "check": name, "expected": expected, "observed": observed,
            "passed": bool(passed),
        }
        if note:
            row["note"] = note
        self._check_rows.append(row)

    def _build_checks(self) -> None:
        self._check_rows = []
        add = self._check

        add("artifact-size", 13352976, self.size, self.size == 13352976)
        add("descriptor-chain-intact", "3 linked records",
            [hexs(r.offset) for r in self.records],
            len(self.records) == 3
            and all(
                self.records[i].next_record == self.records[i + 1].offset
                for i in range(len(self.records) - 1)
            )
            and self.records[-1].next_record == 0)
        declared = [m for m in self.modules if m["declared"]]
        sub_declared = [m for m in declared if m["declared_by"] == "descriptor sub-entry"]
        add("seven-declared-payloads", "7 (3 header + 4 sub-entry)",
            f"{len(declared)} ({len(declared) - len(sub_declared)} header + "
            f"{len(sub_declared)} sub-entry)",
            len(declared) == 7 and len(sub_declared) == 4)
        add("sixteen-sections-accounted-for", 16, len(self.modules),
            len(self.modules) == 16
            and sum(1 for m in self.modules if m["declared"]) == 7
            and sum(1 for m in self.modules if not m["declared"]) == 9)
        section_starts = {int(m["offset_dec"]) for m in self.modules}

        def payload_bounded(module: dict[str, object]) -> bool:
            start = int(module["offset_dec"])
            end = start + int(module["length_dec"])
            if start % 0x400 or end > self.size:
                return False
            # PHASE 03 geometry: a declared payload ends either in 0x00/0xFF
            # padding or exactly where the next carved section starts.
            return end in section_starts or (
                end < self.size and self.data[end] in (0x00, 0xFF)
            )

        add("declared-payloads-infile-aligned-padded",
            "all in file, 1 KiB aligned, pad or next section at the end",
            sum(1 for m in declared if payload_bounded(m)),
            all(payload_bounded(m) for m in declared))
        add("every-section-has-phase04-verdict", 16,
            sum(1 for m in self.modules if m["transform_verdict"]),
            all(m["transform_verdict"] for m in self.modules)
            and set(self.verdicts) == {str(m["name"]) for m in self.modules})
        add("phase04-digests-trace-to-this-image",
            "16 committed input_sha256 values equal image slices",
            sum(1 for m in self.modules
                if self.phase04_rows.get(str(m["name"]), {}).get("input_sha256")
                == _sha256(self.data[int(m["offset_dec"]):
                                    int(m["offset_dec"]) + int(m["length_dec"])])),
            all(self.phase04_rows.get(str(m["name"]), {}).get("input_sha256")
                == _sha256(self.data[int(m["offset_dec"]):
                                    int(m["offset_dec"]) + int(m["length_dec"])])
                for m in self.modules),
            "proves the verdicts the scan consumes describe this exact image")
        add("every-section-has-phase05-code-verdict", 16,
            len(self.phase05_regions),
            len(self.phase05_regions) == 16
            and set(self.phase05_regions) == {str(m["name"]) for m in self.modules})
        add("no-executable-region-or-function",
            "0 executable regions, 0 functions, 0 call edges",
            f"{sum(1 for m in self.modules if m['executable'])} executable, "
            f"{len(self.call_graph['function_nodes'])} functions, "
            f"{len(self.call_graph['call_edges'])} edges",
            not any(m["executable"] for m in self.modules)
            and not self.call_graph["function_nodes"]
            and not self.call_graph["call_edges"]
            and self.call_graph["status"] == "blocked")
        add("sections-disjoint", "16 non-overlapping sections",
            sum(1 for a, b in zip(self.modules, self.modules[1:])
                if int(a["offset_dec"]) + int(a["length_dec"])
                <= int(b["offset_dec"])),
            all(int(a["offset_dec"]) + int(a["length_dec"]) <= int(b["offset_dec"])
                for a, b in zip(self.modules, self.modules[1:])))
        dram = [w for w in self.windows if w["in_256mb_dram_view"]]
        add("six-disjoint-dram-windows", "6 disjoint windows in 256 MiB view",
            len(dram),
            len(dram) == 6 and all(
                int(str(a["window"]).split(", ")[1].rstrip(")"), 16)
                <= int(str(b["load_address"]), 16)
                for a, b in zip(dram, dram[1:])))
        add("sphe-window-outside-dram-view", 1,
            len([w for w in self.windows if not w["in_256mb_dram_view"]]),
            len([w for w in self.windows if not w["in_256mb_dram_view"]]) == 1)
        add("bulk-pre-lma-adjacency", "0x85D67400 == 0x85D67400",
            sum(1 for gap in self.gaps if gap["adjacent"]),
            sum(1 for gap in self.gaps if gap["adjacent"]) == 1
            and any(gap["after"] == "bulk-tail" and gap["before"] == "pre-header"
                    and gap["adjacent"] for gap in self.gaps))
        add("xrefs-have-valid-sources-and-relations",
            "every xref has source, target, relation and confidence",
            len(self.xrefs),
            len(self.xrefs) >= 40
            and all(row["source"] and row["target"] and row["relation"]
                    and _confidence(row["confidence"]) for row in self.xrefs))
        add("xref-ids-unique-and-sorted", "unique X01..Xnn in offset order",
            f"{self.xrefs[0]['id']}..{self.xrefs[-1]['id']}" if self.xrefs else "none",
            len({row["id"] for row in self.xrefs}) == len(self.xrefs)
            and all(
                int(str(self.xrefs[i]["field_offset"]), 16)
                <= int(str(self.xrefs[i + 1]["field_offset"]), 16)
                for i in range(len(self.xrefs) - 1)))
        add("upgrade-strings-two-identical-blocks", "2 copies, equal prefixes",
            f"{len(self.metadata['copies'])} copies, identical="
            f"{self.metadata['blocks_byte_identical']}",
            self.metadata["blocks_byte_identical"]
            and self.metadata["length_prefixes_equal"]
            and len(self.metadata["copies"]) == 2)
        add("metadata-offsets-derived-not-assumed",
            "prefix/context offsets of both copies match the parsed URL sites",
            [copy["prefix_offset"] for copy in self.metadata["copies"]],
            [int(str(copy["prefix_offset"]), 16)
             for copy in self.metadata["copies"]] == list(METADATA_PREFIX_OFFSETS)
            and [int(str(copy["context_dword_offset"]), 16)
                 for copy in self.metadata["copies"]]
            == list(METADATA_CONTEXT_OFFSETS))
        add("upgrade-strings-have-no-dword-reference",
            "0 LE dword references to any of the 8 metadata offsets",
            {key: int(value["occurrences_in_image"])
             for key, value in self.metadata["dword_reference_census"].items()},
            all(int(value["occurrences_in_image"]) == 0
                for value in self.metadata["dword_reference_census"].values()))
        add("metadata-context-dwords-not-standard-checksums", "0 matches",
            sum(int(row["matches"]) for row in
                self.metadata["context_dword_checksum_probes"]),
            all(int(row["matches"]) == 0 for row in
                self.metadata["context_dword_checksum_probes"]))
        add("trailer-crc-verifies", "stored == computed over [0x0, size-16)",
            {"stored": _addr(int.from_bytes(self.data[-4:], "big")),
             "computed": _addr(zlib.crc32(self.data[:-16]) & 0xFFFFFFFF)},
            self.data[-8:-4] == b"!BCV"
            and int.from_bytes(self.data[-4:], "big")
            == zlib.crc32(self.data[:-16]) & 0xFFFFFFFF)
        add("build-stamp-and-fragment-twins",
            "12-byte stamp identical; ff04ff05 exactly twice",
            {"stamp": self.data[BUILD_STAMP_OFFSETS[0]:
                                BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LENGTH].hex(),
             "fragment_sites": [hexs(x) for x in find_all(
                 self.data,
                 self.data[SHARED_FRAGMENT_OFFSETS[0]:
                           SHARED_FRAGMENT_OFFSETS[0] + SHARED_FRAGMENT_LENGTH])]},
            self.data[BUILD_STAMP_OFFSETS[0]:
                      BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LENGTH]
            == self.data[BUILD_STAMP_OFFSETS[1]:
                         BUILD_STAMP_OFFSETS[1] + BUILD_STAMP_LENGTH]
            and sorted(find_all(
                self.data,
                self.data[SHARED_FRAGMENT_OFFSETS[0]:
                          SHARED_FRAGMENT_OFFSETS[0] + SHARED_FRAGMENT_LENGTH]))
            == sorted(SHARED_FRAGMENT_OFFSETS))
        stage_ids = {str(stage["id"]) for stage in self.stages}
        add("boot-stages-and-edges-well-formed",
            "10 stages, every edge references two stages, confidence documented",
            f"{len(self.stages)} stages, {len(self.edges)} edges",
            len(self.stages) == 10
            and all(_confidence(stage["confidence"])
                    and stage["status"] in STATUS_LEVELS
                    and stage["evidence"] for stage in self.stages)
            and all(edge["source"] in stage_ids and edge["target"] in stage_ids
                    and _confidence(edge["confidence"]) and edge["evidence"]
                    for edge in self.edges))
        add("coverage-ledger-complete", "16 tasks, all with blocker/requirement "
            "where unresolved",
            sum(1 for row in self.coverage if row["status"] != "mapped"),
            len(self.coverage) == 16
            and all(row["status"] in STATUS_LEVELS
                    and _confidence(row["confidence"])
                    and row["evidence"] for row in self.coverage)
            and all((not row["blocker"] and not row["requirement"])
                    or (row["blocker"] and row["requirement"])
                    for row in self.coverage))
        add("all-receiver-categories-unresolved-or-data-only",
            "10 categories, no code module assigned",
            len(self.categories),
            len(self.categories) == 10
            and all(row["module_assignment"] == "unresolved"
                    and row["status"] in ("unresolved", "data-only")
                    for row in self.categories))
        add("no-os-entrypoint-or-hardware-claim",
            "execution/os/hardware boundaries unresolved, no vectors",
            {key: self.runtime["boundaries"][key]["status"]
             for key in ("execution_boundary", "os_boundary", "hardware_boundary")},
            all(self.runtime["boundaries"][key]["status"] == "unresolved"
                for key in ("execution_boundary", "os_boundary", "hardware_boundary"))
            and all("unresolved" in str(value)
                    for value in self.runtime["vectors"].values()))
        add("evidence-ledger-complete", "13 evidence rows with confidence+method",
            len(EVIDENCE),
            len(EVIDENCE) == 13
            and all(row["confidence"] and row["method"] and row["observation"]
                    for row in EVIDENCE))

    # -- serialisation ------------------------------------------------------ #

    def analyze(self) -> "BootFlowAnalysis":
        self.size = len(self.data)
        self._load_committed_products()
        self._parse_container()
        self._build_modules()
        self._build_windows()
        self._build_xrefs()
        self._build_metadata()
        self._build_stages()
        self._build_categories()
        self._build_coverage()
        self._build_runtime()
        self._build_call_graph()
        self._build_checks()
        return self

    def checks(self) -> list[dict[str, object]]:
        return list(self._check_rows)

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        return {
            "artifact": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "size_hex": hexs(self.size),
            "descriptor_records": len(self.records),
            "subentry_slots": sum(len(v) for v in self.subentries.values()),
            "nonempty_subentries": sum(
                sum(1 for e in v if e.is_nonempty) for v in self.subentries.values()
            ),
            "carved_sections": len(self.modules),
            "declared_payloads": sum(1 for m in self.modules if m["declared"]),
            "declared_runtime_windows": len(self.windows),
            "dram_windows": len(self.runtime["dram_windows"]),
            "encoded_sections": sum(
                1 for m in self.modules if m["decode_status"] == "blocked"
            ),
            "decoded_sections": 0,
            "executable_regions": sum(1 for m in self.modules if m["executable"]),
            "function_nodes": len(self.call_graph["function_nodes"]),
            "call_edges": len(self.call_graph["call_edges"]),
            "xrefs": len(self.xrefs),
            "upgrade_metadata_copies": len(self.metadata["copies"]),
            "boot_stages": len(self.stages),
            "boot_edges": len(self.edges),
            "coverage_tasks": len(self.coverage),
            "mapped_tasks": sum(1 for r in self.coverage if r["status"] == "mapped"),
            "unresolved_or_blocked_tasks": sum(
                1 for r in self.coverage if r["status"] in ("unresolved", "blocked")
            ),
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_total": len(checks),
            "os_identification": "unresolved",
            "entry_point": "unresolved",
            "call_graph_status": self.call_graph["status"],
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": SCHEMA,
            "phase": PHASE,
            "artifact": {
                "path": self.path,
                "sha256": self.sha256,
                "size": self.size,
                "size_hex": hexs(self.size),
            },
            "summary": self.summary(),
            "evidence": [dict(row) for row in EVIDENCE],
            "modules": self.modules,
            "runtime_windows": self.windows,
            "runtime_window_gaps": self.gaps,
            "xrefs": self.xrefs,
            "upgrade_metadata": self.metadata,
            "boot_stages": self.stages,
            "boot_edges": self.edges,
            "receiver_categories": self.categories,
            "coverage_ledger": self.coverage,
            "runtime_boundaries": self.runtime,
            "call_graph": self.call_graph,
            "checks": self.checks(),
            "notes": [
                "PHASE 06 is bounded by PHASE 04/05: no payload decodes, so no "
                "function-level call graph, startup code, OS boundary or driver "
                "attribution is possible from the stored bytes.",
                "The structural graph is a container/data-flow graph, not a "
                "control-flow graph; unresolved edges are drawn dashed.",
                "All offsets are absolute file offsets unless a field is "
                "explicitly a runtime address (0x8xxxxxxx / 0x9Exxxxxx).",
                "The two upgrade metadata blocks are recorded as data only; "
                "no host, credential or update-client behaviour is asserted.",
            ],
        }


def _xor8(chunk: bytes) -> int:
    value = 0
    for byte in chunk:
        value ^= byte
    return value


# --------------------------------------------------------------------------- #
# Derived export documents
# --------------------------------------------------------------------------- #


def boot_graph(analysis: BootFlowAnalysis) -> dict[str, object]:
    """The machine-readable structural boot graph (never a call graph)."""
    return {
        "schema": "thdpl/boot-graph/v1",
        "phase": PHASE,
        "artifact": {"path": analysis.path, "sha256": analysis.sha256},
        "kind": "structural container/data-flow graph",
        "note": (
            "Nodes are boot stages, not functions; edges are declared field "
            "relations or explicitly unresolved transitions. No edge "
            "represents a machine-code branch or call."
        ),
        "nodes": [
            {
                "id": stage["id"], "label": stage["label"], "kind": stage["kind"],
                "status": stage["status"], "confidence": stage["confidence"],
                "observation": stage["observation"], "evidence": stage["evidence"],
            }
            for stage in analysis.stages
        ],
        "edges": [
            {
                "id": f"E{index:02d}", "source": edge["source"],
                "target": edge["target"], "kind": edge["kind"],
                "confidence": edge["confidence"], "label": edge["label"],
                "evidence": edge["evidence"],
            }
            for index, edge in enumerate(analysis.edges, start=1)
        ],
        "module_nodes": [
            {
                "id": f"M{index:02d}", "name": module["name"],
                "offset": module["offset"], "length": module["length"],
                "declared": module["declared"],
                "runtime_window": module["runtime_window"],
                "transform_verdict": module["transform_verdict"],
                "decode_status": module["decode_status"],
            }
            for index, module in enumerate(analysis.modules, start=1)
        ],
        "call_graph": "analysis/call-graph.json",
        "xrefs": "analysis/xrefs.json",
    }


def xrefs_doc(analysis: BootFlowAnalysis) -> dict[str, object]:
    return {
        "schema": "thdpl/xrefs/v1",
        "phase": PHASE,
        "artifact": {"path": analysis.path, "sha256": analysis.sha256},
        "xrefs": analysis.xrefs,
        "dword_reference_census": analysis.metadata["dword_reference_census"],
        "negative_results": [
            "zero code cross-references (no decoded instruction stream)",
            "zero little-endian dword references to any upgrade-metadata "
            "block, prefix, string or context-dword offset anywhere in the image",
            "zero references from plaintext structures into encoded payload "
            "interiors",
        ],
        "confidence_note": (
            "declared field relations are read from parsed little-endian "
            "fields; structural twins are byte comparisons; the CRC coverage "
            "edge is arithmetically verified"
        ),
    }


def runtime_doc(analysis: BootFlowAnalysis) -> dict[str, object]:
    return {
        "schema": "thdpl/runtime-boundaries/v1",
        "phase": PHASE,
        "artifact": {"path": analysis.path, "sha256": analysis.sha256},
        **analysis.runtime,
        "disassembly_project": "analysis/memory-map.json",
    }


def call_graph_doc(analysis: BootFlowAnalysis) -> dict[str, object]:
    return dict(analysis.call_graph)


def module_csv_rows(analysis: BootFlowAnalysis) -> list[dict[str, object]]:
    fields = (
        "name", "offset", "length", "end", "kind", "parent", "declared",
        "declared_by", "declaration_source", "entry_type", "role",
        "role_confidence", "load_addr", "unpacked", "runtime_window",
        "in_256mb_dram_view", "unpacked_over_stored", "transform_verdict",
        "decode_status", "executable", "code_status", "digest_value",
        "blocker", "requirement",
    )
    return [{key: row.get(key, "") for key in fields} for row in analysis.modules]


def coverage_csv_rows(analysis: BootFlowAnalysis) -> list[dict[str, object]]:
    fields = ("task_id", "task", "status", "confidence", "observation",
              "evidence", "blocker", "requirement")
    return [{key: row.get(key, "") for key in fields} for row in analysis.coverage]


# --------------------------------------------------------------------------- #
# Markdown renderers
# --------------------------------------------------------------------------- #


def _table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(
            str(value).replace("|", "\\|").replace("\n", " ") for value in row
        ) + " |")
    return "\n".join(out)


def render_mermaid(analysis: BootFlowAnalysis) -> str:
    lines = ["```mermaid", "flowchart TD"]
    for stage in analysis.stages:
        label = str(stage["label"]).replace('"', "'")
        lines.append(
            f'    {stage["id"]}["{stage["id"]} {label}<br/>'
            f'{stage["status"]} / {stage["confidence"]}"]'
        )
    for index, edge in enumerate(analysis.edges, start=1):
        arrow = "-.->" if edge["kind"] == "unresolved" else "-->"
        label = str(edge["label"]).replace('"', "'")
        lines.append(
            f'    {edge["source"]} {arrow}|E{index:02d} {label}| {edge["target"]}'
        )
    lines.append("```")
    return "\n".join(lines)


def render_dot(analysis: BootFlowAnalysis) -> str:
    lines = [
        "// PHASE 06 structural boot graph -- stages are not functions.",
        "// Dashed edges are unresolved transitions, never observed control flow.",
        "digraph thdpl_boot_flow {",
        "  rankdir=TD;",
        '  node [shape=box, fontname="Helvetica"];',
        '  edge [fontname="Helvetica", fontsize=9];',
    ]
    for stage in analysis.stages:
        label = f'{stage["id"]} {stage["label"]}\\n{stage["status"]} / {stage["confidence"]}'
        lines.append(
            f'  {stage["id"]} [label="{label}", '
            f'style={"dashed" if stage["kind"] in ("external", "runtime") else "solid"}];'
        )
    for index, edge in enumerate(analysis.edges, start=1):
        style = "dashed" if edge["kind"] == "unresolved" else "solid"
        lines.append(
            f'  {edge["source"]} -> {edge["target"]} '
            f'[label="E{index:02d} {edge["label"]}", style={style}];'
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_boot_flow_md(analysis: BootFlowAnalysis) -> str:
    s = analysis.summary()
    out: list[str] = []
    add = out.append
    add("# PHASE 06 — Boot flow, runtime boundaries and module relationships")
    add("")
    add("**Status:** complete (structural reconstruction; code-level tasks blocked)")
    add("**Phase objective (PLAN.md):** establish what each executable component "
        "does and how the whole firmware is assembled.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes "
        f"(`{hexs(analysis.size)}`)")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/map_bootflow scan` (deterministic; the "
        "run time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/map_bootflow scan     # reports/boot-flow.{md,json}, "
        "reports/module-map.{md,csv},")
    add("                                    #   reports/boot-flow-coverage.csv,")
    add("                                    #   analysis/{boot-graph,xrefs,call-graph,"
        "runtime-boundaries}.json,")
    add("                                    #   analysis/boot-flow.dot, "
        "docs/runtime-boundaries.md")
    add("python3 tools/map_bootflow verify   # re-check every PHASE 06 invariant")
    add("make phase06                       # regenerate upstream products + scan + verify + tests")
    add("```")
    add("")
    add("Every count below is re-derived from the image and the committed PHASE "
        "04/05 products; `verify` re-hashes every PHASE 04 verdict against its "
        "image slice, so a stale verdict cannot silently enter this phase.")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("PHASE 06 asks what the executable components do and how they are "
        "assembled. On this image the **assembly** is recoverable and the "
        "**behaviour is not**: PHASE 04 decoded zero regions and PHASE 05 "
        "found zero executable regions. The honest result is a complete "
        "structural model plus an itemised list of blocked tasks.")
    add("")
    add(_table(
        ("Question PHASE 06 asks", "Answer", "Confidence"),
        [
            ("How is the image assembled?",
             "Vendor container: 3 linked descriptor records, a 7-payload "
             "directory (3 header + 4 sub-entry), 16 carved sections and a "
             "verified whole-image CRC-32 trailer", "confirmed / probable"),
            ("What are the modules?",
             f"{s['declared_payloads']} descriptor-declared payloads with "
             "LMA/unpacked-size pairs; 9 further container structures or "
             "run-bounded blocks", "probable"),
            ("Where is the boot / startup / init code?",
             "**Blocked.** No decoded instruction stream exists", "confirmed (negative)"),
            ("What is the OS / runtime boundary?",
             "**Unresolved.** No OS identifier, banner, syscall pattern or "
             "library fingerprint", "confirmed (negative)"),
            ("Where is the entry point?",
             "**Unresolved.** No vector table and no corroborated entry field",
             "unresolved"),
            ("Is there a function call graph?",
             f"**No.** {s['function_nodes']} functions, {s['call_edges']} call "
             "edges; `analysis/call-graph.json` exports the blocked contract",
             "confirmed (negative)"),
            ("What do the TFTP/Sunmedia strings do?",
             "Two byte-identical length-prefixed data blocks, zero dword "
             "references, no decoded consumer: all four candidate roles "
             "(boot parameter / credentials / diagnostics / unused) stay "
             "unresolved", "confirmed (presence) / unresolved (use)"),
            ("What is mapped for update and failure paths?",
             "Integrity trailer (verified arithmetic) and template strings "
             "(data only); download, verification, write and recovery paths "
             "are individually listed as unresolved", "confirmed / unresolved"),
        ],
    ))
    add("")
    add("**New positive results in this phase:** a byte-derived module "
        f"directory, {s['xrefs']} explicit cross-references, a "
        f"{s['boot_stages']}-stage / {s['boot_edges']}-edge structural boot "
        "graph, a runtime-boundary map with window gaps and physical aliases, "
        "and a task-by-task coverage ledger for every PHASE 06 objective.")
    add("")
    add("## 2. Method — evidence layers, not inference from entropy")
    add("")
    add("1. **Re-parse, do not restate.** `find_descriptors`, "
        "`parse_subentries` and `build_segment_defs` run again over the "
        "baselined image; module boundaries come from declared fields or "
        "constant-run/tag geometry, never from a hard-coded table.")
    add("2. **Attach prior verdicts.** Each of the 16 sections carries its "
        "committed PHASE 04 transform verdict/blocker and its PHASE 05 "
        "executable flag. A verdict whose `input_sha256` does not equal the "
        "current image slice fails a verification check.")
    add("3. **Explicit xrefs only.** Descriptor fields become "
        "`field -> module` edges; aligned dwords in plaintext structures are "
        "matched against a dictionary of declared offsets/sizes/addresses; "
        "byte-identical runs and the verified CRC become structural edges. "
        "No edge is inferred from high-entropy bytes.")
    add("4. **Separate the graphs.** The structural graph (stages, declared "
        "relations, dashed unresolved transitions) lives in "
        "`analysis/boot-graph.json`; the *function call graph* lives in "
        "`analysis/call-graph.json` with zero nodes and edges. They can never "
        "be confused as the same thing.")
    add("5. **Keep unknowns.** Each of the 16 PHASE 06 tasks is mapped, "
        "partial, blocked or unresolved, with a confidence level, evidence "
        "IDs, a blocker and a precise requirement.")
    add("")
    add("## 3. Boot-flow graph")
    add("")
    add("Solid edges are declared/convergent relations; dashed edges are "
        "**unresolved transitions**, not observed control flow. No edge is a "
        "machine-code branch or call.")
    add("")
    add(render_mermaid(analysis))
    add("")
    add(_table(
        ("Stage", "Kind", "Status", "Confidence", "What the bytes say", "Evidence"),
        [(f"`{st['id']}` {st['label']}", st["kind"], st["status"],
          st["confidence"], st["observation"], st["evidence"])
         for st in analysis.stages],
    ))
    add("")
    add("### Edges")
    add("")
    add(_table(
        ("Edge", "From → to", "Kind", "Confidence", "Relation", "Evidence"),
        [(f"E{index:02d}", f"`{edge['source']}` → `{edge['target']}`",
          edge["kind"], edge["confidence"], edge["label"], edge["evidence"])
         for index, edge in enumerate(analysis.edges, start=1)],
    ))
    add("")
    add("The stage ordering is a **model**, not a trace. In particular "
        "`S0 -> S1` is an external convention (mask ROM is not in the image), "
        "and the CRC trailer is arithmetically verified but there is no "
        "evidence that firmware evaluates it before boot. `S4` is the hard "
        "boundary: no stored payload can be converted to runtime bytes yet.")
    add("")
    add("## 4. Module directory and runtime placement")
    add("")
    add(f"All {s['carved_sections']} carved sections are accounted for: "
        f"{s['declared_payloads']} are declared by descriptor fields, and "
        f"{s['carved_sections'] - s['declared_payloads']} are container "
        "structures or run-bounded blocks. See "
        "[`reports/module-map.md`](module-map.md) for the full table, "
        "per-module blockers and the receiver-category matrix.")
    add("")
    add(_table(
        ("Declared payload", "File offset", "Stored", "Load address",
         "Unpacked", "Window", "Transform"),
        [(str(w["module"]), str(next(
            m["offset"] for m in analysis.modules if m["name"] == w["module"])),
          w["stored_length"], w["load_address"], w["unpacked_size"],
          w["window"], w["transform_verdict"])
         for w in analysis.windows],
    ))
    add("")
    add("Six windows are pairwise disjoint in the 256 MiB KSEG0-style view; "
        "the SPHE15 header window at `0x9E000000` is the out-of-map anomaly. "
        "The bulk-tail window ends exactly where the pre-header window "
        "begins (`0x85D67400`) — two independently stored fields agreeing to "
        "the byte. Window gaps and physical aliases are documented in "
        "[`docs/runtime-boundaries.md`](../docs/runtime-boundaries.md).")
    add("")
    add("## 5. Cross-references and the upgrade strings")
    add("")
    add(f"`analysis/xrefs.json` exports {s['xrefs']} cross-references: "
        "descriptor next-record pointers, header/sub-entry "
        "`offset | length | LMA | unpacked` fields, per-payload digest "
        "fields (explicitly unverified), LOADER pointers to descriptor "
        "records 1 and 3, the geometric `0x00C3A000` length relation, "
        "duplicate build stamp / parameter fragment / metadata block, "
        "CRC-32 coverage, and the bulk/pre-header load adjacency.")
    add("")
    add(_table(
        ("Copy", "Prefix", "Strings at", "Length", "Context dword", "Digest"),
        [(copy["copy"], copy["length_prefix"], copy["string_offset"],
          copy["block_length"], f"{copy['context_dword']} @ "
          f"{copy['context_dword_offset']}", copy["block_sha256"][:16] + "…")
         for copy in analysis.metadata["copies"]],
    ))
    add("")
    add(f"The two 75-byte blocks are byte-identical "
        f"(`{analysis.metadata['blocks_byte_identical']}`) and carry the same "
        "`0x004B` length prefix; their adjacent context dwords differ. "
        "A whole-image census finds **zero** little-endian dword references "
        "to any block, prefix, string or context-dword offset, and the context "
        "dwords match no CRC-32/Adler-32/sum/XOR probe over structurally "
        "meaningful ranges. Because the payloads remain encoded, this is "
        "*not* proof that the strings are unused: the consumer, if any, is "
        "in bytes no tool in this repository can read yet. PLAN.md's four "
        "candidate roles therefore all stay **unresolved**, and no claim is "
        "made that `cdtftp01` is reachable or that `demo_1500@sunmedia` is a "
        "live credential.")
    add("")
    add("## 6. What cannot be reconstructed, and why")
    add("")
    add(_table(
        ("Boundary", "Status", "Observation", "Requirement"),
        [(key.replace("_", " "), str(value["status"]), value["observation"],
          value["requirement"])
         for key, value in analysis.runtime["boundaries"].items()],
    ))
    add("")
    add("The function call graph is exported as a first-class product with "
        "`status: blocked`, zero function nodes and zero call edges. That is "
        "the correct output for an image with zero decoded instructions — "
        "not a placeholder to be filled by guessing. Likewise: no startup or "
        "exception code, no scheduler, no driver attribution, no global "
        "state, no function-pointer table and no hardware-register map. "
        "The SPHE15 header's parameter dwords include MMIO-like values "
        "(for example `0x60000000`, `0x00E00000`, `0xB0000268`), but a value "
        "that *looks* like an uncached MIPS address is not a register "
        "definition without a datasheet or a decoded reference.")
    add("")
    add("## 7. PHASE 06 task ledger")
    add("")
    add(_table(
        ("Task", "Objective", "Status", "Confidence", "Evidence"),
        [(row["task_id"], row["task"], row["status"], row["confidence"],
          row["evidence"]) for row in analysis.coverage],
    ))
    add("")
    add("Every blocked/unresolved row carries a blocker and a precise "
        "requirement in `reports/boot-flow-coverage.csv` and "
        "`reports/boot-flow.json`.")
    add("")
    add("## 8. Evidence ledger")
    add("")
    add(_table(
        ("ID", "Offsets", "Observation", "Reading", "Confidence", "Method"),
        [(row["id"], row["offsets"], row["observation"], row["reading"],
          row["confidence"], row["method"]) for row in EVIDENCE],
    ))
    add("")
    add("## 9. Verification")
    add("")
    add(_table(
        ("Check", "Expected", "Observed", "Result"),
        [(str(row["check"]), str(row["expected"])[:90],
          str(row["observed"])[:90], "**PASS**" if row["passed"] else "**FAIL**")
         for row in analysis.checks()],
    ))
    add("")
    add(f"`tools/map_bootflow verify` re-derives all of the above from the "
        f"image and exits non-zero on any mismatch "
        f"({s['checks_passed']}/{s['checks_total']} checks passing when this "
        "report was generated). It also audits every committed PHASE 06 "
        "product against a fresh render, so a report cannot drift from the "
        "bytes. The full PHASE 04/05 deep re-runs remain `make verify04` / "
        "`make verify05`; CI runs all three verifiers.")
    add("")
    add("## 10. PHASE 06 exit criteria")
    add("")
    add(_table(
        ("Criterion (PLAN.md)", "Status", "Evidence"),
        [
            ("Locate startup/init code, exceptions, memory setup, drivers, "
             "scheduler and application entry points",
             "**PASS (accounted for)** — memory setup partial, everything "
             "else individually listed as blocked/unresolved with a reason",
             "§3, §6, §7; `reports/boot-flow-coverage.csv`"),
            ("Determine bootloader / main application / multiple modules / "
             "partitions", "**PASS (structural)** — 3 records, 7 declared "
             "payloads, 16 sections; runtime role of each payload unresolved",
             "§4; `reports/module-map.md`"),
            ("Identify candidate receiver-function modules",
             "**PASS (negative)** — all 10 categories listed, none assigned "
             "to code", "§7; `reports/module-map.md` §5"),
            ("Build call graphs and data-flow maps from entry points",
             "**PASS (blocked)** — zero-node call graph exported; structural "
             "graph has no invented control-flow edges",
             "`analysis/call-graph.json`, `analysis/boot-graph.json`"),
            ("Trace references to the upgrade strings",
             "**PASS (negative)** — 2 copies, 0 dword refs, 0 decoded "
             "consumers; roles unresolved", "§5; `analysis/xrefs.json`"),
            ("Fingerprint libraries / RTOS services",
             "**PASS (negative)** — no library, RTOS or syscall evidence",
             "§6; PHASE 02 E13"),
            ("Document global state, structures, function-pointer tables, "
             "hardware registers and inter-module interfaces",
             "**PASS (partial)** — container structures and interfaces "
             "documented; runtime state/registers unresolved",
             "§5, §6; `docs/runtime-boundaries.md`"),
            ("Map or individually list update, startup and failure/recovery "
             "paths", "**PASS** — integrity gate + template data mapped; "
             "every other path listed with a blocker and requirement",
             "§3, §5, §7"),
        ],
    ))
    add("")
    add("## 11. Handoff to PHASE 07")
    add("")
    add("PHASE 07 (decompilation) remains **blocked** by the same gate as "
        "PHASE 06's code-level tasks. The highest-leverage unblock is one "
        "payload's transform: the vendor Sunplus packer/unpacker, its key, or "
        "an exact-hardware differential sample. Once a payload decodes:")
    add("")
    add("1. re-run `make decode project05` — the disassembly project flips "
        "the region from `raw_only` to executable;")
    add("2. re-run `make map06` — this phase's module table, xrefs and "
        "runtime boundaries regenerate with the new verdict;")
    add("3. rebuild `analysis/call-graph.json` from decoded `jal`/branch "
        "targets, and answer the blocked coverage rows (T01, T02, T04–T06, "
        "T09, T11, T13, T15, T16);")
    add("4. only then trace the two upgrade-metadata blocks to a consumer "
        "and decide which of the four candidate roles is real.")
    add("")
    add("---")
    add("")
    add("## Appendix — tool and reproducibility")
    add("")
    add(_table(
        ("Item", "Value"),
        [
            ("Scanner", "`tools/map_bootflow` (`tools/thdpl/bootflow.py`)"),
            ("Python", "standard library only (`hashlib`, `json`, `zlib`, "
                       "`csv`, `argparse`)"),
            ("Input", f"`{analysis.path}`, `sha256:{analysis.sha256}`"),
            ("Committed inputs", "`reports/transform-pipeline.json` (PHASE 04), "
                                 "`reports/executable-map.json` (PHASE 05)"),
            ("Commands", "`python3 tools/map_bootflow scan`, "
                         "`python3 tools/map_bootflow verify`, `make phase06`"),
            ("Outputs", "`reports/boot-flow.{md,json}`, "
                        "`reports/module-map.{md,csv}`, "
                        "`reports/boot-flow-coverage.csv`, "
                        "`analysis/{boot-graph,boot-flow.dot,xrefs,call-graph,"
                        "runtime-boundaries}`, `docs/runtime-boundaries.md`"),
        ],
    ))
    add("")
    return "\n".join(out) + "\n"


def render_module_map_md(analysis: BootFlowAnalysis) -> str:
    s = analysis.summary()
    out: list[str] = []
    add = out.append
    add("# PHASE 06 — Module map")
    add("")
    add("**Status:** complete (boundaries mapped; module functions unresolved)")
    add(f"**Artifact:** `{analysis.path}` — `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/map_bootflow scan` — see "
        "[`reports/boot-flow.md`](boot-flow.md) for the boot graph and "
        "method.")
    add("")
    add("A *module* below is a **storage section with an evidence-backed "
        "boundary**, not a claimed software component. Seven sections are "
        "declared by descriptor fields; nine are container structures or "
        "constant-run-bounded blocks. No section is executable code in "
        "stored form (PHASE 05: 0 of 16).")
    add("")
    add("## 1. Inventory (16 sections)")
    add("")
    add(_table(
        ("#", "Section", "Offset", "Length", "Declared by", "Role",
         "Transform", "Code"),
        [(index, f"`{m['name']}`", m["offset"], m["length"],
          m["declaration_source"] or m["declared_by"],
          f"{m['role']} ({m['role_confidence']})",
          m["transform_verdict"],
          "no — " + str(m["code_status"]))
         for index, m in enumerate(analysis.modules, start=1)],
    ))
    add("")
    add("Machine-readable: `reports/module-map.csv`, `reports/boot-flow.json` "
        "(`modules`), `segments/manifest.csv` (PHASE 03 carving).")
    add("")
    add("## 2. Declared payload directory")
    add("")
    add("Header fields and sub-entry tables are re-parsed from the image. "
        "Every declared payload carries an unverified digest field "
        "(PHASE 03/04: no standard checksum matches).")
    add("")
    add(_table(
        ("Payload", "Declaration", "Type", "File offset/len", "LMA",
         "Unpacked", "Ratio", "Digest field", "In 256 MiB?"),
        [(w["module"], w["declared_by"], w["entry_type"] or "header",
          f"{next(m['offset'] for m in analysis.modules if m['name'] == w['module'])}"
          f" / {w['stored_length']}",
          w["load_address"], w["unpacked_size"], w["unpacked_over_stored"],
          next((str(m["digest_field"]) + " = " + str(m["digest_value"])
                for m in analysis.modules if m["name"] == w["module"]), "—"),
          str(w["in_256mb_dram_view"]))
         for w in analysis.windows],
    ))
    add("")
    add("Sorted by runtime address (not file order):")
    add("")
    add(_table(
        ("Runtime window", "Payload", "Physical alias (if KSEG0)", "Gap after"),
        [(w["window"], w["module"], w["physical_alias_if_kseg0"],
          next((g["length"] for g in analysis.gaps
                if g["after"] == w["module"]), "—"))
         for w in analysis.windows],
    ))
    add("")
    add(f"Declared unpacked bytes inside the 256 MiB view: "
        f"**{analysis.runtime['declared_unpacked_bytes_in_dram']:,}** "
        f"({analysis.runtime['declared_unpacked_bytes_in_dram_hex']}, "
        f"{analysis.runtime['dram_window_share']} of the view). The "
        "`0x9E000000` SPHE15-header window is the only one outside it and "
        "is treated as flash-resident metadata (hypothesis).")
    add("")
    add("## 3. Interfaces between modules")
    add("")
    add(_table(
        ("Interface", "Kind", "Confidence", "Evidence"),
        [(row["name"], row["kind"], row["confidence"], row["evidence"])
         for row in analysis.runtime["inter_module_interfaces"]],
    ))
    add("")
    add(f"The {s['xrefs']} individual edges are in `analysis/xrefs.json`; "
        "the structural graph is `analysis/boot-graph.json` and "
        "`analysis/boot-flow.dot`. None of them is a call edge.")
    add("")
    add("## 4. Per-module blockers")
    add("")
    add(_table(
        ("Section", "Decode status", "Blocker", "Requirement"),
        [(m["name"], m["decode_status"],
          (str(m["blocker"])[:150] + "…") if len(str(m["blocker"])) > 150
          else m["blocker"] or "—",
          (str(m["requirement"])[:150] + "…") if len(str(m["requirement"])) > 150
          else m["requirement"] or "—")
         for m in analysis.modules if m["decode_status"] == "blocked"],
    ))
    add("")
    add("## 5. Receiver-function category matrix")
    add("")
    add("PLAN.md lists these as **categories to investigate**, not "
        "guaranteed components. Every category is answered from evidence.")
    add("")
    add(_table(
        ("Category", "Status", "Code evidence", "String evidence",
         "Module", "Blocker"),
        [(c["category"], c["status"], c["code_evidence"],
          c["string_evidence"], c["module_assignment"], c["blocker"])
         for c in analysis.categories],
    ))
    add("")
    add("Networking and update/recovery are `data-only`: the two "
        "length-prefixed TFTP/Sunmedia blocks are the sole related bytes, "
        "and no decoded consumer exists. This is also where the user's "
        "over-the-air-update question stands — the update *template* is "
        "present, the update *logic* is in the encoded payloads.")
    add("")
    add("## 6. Exit criteria")
    add("")
    add("**Major entry points:** 0 confirmed; the entry point, reset vector "
        "and exception handlers are individually listed as unresolved in "
        "`reports/boot-flow.md` §6. **Module boundaries:** 16/16 accounted "
        "for. **Update/startup/failure paths:** integrity record and "
        "template data mapped; all other paths listed with blockers and "
        "requirements in `reports/boot-flow-coverage.csv`.")
    add("")
    return "\n".join(out) + "\n"


def render_runtime_boundaries_md(analysis: BootFlowAnalysis) -> str:
    out: list[str] = []
    add = out.append
    r = analysis.runtime
    add("# Runtime boundaries and memory-map documentation (PHASE 06)")
    add("")
    add("This document records **which address spaces exist in the evidence** "
        "and which boundaries cannot yet be crossed. It complements "
        "[`analysis/memory-map.json`](../analysis/memory-map.json) (the "
        "PHASE 05 disassembly project) and "
        "[`docs/disassembly-project.md`](disassembly-project.md). "
        "Generated by `python3 tools/map_bootflow scan`; do not edit by hand.")
    add("")
    add("## 1. Address spaces")
    add("")
    add(_table(
        ("Space", "Range / rule", "Meaning", "Confidence"),
        [(row["name"], row["range"], row["meaning"], row["confidence"])
         for row in r["address_spaces"]],
    ))
    add("")
    add("File offsets are *not* runtime addresses. PHASE 05 uses descriptor "
        "LMAs where a field exists and a synthetic `0xE0000000` navigation "
        "window elsewhere; neither makes the stored bytes executable.")
    add("")
    add("## 2. Declared runtime windows")
    add("")
    add(_table(
        ("Payload", "Window", "Physical alias (if KSEG0)", "Stored",
         "Unpacked", "In 256 MiB view", "Decode"),
        [(w["module"], w["window"], w["physical_alias_if_kseg0"],
          w["stored_length"], w["unpacked_size"],
          str(w["in_256mb_dram_view"]), w["decode_status"])
         for w in r["declared_windows"]],
    ))
    add("")
    add("Gaps between the six DRAM windows (a zero-length gap is exact "
        "adjacency):")
    add("")
    add(_table(
        ("After", "Before", "Range", "Length", "Adjacent"),
        [(g["after"], g["before"], g["range"], g["length"], str(g["adjacent"]))
         for g in r["dram_window_gaps"]],
    ))
    add("")
    add(f"Declared unpacked bytes in the DRAM view: "
        f"{r['declared_unpacked_bytes_in_dram']:,} "
        f"({r['declared_unpacked_bytes_in_dram_hex']}, "
        f"{r['dram_window_share']} of the 256 MiB view). No window overlaps, "
        "and the bulk-tail/pre-header pair is exactly contiguous.")
    add("")
    add("## 3. The four boundaries")
    add("")
    add(_table(
        ("Boundary", "Status", "Confidence", "Observation", "Requirement"),
        [(key.replace("_", " "), value["status"], value["confidence"],
          value["observation"], value["requirement"])
         for key, value in r["boundaries"].items()],
    ))
    add("")
    add("The **decode boundary** is the controlling one: 9 of 16 sections "
        "are encoded and PHASE 04 found no decoder or key. Until it clears, "
        "runtime bytes, entry points, global state and call graphs are not "
        "observable, and every other boundary remains unresolved.")
    add("")
    add("## 4. Vectors, state and interfaces")
    add("")
    add(_table(
        ("Item", "Status"),
        [(key.replace("_", " "), str(value))
         for key, value in r["vectors"].items()]
        + [("global state", str(r["global_state"])),
           ("function-pointer tables", str(r["function_pointer_tables"]))],
    ))
    add("")
    add(_table(
        ("Interface", "Kind", "Confidence", "Evidence"),
        [(row["name"], row["kind"], row["confidence"], row["evidence"])
         for row in r["inter_module_interfaces"]],
    ))
    add("")
    add("## 5. Unexplained SPHE15 header parameter words")
    add("")
    add("Nonzero aligned little-endian dwords in "
        "`[0xCBA020, 0xCBA064)`. MMIO-like or KSEG1-like values are noted "
        "as *candidates only*: no decoded instruction references them, and "
        "no datasheet in this repository names a register.")
    add("")
    add(_table(
        ("Offset", "Value (LE)", "Note"),
        [(row["offset"], row["value_le"], row["note"] or "semantics unresolved")
         for row in r["header_parameter_words"]],
    ))
    add("")
    add("## 6. Reproducing this document")
    add("")
    add("```sh")
    add("python3 tools/map_bootflow scan       # regenerates this file and analysis/runtime-boundaries.json")
    add("python3 tools/map_bootflow verify     # re-derives every invariant from the image")
    add("python3 tools/map_bootflow graph --json  # structural boot graph")
    add("```")
    add("")
    return "\n".join(out) + "\n"
