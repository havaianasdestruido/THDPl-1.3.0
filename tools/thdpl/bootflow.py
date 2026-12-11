"""PLAN.md PHASE 06: boot flow, runtime boundaries and module relationships.

PHASE 01-05 established *what the bytes are*; this module asks **how the
firmware is assembled and what each part is for**.  The controlling fact
inherited from PHASE 04/05 is that **no stored region is executable code**
(0 of 16 regions, 3,289,531 words censused, zero exact instruction anchors
in four byte orders) and no payload decodes.  Everything here therefore
works from the *structure* the image does expose -- the descriptor chain,
the sub-entry tables, the LOADER record, the SPHE15 header, the metadata
copies and the CRC trailer -- and records every code-level question as
explicitly unresolved with the exact requirement that would answer it.

Products produced by ``tools/map_bootflow scan``:

``reports/boot-flow.json`` / ``reports/boot-flow.md``
    The staged boot-flow model, the structural reference graph, the load
    windows, the entry-point / OS-runtime verdicts, the evidence ledger
    and the machine-checked invariants.
``reports/module-map.json`` / ``reports/module-map.md`` / ``reports/module-map.csv``
    One row per carved region (role, candidate module category,
    confidence, evidence, requirement) plus the category ledger for the
    receiver-function categories PLAN.md asks about.
``analysis/call-graph.json``
    Nodes = regions + the image; edges = pointer/length/checksum/copy
    references re-derived from plaintext structures, plus the explicit
    statement that the *code* call graph is empty by evidence.
``analysis/xrefs.json``
    Anchor-string occurrences, the aligned dword pointer scan over every
    plaintext structure, and the (empty) code-reference table.
``analysis/boot-memory-map.json``
    Flash map + the seven descriptor-addressed load windows with their
    KSEG0/physical readings and DRAM bounds.

Verification model (same layering as PHASE 05):

* ``scan`` consumes the committed PHASE 04 verdicts
  (``reports/transform-pipeline.json``) and the committed PHASE 05
  executable map (``reports/executable-map.json``) -- it fails loudly if
  either is missing -- and re-derives every structural fact from the image.
* ``verify`` is the deep layer: it re-runs PHASE 04 and PHASE 05 from the
  bytes, proves the products those phases committed are current, then
  re-checks every PHASE 06 invariant and audits every PHASE 06 product
  byte-for-byte.

Controls: the pointer/string extractor is exercised on a hand-built
synthetic record (must find the planted pointer and anchor) and on a
deterministic pseudo-random buffer (must find nothing), so a
"zero references" result can never be a broken-extractor artefact.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from typing import Sequence

from .container import find_all, find_descriptors, hexs, trailer_checksum
from .carve import SubEntry, parse_subentries
from .disassembly import (
    Phase04Verdict,
    DisassemblyAnalysis,
    RegionRecord,
    unquantised_floats,
)
from .platform import BUILD_STAMP_OFFSETS, BUILD_STAMP_LEN, parse_build_stamp

PHASE = "06"

# --------------------------------------------------------------------------- #
# Observations about this artifact.
#
# Every offset/count below is re-verified against the image by
# ``BootFlowAnalysis.checks()``; a re-baselined image fails loudly instead
# of being silently mis-analysed.
# --------------------------------------------------------------------------- #

#: The SPHE15 platform header (PHASE 01/02).
SPHE15_OFFSET = 0xCBA000
SPHE15_REGION_LENGTH_FIELD = 0x0C  # +0x0C dword, PHASE 01's 0x00C3A000 reading

#: The plaintext LOADER record: ``LOADER\\n`` tag + 0x80-byte record.
LOADER_OFFSET = 0x54A78
LOADER_LENGTH = 0x80

#: The two byte-identical upgrade-metadata string blocks (PHASE 01 §6).
#: Offsets are derived from the anchor occurrences, never assumed: the
#: u16 length prefix sits two bytes before each block.
METADATA_STRING_LEN = 0x4B  # 75 bytes, PHASE 01 confirmed

#: Anchor strings with their expected occurrence counts (whole image).
ANCHORS: tuple[tuple[str, bytes, int, str], ...] = (
    ("upgrade-url", b"tftp://cdtftp01/user name/rom_net_upgrade.bin", 2,
     "TFTP upgrade URL; both copies live inside length-prefixed metadata blocks"),
    ("account-identity", b"demo_1500@sunmedia", 2,
     "account/identity token; both copies inside the metadata blocks"),
    ("account-token", b"demo_1500", 4,
     "model token; 2 standalone + 2 as a prefix of the identity string"),
    ("platform-marker", b"SPHE15", 1,
     "Sunplus SPHE15xx family marker at the platform header"),
    ("loader-tag", b"LOADER\n", 1,
     "tag that opens the plaintext LOADER record"),
    ("trailer-magic", b"!BCV", 1,
     "magic before the big-endian CRC-32 in the container trailer"),
)

#: Runs of >= 18 printable bytes are above the random-chance ceiling for an
#: image this size (PHASE 02 §6); exactly four exist, all metadata.
LONG_RUN_CEILING = 18
EXPECTED_LONG_RUNS = 4

#: The dword fields PHASE 01/02 already interpreted, re-asserted here so the
#: pointer scan can attribute its hits instead of leaving them bare.
LOADER_FIELD_OBSERVATIONS: dict[int, str] = {
    LOADER_OFFSET + 0x08: "descriptor record 1 pointer (PHASE 02 E17)",
    LOADER_OFFSET + 0x38: "descriptor record 3 pointer (PHASE 02 E17)",
    LOADER_OFFSET + 0x4C: "descriptor record 3 pointer, second slot (PHASE 02 E17)",
}
SPHE_FIELD_OBSERVATIONS: dict[int, str] = {
    SPHE15_OFFSET + 0x0C: "region-length field over [0x80000, 0xCBA000) (PHASE 01 §5)",
}

#: KSEG0-style cached view (0x8xxxxxxx -> physical 0x0xxxxxxx), the reading
#: PHASE 02 §7 established as probable.  The *DRAM* is the documented
#: 256 MiB: a window only "fits" when its physical extent stays inside it.
KSEG0_BASE = 0x80000000
KSEG0_END = 0xA0000000  # KSEG0 span; physical = lma - KSEG0_BASE inside it
DRAM_SIZE = 0x10000000  # 256 MiB, matches the documented retail configuration

#: The exact window adjacency re-derived below (bulk-tail's unpacked extent
#: ends precisely where pre-header's LMA begins).
TILING_PAIR = ("bulk-tail", "pre-header")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def u32(data: bytes, offset: int) -> int:
    raw = data[offset: offset + 4]
    return int.from_bytes(raw, "little") if len(raw) == 4 else 0


def region_index(records: Sequence[RegionRecord]) -> dict[int, RegionRecord]:
    """File offset -> region, for resolving pointer targets."""
    return {record.offset: record for record in records}


def find_all_offsets(data: bytes, needle: bytes) -> list[int]:
    return find_all(data, needle)


# --------------------------------------------------------------------------- #
# Controls: the extractor must find planted references and only those
# --------------------------------------------------------------------------- #


def xref_control(targets: dict[int, str]) -> dict[str, object]:
    """Positive + negative control for the pointer/string extractor.

    The positive buffer is hand-built: a 64-byte fake record carrying the
    ASCII tag ``CTRL\\n``, a planted little-endian pointer to ``payload-1``
    (``0x0010400``) at ``+0x08`` and the anchor URL at ``+0x20``.  The
    negative buffer is ``random.Random(0x0606).randbytes(4096)`` -- a
    deterministic corpus on which no target dword and no anchor string can
    appear by construction of the seed.
    """
    positive = bytearray(64)
    positive[0:6] = b"CTRL\n\x01"
    planted_pointer = 0x0010400
    positive[8:12] = planted_pointer.to_bytes(4, "little")
    url = ANCHORS[0][1]
    positive[0x20: 0x20 + len(url)] = url

    pointer_hits = [
        index for index in range(0, len(positive) - 3, 4)
        if (value := int.from_bytes(positive[index: index + 4], "little")) != 0
        and value in targets
    ]
    string_hits = find_all(bytes(positive), url)

    negative = random.Random(0x0606).randbytes(4096)
    negative_pointers = [
        index for index in range(0, len(negative) - 3, 4)
        if (value := int.from_bytes(negative[index: index + 4], "little")) != 0
        and value in targets
    ]
    negative_strings: list[int] = []
    for _name, needle, _count, _note in ANCHORS:
        negative_strings.extend(find_all(negative, needle))

    return {
        "positive": {
            "planted_pointer": hexs(planted_pointer),
            "planted_pointer_at": "0x08",
            "pointer_hits": [hexs(hit) for hit in pointer_hits],
            "pointer_found": pointer_hits == [0x08],
            "anchor_found": string_hits == [0x20],
            "anchor_offset": hexs(string_hits[0]) if string_hits else None,
        },
        "negative": {
            "seed": "0x0606",
            "bytes": len(negative),
            "pointer_hits": len(negative_pointers),
            "anchor_hits": len(negative_strings),
            "clean": not negative_pointers and not negative_strings,
        },
        "passed": (
            pointer_hits == [0x08]
            and string_hits == [0x20]
            and not negative_pointers
            and not negative_strings
        ),
    }


# --------------------------------------------------------------------------- #
# Load windows: descriptor header fields + sub-entry LMA fields
# --------------------------------------------------------------------------- #


@dataclass
class LoadWindow:
    """One descriptor-addressed runtime window (file region -> memory)."""

    region: str
    source: str          # which field produced it
    kind: str            # "descriptor-header" | "sub-entry"
    file_offset: int
    stored: int
    lma: int
    unpacked: int

    @property
    def end(self) -> int:
        return self.lma + self.unpacked

    @property
    def in_kseg0(self) -> bool:
        return KSEG0_BASE <= self.lma < KSEG0_END

    @property
    def physical(self) -> int | None:
        return self.lma - KSEG0_BASE if self.in_kseg0 else None

    @property
    def fits_dram(self) -> bool:
        physical = self.physical
        return physical is not None and physical + self.unpacked <= DRAM_SIZE

    @property
    def ratio(self) -> float:
        return round(self.unpacked / self.stored, 4) if self.stored else 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "region": self.region,
            "source": self.source,
            "kind": self.kind,
            "file_offset": hexs(self.file_offset),
            "stored": hexs(self.stored),
            "lma": f"0x{self.lma:08X}",
            "unpacked": hexs(self.unpacked),
            "ratio": self.ratio,
            "window": f"[0x{self.lma:08X}, 0x{self.end:08X})",
            "kseg0": self.in_kseg0,
            "physical": f"0x{self.physical:08X}" if self.physical is not None else None,
            "fits_256mib_dram": self.fits_dram,
        }


def build_load_windows(
    data: bytes,
    records: Sequence[object],
    region_by_offset: dict[int, RegionRecord],
) -> list[LoadWindow]:
    """The seven descriptor-addressed windows, re-derived from the fields.

    Header fields ``+0x18``/``+0x1C`` (PHASE 02's LMA/LMA_SIZE reading) give
    three windows; the four non-empty sub-entries give the other four via
    their ``+0x14``/``+0x18`` fields.
    """
    windows: list[LoadWindow] = []
    for record in records:
        data_offset = int(record.data_offset)  # type: ignore[attr-defined]
        region = region_by_offset.get(data_offset)
        if region is None:
            raise ValueError(
                f"descriptor payload at {hexs(data_offset)} has no carved region"
            )
        windows.append(
            LoadWindow(
                region=region.name,
                source=f"descriptor {hexs(int(record.offset))} +0x18",  # type: ignore[arg-type]
                kind="descriptor-header",
                file_offset=data_offset,
                stored=int(record.data_length),  # type: ignore[attr-defined]
                lma=int(record.field18),  # type: ignore[attr-defined]
                unpacked=int(record.field1c),  # type: ignore[attr-defined]
            )
        )
        header_size = data_offset - int(record.offset)  # type: ignore[arg-type]
        entries, _term, _ff = parse_subentries(
            data, int(record.offset), header_size  # type: ignore[arg-type]
        )
        for entry in entries:
            if not entry.is_nonempty:
                continue
            target = region_by_offset.get(entry.file_off)
            if target is None:
                raise ValueError(
                    f"sub-entry payload at {hexs(entry.file_off)} has no carved region"
                )
            windows.append(
                LoadWindow(
                    region=target.name,
                    source=f"sub-entry {hexs(entry.entry_offset)} +0x14",
                    kind="sub-entry",
                    file_offset=entry.file_off,
                    stored=entry.file_len,
                    lma=entry.load_addr,
                    unpacked=entry.unpacked,
                )
            )
    windows.sort(key=lambda window: (window.lma, window.region))
    return windows


# --------------------------------------------------------------------------- #
# Boot-flow stage model (curated; every stage names its verifying checks)
# --------------------------------------------------------------------------- #

STAGES: tuple[dict[str, object], ...] = (
    {
        "id": "container-integrity",
        "title": "Whole-image integrity gate",
        "structures": ["container-trailer"],
        "status": "established",
        "confidence": "confirmed",
        "established": (
            "the final 16 bytes are 8 x 00 + '!BCV' + a big-endian CRC-32 that "
            "verifies over every preceding byte of the image, so whoever reads "
            "this package (an updater or boot path outside this image) can "
            "validate it in one pass"
        ),
        "evidence": ["trailer-crc-verifies"],
        "open_questions": [
            "which code validates the trailer -- no validator exists in this image's "
            "plaintext, and no payload is decoded",
        ],
    },
    {
        "id": "platform-header",
        "title": "Platform / package header (SPHE15)",
        "structures": ["sphe-header-area"],
        "status": "established",
        "confidence": "probable",
        "established": (
            "the SPHE15 marker at 0xCBA000 opens the platform header; its +0x0C "
            "dword (0x00C3A000) equals exactly the span [0x80000, 0xCBA000) -- "
            "the third descriptor record through the header itself -- and the "
            "12-byte build stamp ties the header to the LOADER record"
        ),
        "evidence": [
            "sphe15-marker-unique",
            "sphe15-region-length-field",
            "build-stamp-shared",
        ],
        "open_questions": [
            "the header's +0x04 dword (0x00803531) and +0x08 magic (0x29644D21) "
            "are not checksums of any tested range (PHASE 01 §5) -- semantics unresolved",
        ],
    },
    {
        "id": "assembly-index",
        "title": "Assembly index: descriptor chain + sub-entry tables",
        "structures": [
            "descriptor-record@0x0010000",
            "descriptor-record@0x0026400",
            "descriptor-record@0x0080000",
        ],
        "status": "established",
        "confidence": "probable",
        "established": (
            "three self-consistent records chained 0x10000 -> 0x26400 -> 0x80000 -> 0 "
            "declare the payloads at 0x10400/0x26800/0x81000; the record-2 and "
            "record-3 sub-entry tables (5 + 77 parsed slots, 4 populated) declare "
            "four further payloads -- seven descriptor-addressed modules in total, "
            "each with a file offset, a stored length, an LMA and an unpacked size"
        ),
        "evidence": [
            "descriptor-chain-three-records",
            "descriptor-chain-verified",
            "subentry-tables-parse",
            "descriptor-addressed-payloads",
        ],
        "open_questions": [
            "the record +0x00 magic/digest fields are not any checksum of the "
            "record or payload (PHASE 01 §4) -- the index carries no verified "
            "integrity of its own beyond the whole-image CRC",
        ],
    },
    {
        "id": "loader-pointer-table",
        "title": "LOADER record: the pointer table into the index",
        "structures": ["loader-record"],
        "status": "established",
        "confidence": "probable",
        "established": (
            "the plaintext record after the 'LOADER\\n' tag carries little-endian "
            "dwords pointing at descriptor record 1 (+0x08) and descriptor record 3 "
            "twice (+0x38, +0x4C), plus the same 12-byte build stamp as the platform "
            "header -- the loader/updater machinery addresses the descriptor table "
            "directly"
        ),
        "evidence": [
            "loader-record-pointer-fields",
            "pointer-xrefs-all-attributed",
            "build-stamp-shared",
        ],
        "open_questions": [
            "which component reads the LOADER record: no plaintext code exists, "
            "and every payload that could hold it is encoded (PHASE 04)",
        ],
    },
    {
        "id": "load-dispatch",
        "title": "Load/dispatch model: seven runtime windows",
        "structures": [
            "payload-1", "payload-2", "payload-3", "mid-payload",
            "bulk-tail", "pre-header", "sphe-header-area",
        ],
        "status": "partial",
        "confidence": "probable",
        "established": (
            "seven windows tile a coherent DRAM picture: payload-3 at "
            "0x80010000 (physical 0x00010000, the conventional +64 KiB base), "
            "payload-2 at 0x81600000, mid-payload at 0x816B8B40, bulk-tail at "
            "0x81EBC170 whose unpacked extent ends exactly at pre-header's LMA "
            "0x85D67400, payload-1 in the top 1 MiB at 0x8FF00000 -- six of "
            "seven windows fit the documented 256 MiB DRAM; the seventh "
            "(sphe-header-area at 0x9E000000, physical 0x1E000000) lies outside "
            "it"
        ),
        "evidence": [
            "load-windows-seven",
            "load-windows-non-overlapping",
            "load-windows-bulk-tail-tiles-pre-header",
            "load-windows-dram-fit",
        ],
        "open_questions": [
            "the dispatch order (which window loads first) is not written anywhere "
            "in plaintext; the exact semantics of sub-entry +0x18 when it is "
            "smaller than +0x10 (pre-header: 0x400 vs 0x508) is unresolved",
            "sphe-header-area's 0x9E000000 LMA is outside the 256 MiB DRAM -- "
            "memory-mapped flash window (hypothesis) or an address convention "
            "this phase cannot test",
        ],
    },
    {
        "id": "runtime-entry",
        "title": "Runtime / OS boundaries and entry point",
        "structures": [],
        "status": "unresolved",
        "confidence": "unresolved",
        "established": (
            "nothing: PHASE 05 found zero executable regions and zero exact "
            "instruction anchors in four byte orders, PHASE 02's string census "
            "past the chance ceiling contains only the metadata strings, and no "
            "vector table, ELF header, OS banner or scheduler artefact exists in "
            "any plaintext region"
        ),
        "evidence": ["code-xrefs-zero", "long-string-census"],
        "open_questions": [
            "entry point, exception/interrupt vectors, memory setup, scheduler and "
            "application entry are all gated on decoding a payload (PHASE 04 "
            "blocker) -- the ranked candidates live in the entry_points record "
            "of this report",
        ],
    },
    {
        "id": "update-path-metadata",
        "title": "Update/recovery path: metadata present, consumer unknown",
        "structures": ["metadata-block-1", "sphe-header-area"],
        "status": "partial",
        "confidence": "confirmed (data) / unresolved (behaviour)",
        "established": (
            "two byte-identical length-prefixed copies of the upgrade metadata "
            "(tftp://cdtftp01/user name/rom_net_upgrade.bin, demo_1500, "
            "demo_1500@sunmedia) exist at 0x7F01E and 0xCBA102, each preceded by "
            "a u16 length of 0x4B that matches the block exactly"
        ),
        "evidence": [
            "metadata-copies-identical",
            "anchor-occurrence-counts",
            "long-string-census",
        ],
        "open_questions": [
            "no code reference to either copy exists in the stored bytes (there is "
            "no code); whether the URL is a boot parameter, a download endpoint or "
            "unused data is unresolved -- the host and tokens are recorded as "
            "strings only, never as live credentials",
        ],
    },
)

#: Entry-point candidates, ranked exactly as PHASE 02 §4 left them, now with
#: the PHASE 05 negative attached.
ENTRY_POINT_CANDIDATES: tuple[dict[str, object], ...] = (
    {
        "rank": 1,
        "candidate": "SoC boot ROM -> first-stage loader outside this image",
        "confidence": "hypothesis",
        "evidence": (
            "the image carries no reset vector and no ELF/loader semantics; a "
            "boot path must exist somewhere this package does not store"
        ),
    },
    {
        "rank": 2,
        "candidate": "payload-1 at 0x8FF00000 (identity load ratio 1.000, top-of-DRAM window)",
        "confidence": "hypothesis",
        "evidence": (
            "PHASE 02 §7.3: not size-altering on load, small (90,000 B), "
            "block-structured -- the prime first-stage candidate"
        ),
    },
    {
        "rank": 3,
        "candidate": "payload-3 at 0x80010000 (main-body candidate at DRAM +64 KiB)",
        "confidence": "hypothesis",
        "evidence": (
            "PHASE 02 §7.1: largest header payload (1,559,640 B stored / "
            "0x3E5538 unpacked) at the conventional kernel base"
        ),
    },
)

#: OS/runtime candidates -- none is supported by artifact evidence.
OS_CANDIDATES: tuple[dict[str, object], ...] = (
    {
        "candidate": "proprietary Sunplus RTOS/kernel",
        "confidence": "unresolved",
        "evidence": "no banner, path or service string exists past the chance ceiling",
    },
    {
        "candidate": "eCos",
        "confidence": "unresolved (external only)",
        "evidence": (
            "a 2012 forum post guesses eCos for a sibling SPHE1502 product -- "
            "external context about another device, not evidence about this image "
            "(PHASE 02 §3.2)"
        ),
    },
    {
        "candidate": "bare-metal application",
        "confidence": "unresolved",
        "evidence": "equally consistent with the absence of any OS identifier",
    },
)

# --------------------------------------------------------------------------- #
# Module map: one curated row per carved region.
#
# Each row is an *observation with a confidence*, and the check
# ``module-map-verdicts-match-phase04`` proves the row describes the region
# PHASE 03/04 actually carved.  Nothing here claims a receiver function
# without a reference that supports it (PLAN.md rule 3).
# --------------------------------------------------------------------------- #

MODULE_ROWS: dict[str, dict[str, str]] = {
    "head-block-1": {
        "role": (
            "pre-descriptor payload: the first 792 bytes after the 8-byte zero "
            "lead-in; bounded by a zero run, not referenced by any structure"
        ),
        "category": "unresolved (container/first-stage candidate)",
        "confidence": "unresolved",
        "evidence": "PHASE 03/04: undetermined encoding; pointer scan: 0 references",
        "requirement": "decode the transform (PHASE 04 blocker), then read strings/xrefs",
    },
    "head-block-2": {
        "role": (
            "encoded block-structured region carrying the 0x30-stride repeated-"
            "block table (PATTERN_B, 37 occurrences)"
        ),
        "category": "configuration / record-table candidate",
        "confidence": "hypothesis",
        "evidence": "PHASE 02 §6.1: 32 of 36 PATTERN_B gaps are exactly 0x30 bytes",
        "requirement": "key (PHASE 04) -> disassemble (PHASE 05/07) -> attribute by xrefs",
    },
    "config-area": {
        "role": (
            "encoded structured region (32 KiB) with 953 PATTERN_A blocks; the "
            "name comes from PHASE 03's carving, not from a code reference"
        ),
        "category": "configuration candidate",
        "confidence": "hypothesis",
        "evidence": "PHASE 03: structured (chi2 106,475) + PHASE 04: ECB-enciphered",
        "requirement": "key (PHASE 04) -> disassemble -> attribute by xrefs",
    },
    "descriptor-record@0x0010000": {
        "role": "assembly index entry -- chain head; declares payload-1 (0x10400, LMA 0x8FF00000)",
        "category": "container / index structures",
        "confidence": "probable",
        "evidence": "PHASE 01 §4 chain + this phase's pointer scan (3 attributed hits)",
        "requirement": "none for the structure; its digest field stays unresolved (PHASE 04 §3.2)",
    },
    "payload-1": {
        "role": (
            "descriptor-addressed module; stored == unpacked (ratio 1.000) at "
            "LMA 0x8FF00000, the top 1 MiB of the DRAM map"
        ),
        "category": "first-stage runtime / loader candidate",
        "confidence": "hypothesis",
        "evidence": "PHASE 02 §7.3 identity ratio + top-of-memory window + block structure; PHASE 04: ECB-enciphered",
        "requirement": "decode (ECB key) -> entry-point/vector analysis in PHASE 05/07",
    },
    "descriptor-record@0x0026400": {
        "role": "assembly index entry; declares payload-2 plus sub-entry mid-payload",
        "category": "container / index structures",
        "confidence": "probable",
        "evidence": "PHASE 01 §4 chain + sub-entry parse (1 populated slot of 5)",
        "requirement": "none for the structure; digest field unresolved (PHASE 04)",
    },
    "payload-2": {
        "role": "descriptor-addressed module; 2.249x packed at LMA 0x81600000 (physical 0x01600000)",
        "category": "application module candidate -- function unresolved",
        "confidence": "unresolved",
        "evidence": "PHASE 02 §7.1 LMA reading; PHASE 04: undetermined encoding",
        "requirement": "decode (PHASE 04 blocker) -> disassemble -> attribute by xrefs",
    },
    "mid-payload": {
        "role": (
            "sub-entry-addressed module (record 2 slot 0); 2.525x packed at "
            "LMA 0x816B8B40, 0x896E0 bytes past the end of payload-2's window"
        ),
        "category": "application module candidate -- function unresolved",
        "confidence": "unresolved",
        "evidence": "sub-entry +0x0C/+0x14 fields re-derived this phase; PHASE 04: undetermined encoding",
        "requirement": "decode (PHASE 04 blocker) -> disassemble -> attribute by xrefs",
    },
    "loader-record": {
        "role": (
            "plaintext loader pointer table: +0x08 -> descriptor record 1, "
            "+0x38/+0x4C -> record 3; carries the shared 12-byte build stamp "
            "(2025-03-24 17:07:47 reading)"
        ),
        "category": "boot / update loader index (structure confirmed)",
        "confidence": "probable",
        "evidence": "PHASE 02 E17 + this phase's attributed pointer hits (3)",
        "requirement": "the component that reads it is inside an encoded payload",
    },
    "metadata-block-1": {
        "role": (
            "upgrade-metadata copy 1: u16 length 0x4B + NUL-terminated "
            "URL / token / identity strings (byte-identical to copy 2)"
        ),
        "category": "update / recovery metadata",
        "confidence": "probable",
        "evidence": "PHASE 01 §6 field-by-field comparison + this phase's copy check",
        "requirement": "the consumer of the metadata is code this image does not expose",
    },
    "descriptor-record@0x0080000": {
        "role": (
            "assembly index entry with the 77-slot sub-entry table; declares "
            "payload-3, bulk-tail, pre-header and sphe-header-area"
        ),
        "category": "container / index structures",
        "confidence": "probable",
        "evidence": "PHASE 01 §4 chain + sub-entry parse (3 populated slots of 77)",
        "requirement": "none for the structure; digest fields unresolved (PHASE 04)",
    },
    "payload-3": {
        "role": (
            "largest header payload; 2.619x packed at LMA 0x80010000 "
            "(physical 0x00010000, DRAM +64 KiB)"
        ),
        "category": "main application candidate",
        "confidence": "hypothesis",
        "evidence": "PHASE 02 §7.1/§7.2 size + conventional base; PHASE 04: undetermined encoding",
        "requirement": "decode (PHASE 04 blocker) -> entry-point and module split in PHASE 05/07",
    },
    "bulk-tail": {
        "role": (
            "largest sub-entry module: 11,251,304 B stored -> 62,712,528 B "
            "unpacked at LMA 0x81EBC170; its unpacked extent ends exactly at "
            "pre-header's LMA"
        ),
        "category": "largest content module candidate -- function unresolved",
        "confidence": "unresolved",
        "evidence": "sub-entry fields + the exact window tiling re-derived this phase; PHASE 04: undetermined encoding",
        "requirement": "decode (PHASE 04 blocker) -> disassemble -> attribute by xrefs",
    },
    "pre-header": {
        "role": (
            "small sub-entry region before the platform header: 0x508 B stored "
            "with 0x400 declared unpacked (the only window whose declared "
            "unpacked size is smaller than its stored size)"
        ),
        "category": "structure / staging page candidate",
        "confidence": "unresolved",
        "evidence": "PHASE 03: 61-block PATTERN_A run, 68.6% 0xFF bytes; PHASE 04: ECB",
        "requirement": "key (PHASE 04) -> disassemble -> attribute by xrefs",
    },
    "sphe-header-area": {
        "role": (
            "SPHE15 platform header + upgrade-metadata copy 2; also "
            "sub-entry-addressed at LMA 0x9E000000 (outside the 256 MiB DRAM)"
        ),
        "category": "platform header / update metadata",
        "confidence": "probable",
        "evidence": "PHASE 01/02 header parse + sub-entry slot 76 re-derived this phase",
        "requirement": "the meaning of the 0x9E000000 address and the header's unknown dwords",
    },
    "container-trailer": {
        "role": "'!BCV' + big-endian CRC-32 over [0x0, size-16) -- verifies against every preceding byte",
        "category": "integrity / packaging",
        "confidence": "confirmed",
        "evidence": "PHASE 01 §7 + this phase's trailer re-verification",
        "requirement": "none",
    },
}

#: The category ledger PLAN.md's PHASE 06 tasks ask about, plus the
#: structural categories the bytes do support.  ``status`` vocabulary:
#: ``attributed`` (reference evidence exists now), ``candidate-only``
#: (a plausible region exists but no reference proves it), and
#: ``not-attributable-yet`` (nothing in the stored bytes speaks to it).
CATEGORY_LEDGER: tuple[dict[str, str], ...] = (
    {
        "category": "container / index structures",
        "status": "attributed",
        "candidates": "descriptor-record@0x0010000, descriptor-record@0x0026400, descriptor-record@0x0080000",
        "confidence": "probable",
        "evidence": "chain pointers, payload fields and sub-entry tables all parse and cross-check",
        "requirement": "none (structure); the record digest fields stay unresolved",
    },
    {
        "category": "integrity / packaging",
        "status": "attributed",
        "candidates": "container-trailer",
        "confidence": "confirmed",
        "evidence": "CRC-32 re-verified over [0x0, size-16) this phase",
        "requirement": "none",
    },
    {
        "category": "platform header",
        "status": "attributed",
        "candidates": "sphe-header-area",
        "confidence": "probable",
        "evidence": "SPHE15 marker + region-length field + shared build stamp",
        "requirement": "semantics of the +0x04/+0x08 dwords (unresolved since PHASE 01)",
    },
    {
        "category": "update / recovery",
        "status": "metadata-attributed, code path unresolved",
        "candidates": "metadata-block-1, sphe-header-area (copy 2), loader-record",
        "confidence": "probable (metadata) / unresolved (behaviour)",
        "evidence": "two byte-identical upgrade-metadata copies + loader pointer table",
        "requirement": "decode a payload and find the code that reads the metadata",
    },
    {
        "category": "configuration",
        "status": "candidate-only",
        "candidates": "config-area, head-block-2",
        "confidence": "hypothesis",
        "evidence": "structured/encoded regions with record-table shape; no code reference exists",
        "requirement": "key (PHASE 04) -> disassemble -> string/xref attribution",
    },
    {
        "category": "bootloader / runtime initialization",
        "status": "candidate-only",
        "candidates": "payload-1 (first-stage), payload-3 (base)",
        "confidence": "hypothesis",
        "evidence": "identity-ratio top-of-DRAM window; conventional +64 KiB base",
        "requirement": "decode -> locate vectors/entry (PHASE 05/07)",
    },
    {
        "category": "application / receiver functions (aggregate)",
        "status": "candidate-only",
        "candidates": "payload-3, bulk-tail, payload-2, mid-payload",
        "confidence": "unresolved",
        "evidence": "size and layout only -- no functional evidence exists in stored bytes",
        "requirement": "decode -> disassemble -> attribute by string/xref evidence",
    },
    {
        "category": "tuner / demodulator control",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": "no tuner/demod string, table or reference exists in any plaintext region",
        "requirement": "decode a payload, then search its strings/xrefs for tuner control",
    },
    {
        "category": "transport-stream processing",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": "no TS-related plaintext exists above the chance ceiling",
        "requirement": "decode a payload, then search its strings/xrefs",
    },
    {
        "category": "audio / video",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": "no codec/UI string exists in plaintext; payloads are encoded",
        "requirement": "decode a payload, then search its strings/xrefs",
    },
    {
        "category": "user interface",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": "no menu/locale/UI string exists past the chance ceiling (PHASE 02)",
        "requirement": "decode a payload, then search its strings/xrefs",
    },
    {
        "category": "remote control",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": "no IR/RC-related plaintext exists",
        "requirement": "decode a payload, then search its strings/xrefs",
    },
    {
        "category": "storage",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": "no filesystem or storage-driver identifier exists in plaintext",
        "requirement": "decode a payload, then search its strings/xrefs",
    },
    {
        "category": "networking",
        "status": "not-attributable-yet",
        "candidates": "none",
        "confidence": "unresolved",
        "evidence": (
            "the only network-flavoured bytes are the TFTP URL inside the update "
            "metadata -- data, not a networking module"
        ),
        "requirement": "decode a payload, then search its strings/xrefs",
    },
)

# --------------------------------------------------------------------------- #
# The analysis
# --------------------------------------------------------------------------- #


@dataclass
class PointerHit:
    """One aligned little-endian dword in a plaintext structure that equals
    a structural target (region file offset, LMA, or the region-length value)."""

    region: str
    offset: int          # absolute file offset of the dword
    value: int
    target: str          # label of what the value points at
    field: str           # parsed field name, or an observation label
    attributed: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "region": self.region,
            "offset": hexs(self.offset),
            "value": hexs(self.value),
            "target": self.target,
            "field": self.field,
            "attributed": self.attributed,
        }


@dataclass
class Edge:
    """One reference in the structural call graph."""

    source: str
    kind: str
    target: str
    source_offset: int
    field: str
    value: str
    confidence: str
    evidence: str

    def key(self) -> tuple[str, str, str]:
        return (self.source, self.kind, self.target)

    def as_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "kind": self.kind,
            "target": self.target,
            "source_offset": hexs(self.source_offset),
            "field": self.field,
            "value": self.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


#: Edges that must exist for the boot-flow model to stand.  Each is
#: re-derived from the bytes; ``structural-edges-complete`` fails if one is
#: missing.  (source, kind, target)
REQUIRED_EDGES: tuple[tuple[str, str, str], ...] = (
    ("container-trailer", "checksum-covers", "image"),
    ("sphe-header-area", "region-length", "descriptor-record@0x0080000"),
    ("loader-record", "pointer", "descriptor-record@0x0010000"),
    ("loader-record", "pointer", "descriptor-record@0x0080000"),
    ("descriptor-record@0x0010000", "descriptor-next", "descriptor-record@0x0026400"),
    ("descriptor-record@0x0026400", "descriptor-next", "descriptor-record@0x0080000"),
    ("descriptor-record@0x0010000", "descriptor-payload", "payload-1"),
    ("descriptor-record@0x0010000", "load-address", "payload-1"),
    ("descriptor-record@0x0026400", "descriptor-payload", "payload-2"),
    ("descriptor-record@0x0026400", "load-address", "payload-2"),
    ("descriptor-record@0x0026400", "subentry-payload", "mid-payload"),
    ("descriptor-record@0x0026400", "load-address", "mid-payload"),
    ("descriptor-record@0x0080000", "descriptor-payload", "payload-3"),
    ("descriptor-record@0x0080000", "load-address", "payload-3"),
    ("descriptor-record@0x0080000", "subentry-payload", "bulk-tail"),
    ("descriptor-record@0x0080000", "load-address", "bulk-tail"),
    ("descriptor-record@0x0080000", "subentry-payload", "pre-header"),
    ("descriptor-record@0x0080000", "load-address", "pre-header"),
    ("descriptor-record@0x0080000", "subentry-payload", "sphe-header-area"),
    ("descriptor-record@0x0080000", "load-address", "sphe-header-area"),
    ("metadata-block-1", "duplicate-copy", "sphe-header-area"),
    ("sphe-header-area", "duplicate-copy", "metadata-block-1"),
)


class BootFlowAnalysis:
    """PHASE 06 analysis of the baselined image.

    Built on top of a PHASE 05 scan-layer (or deep) analysis: the region
    geometry, addresses, PHASE 04 verdicts and executable flags come from
    there, and this class re-derives every structural fact from the bytes.
    """

    def __init__(
        self,
        data: bytes,
        path: str,
        sha256: str,
        phase05: DisassemblyAnalysis,
    ) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.phase05 = phase05
        self.phase04: dict[str, Phase04Verdict] = phase05.phase04
        self.records: list[RegionRecord] = phase05.records

        # structural state (filled by analyze())
        self.descriptors: list[object] = []
        self.subentries: dict[int, list[SubEntry]] = {}
        self.region_by_offset: dict[int, RegionRecord] = {}
        self.load_windows: list[LoadWindow] = []
        self.trailer: dict[str, object] = {}
        self.sphe15: dict[str, object] = {}
        self.loader: dict[str, object] = {}
        self.metadata: dict[str, object] = {}
        self.anchors: list[dict[str, object]] = []
        self.long_runs: list[dict[str, object]] = []
        self.pointer_xrefs: list[PointerHit] = []
        self.edges: list[Edge] = []
        self.controls: dict[str, object] = {}
        self._check_list: list[dict[str, object]] = []

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "BootFlowAnalysis":
        data = self.data
        self.region_by_offset = region_index(self.records)

        # 1. Descriptor chain + sub-entry tables (structural search).
        self.descriptors = find_descriptors(data)
        for record in self.descriptors:
            offset = int(record.offset)            # type: ignore[attr-defined]
            header_size = int(record.data_offset) - offset  # type: ignore[attr-defined]
            entries, _term, _ff = parse_subentries(data, offset, header_size)
            self.subentries[offset] = entries

        # 2. Load windows from header + sub-entry LMA fields.
        self.load_windows = build_load_windows(
            data, self.descriptors, self.region_by_offset
        )

        # 3. The verified checksum layer.
        self.trailer = self._trailer_dict()

        # 4. Platform header, LOADER record, metadata copies.
        self.sphe15 = self._sphe15_dict()
        self.loader = self._loader_dict()
        self.metadata = self._metadata_dict()

        # 5. Anchor strings and the long-string census.
        self.anchors = self._anchor_dicts()
        self.long_runs = self._long_run_dicts()

        # 6. Pointer scan over every plaintext structure + structural edges.
        targets = self._targets()
        self.pointer_xrefs = self._scan_pointers(targets)
        self.edges = self._build_edges()

        # 7. Controls: planted references must be found, noise must not.
        self.controls = xref_control(targets)

        # 8. Invariants.
        self._check_list = self._build_checks()
        return self

    # -- derived records --------------------------------------------------- #

    def _trailer_dict(self) -> dict[str, object]:
        evidence = trailer_checksum(self.data)
        return {
            "offset": hexs(len(self.data) - 16),
            "algorithm": evidence.algorithm,
            "stored": hexs(evidence.stored) if evidence.stored is not None else None,
            "computed": hexs(evidence.computed),
            "verified": evidence.verified,
            "covers": f"[0x0, {hexs(len(self.data) - 16)})",
            "note": evidence.note,
        }

    def _sphe15_dict(self) -> dict[str, object]:
        base = SPHE15_OFFSET
        region_length = u32(self.data, base + SPHE15_REGION_LENGTH_FIELD)
        stamp = parse_build_stamp(
            self.data[BUILD_STAMP_OFFSETS[0]: BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LEN]
        )
        return {
            "offset": hexs(base),
            "marker": self.data[base: base + 6].decode("ascii", "replace"),
            "dword_04": hexs(u32(self.data, base + 0x04)),
            "magic_08": hexs(u32(self.data, base + 0x08)),
            "region_length_field": hexs(region_length),
            "region_length_span": f"[{hexs(0x80000)}, {hexs(base)})",
            "region_length_matches_span": region_length == base - 0x80000,
            "build_stamp_offset": hexs(BUILD_STAMP_OFFSETS[0]),
            "build_stamp": stamp,
        }

    def _loader_dict(self) -> dict[str, object]:
        base = LOADER_OFFSET
        stamp = parse_build_stamp(
            self.data[BUILD_STAMP_OFFSETS[1]: BUILD_STAMP_OFFSETS[1] + BUILD_STAMP_LEN]
        )
        fields = {
            hexs(relative): hexs(u32(self.data, relative))
            for relative in sorted(LOADER_FIELD_OBSERVATIONS)
        }
        return {
            "offset": hexs(base),
            "length": hexs(LOADER_LENGTH),
            "tag": self.data[base: base + 7].decode("ascii", "replace"),
            "pointer_fields": fields,
            "field_labels": {
                hexs(relative): label
                for relative, label in sorted(LOADER_FIELD_OBSERVATIONS.items())
            },
            "build_stamp_offset": hexs(BUILD_STAMP_OFFSETS[1]),
            "build_stamp": stamp,
        }

    def _metadata_dict(self) -> dict[str, object]:
        url = ANCHORS[0][1]
        occurrences = find_all_offsets(self.data, url)
        copies: list[dict[str, object]] = []
        blocks: list[bytes] = []
        for url_offset in occurrences:
            prefix_offset = url_offset - 2
            declared = int.from_bytes(
                self.data[prefix_offset: prefix_offset + 2], "little"
            )
            block = self.data[url_offset: url_offset + declared]
            blocks.append(block)
            tokens = [part.decode("ascii", "replace") for part in block.split(b"\x00") if part]
            copies.append(
                {
                    "strings_offset": hexs(url_offset),
                    "length_prefix_offset": hexs(prefix_offset),
                    "declared_length": hexs(declared),
                    "block_length": len(block),
                    "tokens": tokens,
                }
            )
        identical = len(blocks) == 2 and blocks[0] == blocks[1]
        return {
            "copies": copies,
            "byte_identical": identical,
            "declared_length_matches": all(
                int(copy["declared_length"], 16) == int(copy["block_length"])
                for copy in copies
            ),
            "strings": [token for token in (copies[0]["tokens"] if copies else [])],
            "consumer": (
                "unresolved -- no code reference exists in the stored bytes "
                "(PHASE 05: zero executable regions)"
            ),
        }

    def _anchor_dicts(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for name, needle, expected, note in ANCHORS:
            offsets = find_all_offsets(self.data, needle)
            out.append(
                {
                    "name": name,
                    "needle": needle.decode("ascii", "replace"),
                    "expected": expected,
                    "count": len(offsets),
                    "occurrences": [
                        {
                            "offset": hexs(offset),
                            "region": self._region_name_at(offset),
                        }
                        for offset in offsets
                    ],
                    "note": note,
                }
            )
        return out

    def _long_run_dicts(self) -> list[dict[str, object]]:
        runs: list[dict[str, object]] = []
        for match in re.finditer(
            rb"[\x20-\x7e]{%d,}" % LONG_RUN_CEILING, self.data
        ):
            runs.append(
                {
                    "offset": hexs(match.start()),
                    "length": match.end() - match.start(),
                    "region": self._region_name_at(match.start()),
                    "text": match.group().decode("ascii", "replace"),
                }
            )
        return runs

    def _region_name_at(self, offset: int) -> str:
        for record in self.records:
            if record.offset <= offset < record.end:
                return record.name
        return "outside-carved-regions"

    # -- pointer scan ------------------------------------------------------ #

    def _targets(self) -> dict[int, str]:
        """Structural pointer targets.  Value 0 is deliberately excluded: a
        zero dword is the NULL/terminator used by every structure in this
        image, never a reference to file offset 0 (head-block-1)."""
        targets: dict[int, str] = {}
        for record in self.records:
            if record.offset == 0:
                # head-block-1 begins at file offset 0; a zero dword is this
                # image's NULL/terminator, never a reference to it.
                continue
            targets[record.offset] = f"region:{record.name}"
        for window in self.load_windows:
            targets[window.lma] = f"lma:{window.region}"
        targets[0x00C3A000] = "sphe15-region-length"
        return targets

    def _plaintext_windows(self) -> list[RegionRecord]:
        """The seven regions PHASE 04 stored as readable plaintext."""
        return [record for record in self.records if record.verdict == "none-plaintext"]

    def _field_labels(self) -> dict[int, str]:
        labels: dict[int, str] = dict(LOADER_FIELD_OBSERVATIONS)
        labels.update(SPHE_FIELD_OBSERVATIONS)
        for record in self.descriptors:
            offset = int(record.offset)            # type: ignore[attr-defined]
            labels[offset + 0x0C] = "descriptor.next_record"
            labels[offset + 0x10] = "descriptor.data_offset"
            labels[offset + 0x18] = "descriptor.field_18 (LMA)"
            for entry in self.subentries[offset]:
                labels[entry.entry_offset + 12] = "subentry.file_off"
                labels[entry.entry_offset + 20] = "subentry.load_addr"
        return labels

    def _scan_pointers(self, targets: dict[int, str]) -> list[PointerHit]:
        labels = self._field_labels()
        hits: list[PointerHit] = []
        for record in self._plaintext_windows():
            chunk = self.data[record.offset: record.end]
            for relative in range(0, len(chunk) - 3, 4):
                value = int.from_bytes(chunk[relative: relative + 4], "little")
                if value == 0 or value not in targets:
                    continue
                absolute = record.offset + relative
                field_name = labels.get(absolute)
                hits.append(
                    PointerHit(
                        region=record.name,
                        offset=absolute,
                        value=value,
                        target=targets[value],
                        field=field_name or "unattributed",
                        attributed=field_name is not None,
                    )
                )
        return hits

    # -- structural edges -------------------------------------------------- #

    def _build_edges(self) -> list[Edge]:
        edges: list[Edge] = []
        by_offset = self.region_by_offset

        # Whole-image checksum (synthetic edge: the trailer *covers* bytes,
        # it does not point at them).
        edges.append(
            Edge(
                source="container-trailer",
                kind="checksum-covers",
                target="image",
                source_offset=len(self.data) - 4,
                field="crc32_be",
                value=str(self.trailer["computed"]),
                confidence="confirmed",
                evidence="trailer-crc-verifies",
            )
        )

        # Platform-header region length.
        edges.append(
            Edge(
                source="sphe-header-area",
                kind="region-length",
                target="descriptor-record@0x0080000",
                source_offset=SPHE15_OFFSET + SPHE15_REGION_LENGTH_FIELD,
                field="sphe15.+0x0C",
                value=str(self.sphe15["region_length_field"]),
                confidence="probable",
                evidence="sphe15-region-length-field",
            )
        )

        # LOADER pointer fields (attributed by the observation table).
        for relative, label in sorted(LOADER_FIELD_OBSERVATIONS.items()):
            value = u32(self.data, relative)
            target_record = by_offset.get(value)
            if target_record is None:
                continue
            edges.append(
                Edge(
                    source="loader-record",
                    kind="pointer",
                    target=target_record.name,
                    source_offset=relative,
                    field=label,
                    value=hexs(value),
                    confidence="probable",
                    evidence="loader-record-pointer-fields",
                )
            )

        # Descriptor chain, payloads, load addresses, sub-entries.
        for record in self.descriptors:
            offset = int(record.offset)            # type: ignore[attr-defined]
            source_name = by_offset[offset].name
            next_offset = int(record.next_record)  # type: ignore[attr-defined]
            if next_offset:
                edges.append(
                    Edge(
                        source=source_name,
                        kind="descriptor-next",
                        target=by_offset[next_offset].name,
                        source_offset=offset + 0x0C,
                        field="descriptor.next_record",
                        value=hexs(next_offset),
                        confidence="probable",
                        evidence="descriptor-chain-verified",
                    )
                )
            payload_offset = int(record.data_offset)  # type: ignore[attr-defined]
            payload_name = by_offset[payload_offset].name
            edges.append(
                Edge(
                    source=source_name,
                    kind="descriptor-payload",
                    target=payload_name,
                    source_offset=offset + 0x10,
                    field="descriptor.data_offset",
                    value=hexs(payload_offset),
                    confidence="probable",
                    evidence="descriptor-chain-verified",
                )
            )
            edges.append(
                Edge(
                    source=source_name,
                    kind="load-address",
                    target=payload_name,
                    source_offset=offset + 0x18,
                    field="descriptor.field_18 (LMA)",
                    value=hexs(int(record.field18)),  # type: ignore[attr-defined]
                    confidence="probable",
                    evidence="load-windows-seven",
                )
            )
            for entry in self.subentries[offset]:
                if not entry.is_nonempty:
                    continue
                target_name = by_offset[entry.file_off].name
                edges.append(
                    Edge(
                        source=source_name,
                        kind="subentry-payload",
                        target=target_name,
                        source_offset=entry.entry_offset + 12,
                        field="subentry.file_off",
                        value=hexs(entry.file_off),
                        confidence="probable",
                        evidence="descriptor-addressed-payloads",
                    )
                )
                edges.append(
                    Edge(
                        source=source_name,
                        kind="load-address",
                        target=target_name,
                        source_offset=entry.entry_offset + 20,
                        field="subentry.load_addr",
                        value=hexs(entry.load_addr),
                        confidence="probable",
                        evidence="load-windows-seven",
                    )
                )

        # The two metadata copies reference each other by content equality.
        if self.metadata.get("byte_identical"):
            for source, target in (
                ("metadata-block-1", "sphe-header-area"),
                ("sphe-header-area", "metadata-block-1"),
            ):
                edges.append(
                    Edge(
                        source=source,
                        kind="duplicate-copy",
                        target=target,
                        source_offset=(
                            0x7F01E if source == "metadata-block-1" else 0xCBA102
                        ),
                        field="metadata string block (0x4B bytes)",
                        value="byte-identical",
                        confidence="confirmed",
                        evidence="metadata-copies-identical",
                    )
                )
        return edges

    # -- code references (empty by evidence) -------------------------------- #

    def code_reference_summary(self) -> dict[str, object]:
        executable = [record for record in self.records if record.executable]
        return {
            "scanned_regions": len(executable),
            "hits": [],
            "reason": (
                "PHASE 05: 0 of 16 regions are executable code (3,289,531 words "
                "censused, zero exact MIPS/ARM anchors in four byte orders). With "
                "no code bytes there is no call edge to extract; the structural "
                "graph in call-graph.json is the only reference graph the stored "
                "bytes support."
            ),
            "phase05_evidence": {
                "executable_regions": self.phase05.summary()["executable_regions"],
                "words_censused": self.phase05.summary()["words_censused"],
                "exact_anchor_hits": self.phase05.summary()["exact_anchor_hits"],
            },
        }

    # -- checks ------------------------------------------------------------ #

    def _add(
        self,
        out: list[dict[str, object]],
        name: str,
        expected: object,
        observed: object,
        passed: bool,
        note: str = "",
    ) -> None:
        out.append(
            {
                "check": name,
                "expected": expected,
                "observed": observed,
                "passed": bool(passed),
                **({"note": note} if note else {}),
            }
        )

    def _build_checks(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        data = self.data

        # -- descriptor chain -------------------------------------------- #
        offsets = [int(record.offset) for record in self.descriptors]  # type: ignore[attr-defined]
        self._add(
            out, "descriptor-chain-three-records",
            "0x0010000, 0x0026400, 0x0080000",
            ", ".join(hexs(offset) for offset in offsets),
            offsets == [0x10000, 0x26400, 0x80000],
        )
        from .container import verify_descriptor_chain

        chain = verify_descriptor_chain(self.descriptors, data)  # type: ignore[arg-type]
        failed = [entry for entry in chain if not entry["verified"]]
        self._add(
            out, "descriptor-chain-verified",
            f"{len(chain)} chain/payload tests",
            f"{len(chain) - len(failed)}/{len(chain)} passed",
            not failed,
        )

        slots = [len(self.subentries[int(record.offset)]) for record in self.descriptors]  # type: ignore[attr-defined]
        nonempty = sum(
            1
            for entries in self.subentries.values()
            for entry in entries
            if entry.is_nonempty
        )
        self._add(
            out, "subentry-tables-parse",
            "slots 0 + 5 + 77, 4 populated",
            f"slots {' + '.join(str(slot) for slot in slots)}, {nonempty} populated",
            slots == [0, 5, 77] and nonempty == 4,
        )

        header_payloads = len(self.descriptors)
        self._add(
            out, "descriptor-addressed-payloads",
            "7 (3 header + 4 sub-entry)",
            f"{header_payloads + nonempty} ({header_payloads} header + {nonempty} sub-entry)",
            header_payloads + nonempty == 7,
        )

        # -- load windows --------------------------------------------------- #
        self._add(
            out, "load-windows-seven",
            "7 windows, one per descriptor-addressed region",
            f"{len(self.load_windows)}: {', '.join(window.region for window in self.load_windows)}",
            len(self.load_windows) == 7
            and {window.region for window in self.load_windows}
            == {record.name for record in self.records if record.load_addr is not None},
        )
        ordered = sorted(self.load_windows, key=lambda window: window.lma)
        overlaps = [
            (first.region, second.region)
            for first, second in zip(ordered, ordered[1:])
            if first.end > second.lma
        ]
        self._add(
            out, "load-windows-non-overlapping",
            "0 overlapping pairs (touching allowed)",
            f"{len(overlaps)} overlaps",
            not overlaps,
        )
        by_region = {window.region: window for window in self.load_windows}
        first, second = TILING_PAIR
        tiling = by_region[first].end == by_region[second].lma
        self._add(
            out, "load-windows-bulk-tail-tiles-pre-header",
            f"{first} extent ends at {second} LMA = "
            f"0x{by_region[second].lma:08X}",
            f"0x{by_region[first].end:08X}",
            tiling,
        )
        outside = [window.region for window in ordered if not window.fits_dram]
        in_dram = [window.region for window in ordered if window.fits_dram]
        sphe = by_region.get("sphe-header-area")
        self._add(
            out, "load-windows-dram-fit",
            "6/7 windows inside the 256 MiB DRAM; sphe-header-area "
            "(0x9E000000) recorded outside",
            f"{len(in_dram)}/7 inside; outside: {', '.join(outside) or 'none'}",
            len(in_dram) == 6
            and outside == ["sphe-header-area"]
            and sphe is not None and sphe.physical == 0x1E000000,
        )

        # -- integrity / header -------------------------------------------- #
        self._add(
            out, "trailer-crc-verifies",
            "CRC-32 over [0x0, size-16) equals the stored big-endian field",
            f"stored={self.trailer['stored']} computed={self.trailer['computed']}",
            bool(self.trailer["verified"]),
        )
        self._add(
            out, "sphe15-region-length-field",
            "0x00C3A000 == 0x0CBA000 - 0x0080000",
            str(self.sphe15["region_length_field"]),
            bool(self.sphe15["region_length_matches_span"]),
        )
        marker_hits = find_all_offsets(data, b"SPHE15")
        self._add(
            out, "sphe15-marker-unique",
            "exactly one SPHE15 marker at 0x0CBA000",
            f"{len(marker_hits)} at {', '.join(hexs(hit) for hit in marker_hits)}",
            marker_hits == [SPHE15_OFFSET],
        )

        # -- loader / metadata / stamps ------------------------------------- #
        expected_loader = {
            hexs(LOADER_OFFSET + 0x08): hexs(0x10000),
            hexs(LOADER_OFFSET + 0x38): hexs(0x80000),
            hexs(LOADER_OFFSET + 0x4C): hexs(0x80000),
        }
        self._add(
            out, "loader-record-pointer-fields",
            " + ".join(f"{key}={value}" for key, value in expected_loader.items()),
            " + ".join(
                f"{key}={value}"
                for key, value in self.loader["pointer_fields"].items()  # type: ignore[union-attr]
            ),
            self.loader["pointer_fields"] == expected_loader,  # type: ignore[union-attr]
        )
        stamp_a = data[BUILD_STAMP_OFFSETS[0]: BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LEN]
        stamp_b = data[BUILD_STAMP_OFFSETS[1]: BUILD_STAMP_OFFSETS[1] + BUILD_STAMP_LEN]
        stamp = self.sphe15["build_stamp"]  # type: ignore[assignment]
        self._add(
            out, "build-stamp-shared",
            "equal 12-byte stamps reading 2025-03-24 17:07:47",
            f"equal={stamp_a == stamp_b} iso={stamp.get('iso_reading')}",  # type: ignore[union-attr]
            stamp_a == stamp_b
            and stamp.get("iso_reading") == "2025-03-24 17:07:47",  # type: ignore[union-attr]
        )
        self._add(
            out, "metadata-copies-identical",
            "2 copies, byte-identical 0x4B-byte blocks with matching prefixes",
            f"copies={len(self.metadata['copies'])} "  # type: ignore[arg-type]
            f"identical={self.metadata['byte_identical']} "  # type: ignore[arg-type]
            f"prefix_ok={self.metadata['declared_length_matches']}",  # type: ignore[arg-type]
            len(self.metadata["copies"]) == 2  # type: ignore[arg-type]
            and bool(self.metadata["byte_identical"])  # type: ignore[arg-type]
            and bool(self.metadata["declared_length_matches"]),  # type: ignore[arg-type]
        )

        # -- strings -------------------------------------------------------- #
        anchor_failures = [
            f"{anchor['name']}={anchor['count']} (expected {anchor['expected']})"
            for anchor in self.anchors
            if anchor["count"] != anchor["expected"]
        ]
        self._add(
            out, "anchor-occurrence-counts",
            ", ".join(f"{name} x{count}" for name, _n, count, _t in ANCHORS),
            ", ".join(f"{anchor['name']} x{anchor['count']}" for anchor in self.anchors)
            if not anchor_failures else "; ".join(anchor_failures),
            not anchor_failures,
        )
        long_offsets = {run["offset"] for run in self.long_runs}
        expected_long = {"0x007F01E", "0x007F056", "0x0CBA102", "0x0CBA13A"}
        self._add(
            out, "long-string-census",
            f"{EXPECTED_LONG_RUNS} runs >= {LONG_RUN_CEILING} chars, all inside the metadata blocks",
            f"{len(self.long_runs)} at {', '.join(sorted(long_offsets))}",
            len(self.long_runs) == EXPECTED_LONG_RUNS and long_offsets == expected_long,
        )

        # -- pointer scan + edges ------------------------------------------- #
        unattributed = [hit for hit in self.pointer_xrefs if not hit.attributed]
        self._add(
            out, "pointer-xrefs-all-attributed",
            "every aligned target dword in a plaintext structure names a parsed field "
            f"({len(self.pointer_xrefs)} hits)",
            f"{len(self.pointer_xrefs)} hits, {len(unattributed)} unattributed",
            len(self.pointer_xrefs) == 20 and not unattributed,
        )
        edge_keys = {edge.key() for edge in self.edges}
        missing = [key for key in REQUIRED_EDGES if key not in edge_keys]
        self._add(
            out, "structural-edges-complete",
            f"{len(REQUIRED_EDGES)} required edges present",
            f"{len(REQUIRED_EDGES) - len(missing)}/{len(REQUIRED_EDGES)}; "
            f"graph has {len(self.edges)} edges total",
            not missing,
            note="missing: " + ", ".join(str(key) for key in missing) if missing else "",
        )
        code = self.code_reference_summary()
        self._add(
            out, "code-xrefs-zero",
            "0 executable regions -> 0 code references",
            f"scanned={code['scanned_regions']} hits={len(code['hits'])}",  # type: ignore[arg-type]
            code["scanned_regions"] == 0 and not code["hits"],  # type: ignore[index]
        )
        self._add(
            out, "xref-positive-control",
            "planted pointer 0x0010400 at +0x08 and planted anchor at +0x20 are found",
            f"pointer_found={self.controls['positive']['pointer_found']} "  # type: ignore[index]
            f"anchor_found={self.controls['positive']['anchor_found']}",  # type: ignore[index]
            bool(self.controls["positive"]["pointer_found"])  # type: ignore[index]
            and bool(self.controls["positive"]["anchor_found"]),  # type: ignore[index]
        )
        self._add(
            out, "xref-negative-control",
            "deterministic 4 KiB noise yields 0 pointer and 0 anchor hits",
            f"pointer_hits={self.controls['negative']['pointer_hits']} "  # type: ignore[index]
            f"anchor_hits={self.controls['negative']['anchor_hits']}",  # type: ignore[index]
            bool(self.controls["negative"]["clean"]),  # type: ignore[index]
        )

        # -- module map ------------------------------------------------------ #
        row_names = sorted(MODULE_ROWS)
        region_names = sorted(record.name for record in self.records)
        self._add(
            out, "module-map-covers-regions",
            f"{len(region_names)} rows, one per carved region",
            f"{len(row_names)} rows; "
            f"missing={sorted(set(region_names) - set(row_names)) or 'none'}; "
            f"extra={sorted(set(row_names) - set(region_names)) or 'none'}",
            row_names == region_names,
        )
        verdict_mismatch = [
            record.name
            for record in self.records
            if not self._row_describes_verdict(record)
        ]
        self._add(
            out, "module-map-verdicts-match-phase04",
            "every module row is consistent with the region's PHASE 04 verdict "
            "(encoded rows mention the encoding, plaintext rows never claim one)",
            f"{len(self.records) - len(verdict_mismatch)}/{len(self.records)} consistent",
            not verdict_mismatch,
        )
        required_categories = {
            "tuner / demodulator control",
            "transport-stream processing",
            "audio / video",
            "user interface",
            "remote control",
            "storage",
            "networking",
            "update / recovery",
            "configuration",
        }
        ledger_categories = {row["category"] for row in CATEGORY_LEDGER}
        missing_categories = sorted(required_categories - ledger_categories)
        incomplete = [
            row["category"]
            for row in CATEGORY_LEDGER
            if not row.get("status") or not row.get("requirement")
        ]
        self._add(
            out, "category-ledger-complete",
            "all 9 PLAN.md receiver-function categories + structural rows, each with "
            "status and requirement",
            f"{len(CATEGORY_LEDGER)} rows; missing={missing_categories or 'none'}; "
            f"incomplete={incomplete or 'none'}",
            not missing_categories and not incomplete,
        )
        stage_ids = [stage["id"] for stage in STAGES]
        incomplete_stages = [
            stage["id"]
            for stage in STAGES
            if not stage.get("evidence") or not stage.get("confidence")
            or stage.get("status") not in ("established", "partial", "unresolved")
        ]
        self._add(
            out, "stage-model-complete",
            "7 stages, each with status, confidence and verifying checks",
            f"{len(stage_ids)} stages; incomplete={incomplete_stages or 'none'}",
            len(stage_ids) == 7 and not incomplete_stages,
        )

        # -- consumed products ------------------------------------------------ #
        self._add(
            out, "phase04-verdicts-consumed",
            "16 committed PHASE 04 verdicts drive the module map",
            f"{len(self.phase04)} verdicts",
            len(self.phase04) == len(self.records) == 16,
            note="scan fails loudly if reports/transform-pipeline.json is missing",
        )
        self._add(
            out, "phase05-product-consumed",
            "committed executable map: 16 regions, 0 executable",
            f"{self.phase05.summary()['regions']} regions, "
            f"{self.phase05.summary()['executable_regions']} executable",
            self.phase05.summary()["regions"] == 16
            and self.phase05.summary()["executable_regions"] == 0,
            note="the no-code fact that makes the code call graph empty comes from PHASE 05",
        )
        return out

    def _row_describes_verdict(self, record: RegionRecord) -> bool:
        """A row may not contradict the region's PHASE 04 verdict.

        Encoded regions must mention their encoding in the row text (so no
        encoded region is described as bare structure), and plaintext rows
        must never claim an encryption that PHASE 04 did not find.
        """
        row = MODULE_ROWS.get(record.name)
        if row is None:
            return False
        blob = f"{row['role']} {row['evidence']}".lower()
        if record.verdict in ("ecb-block-cipher", "undetermined-encoded"):
            return any(
                keyword in blob
                for keyword in ("encod", "ecb", "undetermined", "pattern_a",
                                "pattern_b", "packed")
            )
        return "encrypted" not in blob

    # -- product dictionaries ---------------------------------------------- #

    def summary(self) -> dict[str, object]:
        statuses = [str(stage["status"]) for stage in STAGES]
        checks = self._check_list
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "stages": len(STAGES),
            "stages_established": statuses.count("established"),
            "stages_partial": statuses.count("partial"),
            "stages_unresolved": statuses.count("unresolved"),
            "descriptor_records": len(self.descriptors),
            "subentry_slots": sum(len(entries) for entries in self.subentries.values()),
            "subentries_populated": sum(
                1 for entries in self.subentries.values()
                for entry in entries if entry.is_nonempty
            ),
            "descriptor_addressed_payloads": len(self.load_windows),
            "load_windows_in_dram": sum(1 for w in self.load_windows if w.fits_dram),
            "structural_edges": len(self.edges),
            "pointer_xrefs": len(self.pointer_xrefs),
            "code_xrefs": 0,
            "anchor_strings": len(self.anchors),
            "long_string_runs": len(self.long_runs),
            "executable_regions": self.phase05.summary()["executable_regions"],
            "entry_point": "unresolved",
            "os_runtime": "unresolved",
            "module_rows": len(MODULE_ROWS),
            "categories": len(CATEGORY_LEDGER),
            "checks_passed": sum(1 for check in checks if check["passed"]),
            "checks_total": len(checks),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/boot-flow/v1",
            "phase": PHASE,
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "summary": self.summary(),
            "stages": list(STAGES),
            "structures": {
                "descriptor_chain": [
                    {
                        **record.as_dict(),  # type: ignore[attr-defined]
                        "subentry_slots": len(self.subentries[int(record.offset)]),  # type: ignore[attr-defined]
                        "subentries_populated": [
                            entry.as_dict()
                            for entry in self.subentries[int(record.offset)]  # type: ignore[attr-defined]
                            if entry.is_nonempty
                        ],
                    }
                    for record in self.descriptors
                ],
                "loader_record": self.loader,
                "sphe15_header": self.sphe15,
                "metadata": self.metadata,
                "trailer": self.trailer,
            },
            "load_windows": [window.as_dict() for window in self.load_windows],
            "entry_points": {
                "status": "unresolved",
                "why": (
                    "PHASE 05: zero executable regions, zero exact instruction "
                    "anchors in four byte orders; no vector table, ELF header or "
                    "entry symbol exists in any plaintext region"
                ),
                "candidates": list(ENTRY_POINT_CANDIDATES),
                "requirement": (
                    "decode a payload (PHASE 04 blocker), then locate a vector "
                    "table or entry symbol in PHASE 05/07"
                ),
            },
            "os_runtime": {
                "status": "unresolved",
                "candidates": list(OS_CANDIDATES),
                "negative_evidence": (
                    "PHASE 02 string census past the chance ceiling contains only "
                    "the metadata strings; PHASE 05: no code; no Linux/eCos/ThreadX/"
                    "u-boot banner, path or service identifier exists in plaintext"
                ),
                "requirement": (
                    "decode a payload, then identify the OS from its strings, "
                    "system-call patterns or scheduler code"
                ),
            },
            "update_path": {
                "metadata": self.metadata,
                "loader_record": {
                    "offset": self.loader["offset"],  # type: ignore[index]
                    "pointer_fields": self.loader["pointer_fields"],  # type: ignore[index]
                },
                "code_references": self.code_reference_summary(),
                "status": (
                    "metadata confirmed as data; the consumer, download behaviour "
                    "and any credential semantics are unresolved -- the URL host "
                    "and tokens are recorded as strings only, never as live "
                    "credentials or reachable services"
                ),
            },
            "evidence": self.evidence_ledger(),
            "checks": checks_list(self._check_list),
        }

    def evidence_ledger(self) -> list[dict[str, str]]:
        return [
            {
                "id": "E01",
                "offsets": "0x0CBC000",
                "observation": "CRC-32 over [0x0, size-16) equals the stored big-endian trailer field",
                "reading": "the image is validated as a whole by a consumer outside this package",
                "confidence": "confirmed",
                "method": "check trailer-crc-verifies",
            },
            {
                "id": "E02",
                "offsets": "0x0010000, 0x0026400, 0x0080000",
                "observation": "three records chained by +0x0C next-pointers, each with payload/length/LMA fields; 82 sub-entry slots, 4 populated",
                "reading": "a single assembly index describes seven descriptor-addressed modules",
                "confidence": "probable",
                "method": "checks descriptor-chain-*, subentry-tables-parse, descriptor-addressed-payloads",
            },
            {
                "id": "E03",
                "offsets": "0x0054A78+0x08, +0x38, +0x4C",
                "observation": "three little-endian dwords equal descriptor record offsets 0x10000/0x80000/0x80000",
                "reading": "the LOADER record is a pointer table into the assembly index",
                "confidence": "probable",
                "method": "check loader-record-pointer-fields + pointer-xrefs-all-attributed",
            },
            {
                "id": "E04",
                "offsets": "0x0CBA000+0x0C",
                "observation": "0x00C3A000 == 0x0CBA000 - 0x0080000 exactly",
                "reading": "the platform header declares the span from descriptor record 3 to itself",
                "confidence": "probable",
                "method": "check sphe15-region-length-field",
            },
            {
                "id": "E05",
                "offsets": "0x0CBA010, 0x0054A8E",
                "observation": "identical 12-byte build stamps reading 2025-03-24 17:07:47 under the u16-year reading",
                "reading": "header and LOADER record come from one build, two days before the public release",
                "confidence": "probable (reading) / confirmed (equality)",
                "method": "check build-stamp-shared",
            },
            {
                "id": "E06",
                "offsets": "0x007F01E, 0x0CBA102",
                "observation": "two byte-identical 0x4B-byte NUL-string blocks with matching u16 length prefixes",
                "reading": "the upgrade metadata is stored twice from different contexts (the dwords before the prefixes differ)",
                "confidence": "confirmed",
                "method": "check metadata-copies-identical",
            },
            {
                "id": "E07",
                "offsets": "7 load windows",
                "observation": "bulk-tail's unpacked extent [0x81EBC170, 0x85D67400) ends exactly at pre-header's LMA; six of seven windows fit the 256 MiB DRAM",
                "reading": "the LMA/unpacked fields describe a coherent runtime layout, not arbitrary values",
                "confidence": "probable",
                "method": "checks load-windows-bulk-tail-tiles-pre-header, load-windows-dram-fit, load-windows-non-overlapping",
            },
            {
                "id": "E08",
                "offsets": "0x0CBA000 sub-entry LMA",
                "observation": "sphe-header-area's LMA 0x9E000000 maps to physical 0x1E000000 -- beyond the 256 MiB DRAM",
                "reading": "outside-DRAM address: memory-mapped flash window (hypothesis) or a foreign address convention",
                "confidence": "confirmed (arithmetic) / unresolved (semantics)",
                "method": "check load-windows-dram-fit",
            },
            {
                "id": "E09",
                "offsets": "all plaintext structures",
                "observation": "20 aligned target dwords, every one attributable to a parsed field; zero in metadata/trailer windows",
                "reading": "the reference graph is fully accounted for -- no stray pointers hide in plaintext",
                "confidence": "confirmed",
                "method": "check pointer-xrefs-all-attributed + controls",
            },
            {
                "id": "E10",
                "offsets": "whole image",
                "observation": "anchor counts: URL x2, identity x2, token x4, SPHE15 x1, LOADER x1, !BCV x1; exactly 4 runs >= 18 chars",
                "reading": "no string past the chance ceiling exists besides the known metadata",
                "confidence": "confirmed",
                "method": "checks anchor-occurrence-counts, long-string-census",
            },
            {
                "id": "E11",
                "offsets": "code",
                "observation": "0 executable regions (PHASE 05) -> 0 code references; positive control finds planted references, noise finds none",
                "reading": "the empty code call graph is a fact about the bytes, not a broken extractor",
                "confidence": "confirmed (negative)",
                "method": "checks code-xrefs-zero, xref-positive-control, xref-negative-control",
            },
            {
                "id": "E12",
                "offsets": "entry point / OS",
                "observation": "no vectors, no OS identifier, no entry symbol in any plaintext region",
                "reading": "entry point and runtime identity stay unresolved with ranked candidates",
                "confidence": "unresolved",
                "method": "stage runtime-entry + entry_points record",
            },
        ]

    # -- render targets ---------------------------------------------------- #

    def checks(self) -> list[dict[str, object]]:
        return list(self._check_list)

    def module_map_rows(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for record in self.records:
            row = MODULE_ROWS[record.name]
            rows.append(
                {
                    "region": record.name,
                    "file_offset": hexs(record.offset),
                    "length": hexs(record.length),
                    "address": f"0x{record.address:08X}",
                    "transform_verdict": record.verdict,
                    "executable": record.executable,
                    "role": row["role"],
                    "category": row["category"],
                    "confidence": row["confidence"],
                    "evidence": row["evidence"],
                    "requirement": row["requirement"],
                }
            )
        return rows

    def module_map_dict(self) -> dict[str, object]:
        rows = self.module_map_rows()
        return {
            "schema": "thdpl/module-map/v1",
            "phase": PHASE,
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "summary": {
                "regions": len(rows),
                "by_confidence": {
                    level: sum(1 for row in rows if row["confidence"] == level)
                    for level in ("confirmed", "probable", "hypothesis", "unresolved")
                },
                "executable_regions": sum(1 for row in rows if row["executable"]),
                "categories": len(CATEGORY_LEDGER),
                "categories_attributed": sum(
                    1 for row in CATEGORY_LEDGER if row["status"] == "attributed"
                ),
                "categories_candidate_only": sum(
                    1 for row in CATEGORY_LEDGER
                    if row["status"] in ("candidate-only",
                                         "metadata-attributed, code path unresolved")
                ),
                "categories_not_attributable": sum(
                    1 for row in CATEGORY_LEDGER
                    if row["status"] == "not-attributable-yet"
                ),
            },
            "regions": rows,
            "categories": list(CATEGORY_LEDGER),
            "interfaces": self.interfaces_dict(),
            "evidence": self.evidence_ledger(),
        }

    def interfaces_dict(self) -> dict[str, object]:
        return {
            "visible": [
                {
                    "name": "descriptor / sub-entry contract",
                    "fields": [
                        "+0x0C file_off (absolute image offset)",
                        "+0x10 file_len (stored length)",
                        "+0x14 load_addr (LMA)",
                        "+0x18 unpacked (declared unpacked size)",
                        "+0x08 per-entry digest (algorithm unresolved, PHASE 04)",
                    ],
                    "confidence": "probable",
                    "note": (
                        "the only inter-module contract visible in plaintext: every "
                        "descriptor-addressed region is described by these four "
                        "geometry fields"
                    ),
                },
                {
                    "name": "loader pointer table",
                    "fields": [
                        "+0x08 -> descriptor record 1",
                        "+0x38 -> descriptor record 3",
                        "+0x4C -> descriptor record 3 (second slot)",
                    ],
                    "confidence": "probable",
                    "note": "how a consumer reaches the assembly index",
                },
                {
                    "name": "whole-image CRC contract",
                    "fields": ["!BCV + CRC-32 BE over [0x0, size-16)"],
                    "confidence": "confirmed",
                    "note": "integrity gate for whoever reads the package",
                },
                {
                    "name": "metadata duplicate",
                    "fields": ["u16 length 0x4B + URL / token / identity strings"],
                    "confidence": "confirmed",
                    "note": "two byte-identical copies in different contexts",
                },
            ],
            "not_visible": [
                {
                    "name": "function-pointer tables",
                    "reason": "would live inside encoded payloads (9 of 16 regions blocked by PHASE 04)",
                    "requirement": "decode a payload, then scan it for aligned pointer tables",
                },
                {
                    "name": "hardware register definitions",
                    "reason": "no register address appears in any plaintext structure; the pointer scan covers every plaintext dword",
                    "requirement": "decode a payload, then map its constants against the SoC datasheet",
                },
                {
                    "name": "inter-module call interfaces",
                    "reason": "PHASE 05: zero executable regions, so zero call edges exist to extract",
                    "requirement": "decode + disassemble (PHASE 05/07), then build the call graph from code",
                },
                {
                    "name": "global runtime state",
                    "reason": "no BSS/data image exists in plaintext; only the index structures are visible",
                    "requirement": "decode a payload, then identify state from data references",
                },
            ],
        }


def checks_list(checks: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    """Copy of the checks list (stable for product rendering)."""
    return [dict(check) for check in checks]

# --------------------------------------------------------------------------- #
# Product dictionaries: call graph, cross-references, boot memory map
# --------------------------------------------------------------------------- #


def call_graph_dict(analysis: BootFlowAnalysis) -> dict[str, object]:
    """``analysis/call-graph.json``: the structural reference graph."""
    nodes: list[dict[str, object]] = [
        {
            "id": "image",
            "kind": "image",
            "file_offset": "0x0000000",
            "length": hexs(analysis.size),
            "note": "the whole package; the trailer CRC covers it",
        }
    ]
    for record in analysis.records:
        nodes.append(
            {
                "id": record.name,
                "kind": record.kind,
                "file_offset": hexs(record.offset),
                "length": hexs(record.length),
                "address": f"0x{record.address:08X}",
                "transform_verdict": record.verdict,
                "executable": record.executable,
            }
        )
    return {
        "schema": "thdpl/call-graph/v1",
        "phase": PHASE,
        "artifact": {
            "path": analysis.path,
            "sha256": analysis.sha256,
            "size": analysis.size,
        },
        "note": (
            "structural reference graph: edges are pointers, length fields, "
            "checksum coverage and byte-identical copies re-derived from "
            "plaintext structures. It is *not* a code call graph -- see "
            "code_call_graph below."
        ),
        "nodes": nodes,
        "edges": [edge.as_dict() for edge in analysis.edges],
        "edge_kinds": sorted({edge.kind for edge in analysis.edges}),
        "code_call_graph": {
            "status": "empty-by-evidence",
            "nodes": 0,
            "edges": 0,
            **analysis.code_reference_summary(),  # type: ignore[arg-type]
        },
        "controls": analysis.controls,
    }


def xrefs_dict(analysis: BootFlowAnalysis) -> dict[str, object]:
    """``analysis/xrefs.json``: strings, pointer scan, code references."""
    return {
        "schema": "thdpl/xrefs/v1",
        "phase": PHASE,
        "artifact": {
            "path": analysis.path,
            "sha256": analysis.sha256,
            "size": analysis.size,
        },
        "method": (
            "anchors are searched as raw byte substrings over the whole image; "
            "the pointer scan reads 4-byte-aligned little-endian dwords in the "
            "seven PHASE 04 plaintext regions and keeps values that equal a "
            "structural target (region file offset, LMA, or the SPHE15 "
            "region-length value). Value 0 is excluded: it is the NULL/terminator "
            "used by every structure here, never a reference to file offset 0."
        ),
        "anchors": analysis.anchors,
        "long_strings": {
            "ceiling": LONG_RUN_CEILING,
            "expected": EXPECTED_LONG_RUNS,
            "runs": analysis.long_runs,
        },
        "pointer_xrefs": [hit.as_dict() for hit in analysis.pointer_xrefs],
        "pointer_summary": {
            "hits": len(analysis.pointer_xrefs),
            "attributed": sum(1 for hit in analysis.pointer_xrefs if hit.attributed),
            "unattributed": sum(1 for hit in analysis.pointer_xrefs if not hit.attributed),
            "windows": [
                record.name
                for record in analysis._plaintext_windows()
            ],
        },
        "code_references": analysis.code_reference_summary(),
        "controls": analysis.controls,
    }


def boot_memory_map_dict(analysis: BootFlowAnalysis) -> dict[str, object]:
    """``analysis/boot-memory-map.json``: flash map + runtime windows."""
    flash = [
        {
            "file_offset": hexs(record.offset),
            "length": hexs(record.length),
            "region": record.name,
            "kind": record.kind,
            "transform_verdict": record.verdict,
            "address": f"0x{record.address:08X}",
            "address_source": record.address_source,
            "address_confidence": record.address_confidence,
            "descriptor_addressed": record.load_addr is not None,
        }
        for record in analysis.records
    ]
    windows = [window.as_dict() for window in analysis.load_windows]
    dram_windows = [window for window in analysis.load_windows if window.fits_dram]
    outside = [window for window in analysis.load_windows if not window.fits_dram]
    lowest = min(dram_windows, key=lambda window: window.physical or 0)
    return {
        "schema": "thdpl/boot-memory-map/v1",
        "phase": PHASE,
        "artifact": {
            "path": analysis.path,
            "sha256": analysis.sha256,
            "size": analysis.size,
        },
        "address_model": (
            "KSEG0-style cached view (0x8xxxxxxx -> physical 0x0xxxxxxx), the "
            "reading PHASE 02 §7 established as probable; an 0x80000000-based "
            "ARM-style DRAM alias is equally consistent, so every physical "
            "value below carries probable confidence"
        ),
        "dram": {
            "assumed_size": hexs(DRAM_SIZE),
            "assumed_size_note": "256 MiB, matches the documented retail configuration",
            "window_count": len(dram_windows),
            "windows": [window.as_dict() for window in dram_windows],
            "total_unpacked_bytes": sum(window.unpacked for window in dram_windows),
            "lowest_window": lowest.region,
            "lowest_physical": f"0x{lowest.physical:08X}" if lowest.physical is not None else None,
            "reserved_below_lowest": (
                f"[0x00000000, 0x{lowest.physical:08X}) is not covered by any "
                "descriptor-addressed window -- the conventional vector/boot area"
                if lowest.physical else "n/a"
            ),
        },
        "outside_dram": [
            {
                **window.as_dict(),
                "reading": (
                    "physical 0x1E000000 exceeds the 256 MiB DRAM -- "
                    "memory-mapped flash window (hypothesis) or a foreign "
                    "address convention; recorded, not interpreted"
                ),
            }
            for window in outside
        ],
        "load_windows": windows,
        "flash_map": flash,
        "entry_candidates": list(ENTRY_POINT_CANDIDATES),
        "relations": {
            "phase05_memory_map": (
                "analysis/memory-map.json (file-offset blocks + synthetic "
                "0xE0000000 navigation window); this document adds the "
                "runtime/address-space reading on top"
            ),
            "phase02_load_model": "reports/platform-identification.md §7",
        },
        "checks": [
            check for check in analysis.checks()
            if str(check["check"]).startswith("load-windows")
            or check["check"] in ("code-xrefs-zero",)
        ],
    }


# --------------------------------------------------------------------------- #
# CSV rows for the module map
# --------------------------------------------------------------------------- #

MODULE_CSV_FIELDS = (
    "region",
    "file_offset",
    "length",
    "address",
    "transform_verdict",
    "executable",
    "role",
    "category",
    "confidence",
    "evidence",
    "requirement",
)


def module_map_csv_rows(analysis: BootFlowAnalysis) -> list[dict[str, object]]:
    return analysis.module_map_rows()


# --------------------------------------------------------------------------- #
# Markdown reports
# --------------------------------------------------------------------------- #


def _pct(part: int, whole: int) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole else "n/a"


def render_bootflow_md(analysis: BootFlowAnalysis) -> str:
    lines: list[str] = []
    add = lines.append
    summary = analysis.summary()
    checks = analysis.checks()
    failed = [check for check in checks if not check["passed"]]

    add("# PHASE 06 — Boot flow, runtime boundaries and module relationships")
    add("")
    add("**Status:** complete (entry point and OS identity recorded unresolved, §7)")
    add("**Phase objective (PLAN.md):** establish what each executable component does")
    add("and how the whole firmware is assembled.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes ({hexs(analysis.size)})")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/map_bootflow scan` (deterministic; the run")
    add("time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/map_bootflow scan      # writes reports/boot-flow.{json,md},")
    add("                                      #   reports/module-map.{json,csv,md} and")
    add("                                      #   analysis/{call-graph,xrefs,boot-memory-map}.json")
    add("python3 tools/map_bootflow verify    # re-checks every PHASE 06 invariant")
    add("make phase06                         # scan + verify06 + tests")
    add("```")
    add("")
    add("Every byte range below is re-derived from the image; nothing is hard-coded")
    add("without a verifying check in §10. `scan` consumes the committed PHASE 04")
    add("verdicts and the committed PHASE 05 executable map (and fails loudly if")
    add("either is missing); `verify` re-runs both phases from the bytes first.")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("PHASE 06 asks *how the firmware is assembled and what each part does*. The")
    add("assembly question is now **answered from structure**; the behavioural")
    add("question is **bounded by the PHASE 04/05 negatives** and every code-level")
    add("answer is recorded as unresolved with the exact requirement that would")
    add("unlock it.")
    add("")
    add("| Question PHASE 06 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| How is the image assembled? | **One vendor package**: a CRC-32 trailer")
    add("  gate, a SPHE15 platform header, a three-record descriptor chain with")
    add("  sub-entry tables, and a LOADER pointer table that addresses the chain --")
    add("  seven descriptor-addressed modules in total | probable |")
    add("| Is there a bootloader + app, or multiple modules? | **Multiple modules")
    add("  under one index**: 3 header payloads + 4 sub-entry payloads, each with a")
    add("  file offset, LMA and unpacked size; no ELF, no filesystem | probable |")
    add("| Where is the entry point? | **Unresolved** — 0 executable regions, no")
    add("  vectors, no ELF; three candidates ranked in §7 | unresolved |")
    add("| Which OS/runtime? | **Unresolved** — no banner/path/service string exists")
    add("  past the chance ceiling (PHASE 02), no code exists (PHASE 05) | unresolved |")
    add("| What does the update path look like? | **Metadata confirmed, behaviour")
    add("  unresolved**: two byte-identical upgrade-metadata copies + the LOADER")
    add("  pointer table; no code reference exists in the stored bytes | confirmed")
    add("  (data) / unresolved (behaviour) |")
    add("| Are the load addresses real? | **Probable and self-consistent**: six of")
    add("  seven windows fit the 256 MiB DRAM and one pair tiles *exactly*")
    add("  (bulk-tail ends at pre-header's LMA) | probable |")
    add("| Can call graphs be built? | **Structural graph: yes (23 edges); code")
    add("  graph: empty by evidence** — and a planted-reference control proves the")
    add("  extractor works | confirmed |")
    add("")
    add(f"Stage model: **{summary['stages_established']} established, "
        f"{summary['stages_partial']} partial, {summary['stages_unresolved']} "
        f"unresolved** ({summary['stages']} stages, §3); "
        f"**{summary['pointer_xrefs']} attributed pointer references**, "
        f"**{summary['structural_edges']} graph edges**, "
        f"**{summary['code_xrefs']} code references** (§4); "
        f"**{summary['module_rows']} module rows** across "
        f"**{summary['categories']} categories** "
        f"([`reports/module-map.md`](module-map.md)).")
    add("")
    add("---")
    add("")
    add("## 2. Method — what PHASE 06 adds, and what it refuses to do")
    add("")
    add("PHASE 01–05 answered *where the bytes are, what they are, and that none")
    add("of them is code*. PHASE 06 adds four instruments, each with a control:")
    add("")
    add("1. **Structural re-derivation.** The descriptor chain, the sub-entry")
    add("   tables, the LOADER dwords, the SPHE15 fields, the metadata copies and")
    add("   the trailer CRC are re-parsed from the image on every run; the stage")
    add("   model (§3) is only as good as the checks that back it (§10).")
    add("2. **An aligned pointer scan over plaintext.** Every 4-byte-aligned")
    add("   little-endian dword in the seven PHASE 04 plaintext regions is compared")
    add("   against the structural targets (region offsets, LMAs, the region-length")
    add("   value). 20 hits, **all attributable to a parsed field** — no stray")
    add("   pointer hides in plaintext, and none is invented: value `0` is excluded")
    add("   because it is this image's NULL/terminator, not a reference to offset 0.")
    add("3. **Controls, so a negative means something.** A hand-built 64-byte")
    add("   record with a planted pointer (`0x0010400` at `+0x08`) and a planted")
    add("   anchor string must be found; a deterministic 4 KiB pseudo-random buffer")
    add("   must yield zero of both. Both controls run on every scan and verify.")
    add("4. **Attribution discipline.** A receiver-function category (tuner, TS,")
    add("   A/V, UI, remote, storage, networking) is only marked *attributed* when")
    add("   a reference supports it. On this image none does, and the module map")
    add("   says so per category instead of guessing (PLAN.md rule 3).")
    add("")
    add("What PHASE 06 **refuses** to do: infer boot order from file order, treat")
    add("the metadata URL as a reachable service or the tokens as credentials,")
    add("name a module function without a reference, or present the structural")
    add("graph as a code call graph.")
    add("")
    add("---")
    add("")
    add("## 3. The boot-flow stage model")
    add("")
    add("Seven stages, each with its structures, what the bytes establish, the")
    add("confidence, the checks that verify it, and its open questions. The model")
    add("is stored machine-readably in `reports/boot-flow.json` (`stages`).")
    add("")
    for index, stage in enumerate(STAGES, start=1):
        add(f"### Stage {index} — {stage['title']} (`{stage['id']}`)")
        add("")
        add(f"- **Status:** {stage['status']} · **Confidence:** {stage['confidence']}")
        if stage["structures"]:
            add(f"- **Structures:** {', '.join('`%s`' % s for s in stage['structures'])}")  # type: ignore[union-attr]
        add(f"- **Established:** {stage['established']}")
        add(f"- **Verified by:** {', '.join('`%s`' % c for c in stage['evidence'])}")  # type: ignore[union-attr]
        add("- **Open questions:**")
        for question in stage["open_questions"]:  # type: ignore[union-attr]
            add(f"  - {question}")
        add("")
    add("### The assembly, in one paragraph")
    add("")
    add("A consumer outside this image (an updater or a boot path) reads the")
    add("package, checks the `!BCV` CRC-32 over every preceding byte (stage 1),")
    add("and finds the SPHE15 platform header whose length field describes the")
    add("main span `[0x80000, 0xCBA000)` (stage 2). The package's own index is the")
    add("descriptor chain `0x10000 → 0x26400 → 0x80000` with its sub-entry tables")
    add("(stage 3), which the plaintext LOADER record addresses directly (stage")
    add("4). Each index entry says *where a module lives in the image, where it")
    add("loads, and how big it becomes* — seven windows that tile a coherent")
    add("DRAM picture (stage 5). What happens after the modules load — entry")
    add("point, OS, scheduler, application — is inside encoded bytes this project")
    add("has not decoded (stage 6), and the upgrade metadata sits beside the")
    add("index with no visible consumer (stage 7).")
    add("")
    add("---")
    add("")
    add("## 4. The structural reference graph")
    add("")
    add("Full export: [`analysis/call-graph.json`](../analysis/call-graph.json)")
    add("(nodes = image + 16 regions; edges = the table below), and")
    add("[`analysis/xrefs.json`](../analysis/xrefs.json) for the raw pointer/string")
    add("hits.")
    add("")
    add(f"{len(analysis.edges)} edges across {1 + len(analysis.records)} nodes "
        "(the image + every carved region):")
    add("")
    add("| # | Source | Kind | Target | Field @ offset | Value | Confidence |")
    add("|---|---|---|---|---|---|---|")
    for index, edge in enumerate(analysis.edges, start=1):
        add(f"| {index} | `{edge.source}` | `{edge.kind}` | `{edge.target}` | "
            f"`{edge.field}` @ `{hexs(edge.source_offset)}` | `{edge.value}` | "
            f"{edge.confidence} |")
    add("")
    add("Edge kinds: `checksum-covers` (the trailer covers the image),")
    add("`region-length` (the header's span field), `pointer` (LOADER → descriptor")
    add("record), `descriptor-next` / `descriptor-payload` (chain geometry),")
    add("`subentry-payload` (the four populated slots), `load-address` (file →")
    add("runtime address space), `duplicate-copy` (the two metadata blocks).")
    add("")
    add("### The code call graph is empty — by evidence, not by omission")
    add("")
    code = analysis.code_reference_summary()
    add(f"- PHASE 05: **{code['phase05_evidence']['executable_regions']} of 16** "  # type: ignore[index]
        f"regions executable; **{code['phase05_evidence']['words_censused']:,}** "  # type: ignore[index]
        f"words censused; **{code['phase05_evidence']['exact_anchor_hits']}** exact "  # type: ignore[index]
        "instruction anchors in four byte orders")
    add(f"- code references extracted: **{len(code['hits'])}** "
        f"(regions scanned: {code['scanned_regions']})")  # type: ignore[arg-type]
    add(f"- {code['reason']}")
    add("")
    add("### Pointer scan (plaintext structures)")
    add("")
    add("| Region | Offset | Value | Target | Field |")
    add("|---|---|---|---|---|")
    for hit in analysis.pointer_xrefs:
        add(f"| `{hit.region}` | `{hexs(hit.offset)}` | `{hexs(hit.value)}` | "
            f"`{hit.target}` | `{hit.field}` |")
    add("")
    add("All "
        f"{len(analysis.pointer_xrefs)} hits are attributed "
        f"({summary['pointer_xrefs'] - sum(1 for h in analysis.pointer_xrefs if not h.attributed)}"
        f"/{len(analysis.pointer_xrefs)}); the metadata and trailer windows carry")
    add("none — the reference graph is fully accounted for.")
    add("")
    add("---")
    add("")
    add("## 5. Load/dispatch model and memory")
    add("")
    add("Full export: [`analysis/boot-memory-map.json`](../analysis/boot-memory-map.json).")
    add("Seven windows from three descriptor header fields (PHASE 02's LMA/LMA_SIZE")
    add("reading) and four sub-entry `load_addr`/`unpacked` pairs:")
    add("")
    add("| Region | Source | LMA | Unpacked | Ratio | Window | Physical | DRAM? |")
    add("|---|---|---|---|---|---|---|---|")
    for window in analysis.load_windows:
        add(f"| `{window.region}` | {window.kind} | `0x{window.lma:08X}` | "
            f"`{hexs(window.unpacked)}` | {window.ratio:.4f} | "
            f"`[0x{window.lma:08X}, 0x{window.end:08X})` | "
            f"{'`0x%08X`' % window.physical if window.physical is not None else '—'} | "
            f"{'yes' if window.fits_dram else '**no**'} |")
    add("")
    add("- windows are **sorted and non-overlapping** (touching allowed)")
    add("- **exact tiling:** `bulk-tail` `[0x81EBC170, 0x85D67400)` ends precisely at")
    add("  `pre-header`'s LMA `0x85D67400` — the fields describe one coherent layout")
    add("- **six of seven fit the 256 MiB DRAM**; `sphe-header-area` at")
    add("  `0x9E000000` maps to physical `0x1E000000` (480 MiB) — *outside* the")
    add("  DRAM: memory-mapped flash window (hypothesis) or a foreign address")
    add("  convention, recorded not interpreted")
    add("- `payload-3` starts at physical `0x00010000`; the 64 KiB below it are")
    add("  covered by no window — the conventional vector/boot area")
    add("- dispatch **order** is written nowhere in plaintext: unresolved")
    add("")
    add("---")
    add("")
    add("## 6. Strings, metadata and the update path")
    add("")
    add("| Anchor | Count | Offsets | Note |")
    add("|---|---|---|---|")
    for anchor in analysis.anchors:
        offsets = ", ".join(f"`{occ['offset']}`" for occ in anchor["occurrences"])  # type: ignore[union-attr]
        needle = str(anchor["needle"]).replace("\n", "\\n")
        add(f"| `{needle}` | {anchor['count']} | {offsets} | {anchor['note']} |")
    add("")
    add(f"- runs of ≥ {LONG_RUN_CEILING} printable chars (above the random-chance")
    add(f"  ceiling for this image): **{len(analysis.long_runs)}** — exactly the four")
    add("  metadata strings above; PHASE 02's census found nothing else")
    add("- the two metadata copies are **byte-identical** 0x4B-byte blocks, each")
    add("  with a matching u16 length prefix; the dwords *before* the prefixes")
    add("  differ (`0xFFFFFFFF` vs `0xDB1E7B0A`), so the copies come from different")
    add("  contexts (PHASE 01 §6)")
    add("- **traced references to `rom_net_upgrade.bin` / `demo_1500@sunmedia`:**")
    add("  every occurrence is inside one of the two metadata blocks; the only")
    add("  structural references *near* them are the LOADER/SPHE15 pointer fields")
    add("  (§4). No code reference exists — there is no code in the stored bytes")
    add("- **status:** upgrade metadata is *data this package carries*; whether it")
    add("  is a boot parameter, a download endpoint, diagnostics or unused data is")
    add("  **unresolved**. The host `cdtftp01` and the tokens are recorded as")
    add("  strings only — never as live credentials or reachable services")
    add("")
    add("---")
    add("")
    add("## 7. Entry point, OS/runtime boundaries — recorded unresolved")
    add("")
    add("| Dimension | Status | Why | Requirement to resolve |")
    add("|---|---|---|---|")
    add("| entry point | **unresolved** | 0 executable regions (PHASE 05); no")
    add("  vector table, ELF header or entry symbol in plaintext | decode a payload")
    add("  (PHASE 04 blocker), then locate vectors/entry in PHASE 05/07 |")
    add("| exception/interrupt handling | **unresolved** | no code, no vector base |")
    add("  same as above |")
    add("| memory setup / MMU | **unresolved** | the LMA windows (§5) describe")
    add("  *load* layout only | decode, then read the setup code |")
    add("| scheduler / runtime init | **unresolved** | no OS identifier, no code |")
    add("  decode, then identify OS services |")
    add("| OS / RTOS identity | **unresolved** | string census past the chance")
    add("  ceiling contains only the metadata strings; no banner/path/service name |")
    add("  decode, then identify from strings/system-call patterns |")
    add("")
    add("Ranked entry-point candidates (carried forward from PHASE 02 §4, now with")
    add("the PHASE 05 negative attached):")
    add("")
    for candidate in ENTRY_POINT_CANDIDATES:
        add(f"{candidate['rank']}. **{candidate['candidate']}** — "
            f"{candidate['confidence']}: {candidate['evidence']}")
    add("")
    add("OS/runtime candidates (none supported by artifact evidence):")
    add("")
    for candidate in OS_CANDIDATES:
        add(f"- **{candidate['candidate']}** — {candidate['confidence']}: "
            f"{candidate['evidence']}")
    add("")
    add("---")
    add("")
    add("## 8. Module map")
    add("")
    add("Full report: [`reports/module-map.md`](module-map.md); machine-readable:")
    add("[`reports/module-map.json`](module-map.json), [`reports/module-map.csv`](module-map.csv).")
    add("")
    add(f"- **{summary['module_rows']} region rows**, one per carved region, each")
    add("  with structural role, candidate category, confidence, evidence and the")
    add("  requirement that would confirm it")
    add(f"- **{summary['categories']} category rows** covering every")
    add("  receiver-function category PLAN.md lists (tuner, TS, A/V, UI, remote,")
    add("  storage, networking, update/recovery, configuration) plus the structural")
    add("  categories the bytes *do* support")
    add("- attribution rule: a category is `attributed` only with reference")
    add("  evidence; on this image the structural categories are, the receiver")
    add("  functions are not")
    add("")
    add("---")
    add("")
    add("## 9. Evidence ledger")
    add("")
    add("| ID | Offsets | Observation | Reading | Confidence | Method |")
    add("|---|---|---|---|---|---|")
    for entry in analysis.evidence_ledger():
        add(f"| {entry['id']} | `{entry['offsets']}` | {entry['observation']} | "
            f"{entry['reading']} | {entry['confidence']} | {entry['method']} |")
    add("")
    add("---")
    add("")
    add("## 10. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in checks:
        add(f"| `{check['check']}` | {check['expected']} | {check['observed']} | "
            f"{'**PASS**' if check['passed'] else '**FAIL**'} |")
    add("")
    add(f"`tools/map_bootflow verify` re-derives all of the above from the image,")
    add("re-runs PHASE 04 and PHASE 05 to prove the consumed products are current,")
    add("and audits every committed PHASE 06 product byte-for-byte; it exits")
    add("non-zero on any mismatch.")
    add("")
    if failed:
        add(f"**{len(failed)} check(s) failed on this run** — see the list above.")
        add("")
    add("---")
    add("")
    add("## 11. PHASE 06 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Startup/initialization, exception/interrupt, memory setup, drivers,")
    add("  scheduler, application entry located | **PASS (recorded unresolved)** |")
    add("  §7: every dimension individually listed with its requirement; no code")
    add("  exists to locate them in (PHASE 05) |")
    add("| Bootloader + app vs multiple modules vs partitions determined | **PASS** |")
    add("  §3/§5: one package, one index, seven descriptor-addressed modules |")
    add("| Candidate modules for receiver functions identified or explicitly")
    add("  unresolved | **PASS** | [`module-map.md`](module-map.md): 16 rows +")
    add("  14 categories, each with status and requirement |")
    add("| Call graphs / data-flow from entry points | **PASS (structural) /")
    add("  BLOCKED (code)** | §4: 23 structural edges; code graph empty by evidence")
    add("  with the PHASE 05 citation and a passing positive control |")
    add("| References to `rom_net_upgrade.bin` / `demo_1500@sunmedia` traced |")
    add("  **PASS** | §6: both copies located, every reference enumerated, consumer")
    add("  recorded unresolved |")
    add("| Library/RTOS fingerprinting only with supporting patterns | **PASS** |")
    add("  §7: no fingerprint asserted; candidates carry `unresolved` confidence |")
    add("| Global state, structures, function-pointer tables, registers, interfaces")
    add("  documented | **PASS (visible) / BLOCKED (encoded)** | module-map §5:")
    add("  four visible interfaces, four not-visible with requirements |")
    add("")
    add("---")
    add("")
    add("## 12. Handoff to PHASE 07")
    add("")
    add("1. **PHASE 07 decompiles code — and there is none yet.** Its starting")
    add("   condition is PHASE 04's blocker list: nine encoded regions, four ECB")
    add("   (key) and five undetermined (transform). Nothing in this phase changes")
    add("   that; the decode path (`tools/decode_payloads`) remains the gate.")
    add("2. **When a payload decodes**, PHASE 06's products are the reference frame:")
    add("   the load windows (§5) give the base address to disassemble at, the")
    add("   module rows give the category hypotheses to confirm or refute, and the")
    add("   pointer scan (§4) is the template for finding references *in code*.")
    add("3. **Entry point work starts there too**: the ranked candidates in §7 are")
    add("   what PHASE 05/07 should test first (payload-1's identity-ratio window,")
    add("   then payload-3's conventional base).")
    add("4. **The update path** is the project's stated motivation (README): the")
    add("   metadata copies and the LOADER pointer table are the anchors any")
    add("   decoded upgrade code must be cross-referenced against first.")
    add("")
    add("---")
    add("")
    add("## Appendix A — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| Analyzer | `tools/map_bootflow` (`tools/thdpl/bootflow.py`) |")
    add("| Python | standard library only (`re`, `random`, `zlib` via PHASE 01) |")
    add(f"| Input | `{analysis.path}`, `sha256:{analysis.sha256}` |")
    add("| Consumed products | `reports/transform-pipeline.json` (PHASE 04 verdicts),")
    add("  `reports/executable-map.json` (PHASE 05 regions/addresses/no-code fact) |")
    add("| Commands | `python3 tools/map_bootflow scan`, `... verify`, `... flow`,")
    add("  `... modules`, `... xrefs`, `... windows`, `... summary` |")
    add("| Outputs | `reports/boot-flow.{json,md}`,")
    add("  `reports/module-map.{json,csv,md}`,")
    add("  `analysis/{call-graph,xrefs,boot-memory-map}.json` |")
    add("")
    return "\n".join(lines) + "\n"


def render_module_map_md(analysis: BootFlowAnalysis) -> str:
    lines: list[str] = []
    add = lines.append
    rows = analysis.module_map_rows()
    summary = analysis.summary()
    by_confidence: dict[str, int] = {}
    for row in rows:
        by_confidence[str(row["confidence"])] = by_confidence.get(str(row["confidence"]), 0) + 1

    add("# PHASE 06 — Module map")
    add("")
    add("**Status:** complete (attribution bounded by the PHASE 04/05 negatives)")
    add("**Companion report:** [`reports/boot-flow.md`](boot-flow.md) — stages,")
    add("graph, memory, verification and the evidence ledger.")
    add(f"**Artifact:** `{analysis.path}` — `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/map_bootflow scan`")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("| Question | Answer |")
    add("|---|---|")
    add("| How many regions have a structural role? | **7 of 16** — three")
    add("  descriptor records, the LOADER record, metadata copy 1, the SPHE15")
    add("  header (which also holds metadata copy 2) and the CRC trailer")
    add("  (probable/confirmed structure) |")
    add("| How many regions are candidate *modules*? | **7 descriptor-addressed**")
    add("  payloads (payload-1/2/3, mid-payload, bulk-tail, pre-header,")
    add("  sphe-header-area — the last is both) + the 3 unidentified encoded")
    add("  regions (head-block-1, head-block-2, config-area) |")
    add("| Can any receiver function be attributed today? | **No.** Every")
    add("  function-level category (tuner, TS, A/V, UI, remote, storage,")
    add("  networking) is `not-attributable-yet`: no reference in any plaintext")
    add("  region speaks to them, and the code that would is encoded |")
    update = next(row for row in CATEGORY_LEDGER if row["category"] == "update / recovery")
    add(f"| What about update/recovery? | **{update['status']}** — "
        "two byte-identical upgrade-metadata copies + the LOADER pointer table; "
        "the consumer is code this image does not expose |")
    add("| Function-pointer tables / registers / call interfaces? | **Not visible** —")
    add("  they live inside encoded payloads; §5 lists each with its requirement |")
    add("")
    add(f"Confidence spread over the {len(rows)} region rows: "
        + ", ".join(f"**{level}** {count}" for level, count in sorted(by_confidence.items()))
        + ".")
    add("")
    add("---")
    add("")
    add("## 2. Attribution rules")
    add("")
    add("1. **Structure is attributed from parsing**: a region whose bytes parse as")
    add("   a descriptor record, loader table, metadata block or trailer carries")
    add("   `probable`/`confirmed` and needs no code reference.")
    add("2. **Function is attributed only from references**: a category becomes")
    add("   `attributed` only when a string, pointer or call reference supports it.")
    add("   Nothing in this image's plaintext supports a receiver-function")
    add("   category, so none is claimed (PLAN.md rule 3).")
    add("3. **Candidates are labelled, not promoted**: `hypothesis` means the")
    add("   geometry fits (size, address, ratio) but nothing demonstrates it.")
    add("4. **Every non-attributed row carries its requirement** — the exact")
    add("   observation that would upgrade it.")
    add("5. **Rows may not contradict PHASE 04**: encoded regions must mention")
    add("   their encoding; plaintext rows never claim one (check")
    add("   `module-map-verdicts-match-phase04`).")
    add("")
    add("---")
    add("")
    add("## 3. Region rows (one per carved region)")
    add("")
    add("| Region | Offset | Length | Address | Verdict | Role | Category | Conf. |")
    add("|---|---|---|---|---|---|---|---|")
    for row in rows:
        add(f"| `{row['region']}` | `{row['file_offset']}` | `{row['length']}` | "
            f"`{row['address']}` | `{row['transform_verdict']}` | {row['role']} | "
            f"{row['category']} | {row['confidence']} |")
    add("")
    add("Evidence and requirement per row:")
    add("")
    add("| Region | Evidence | Requirement to confirm |")
    add("|---|---|---|")
    for row in rows:
        add(f"| `{row['region']}` | {row['evidence']} | {row['requirement']} |")
    add("")
    add("---")
    add("")
    add("## 4. Category ledger")
    add("")
    add("The categories PLAN.md's PHASE 06 tasks list, plus the structural")
    add("categories the bytes do support. `status` vocabulary:")
    add("`attributed` (reference evidence exists), `candidate-only` (a plausible")
    add("region exists, no reference proves it), `metadata-attributed, code path")
    add("unresolved`, `not-attributable-yet` (nothing in the stored bytes speaks")
    add("to it).")
    add("")
    add("| Category | Status | Candidates | Conf. | Evidence | Requirement |")
    add("|---|---|---|---|---|---|")
    for row in CATEGORY_LEDGER:
        add(f"| {row['category']} | {row['status']} | {row['candidates']} | "
            f"{row['confidence']} | {row['evidence']} | {row['requirement']} |")
    add("")
    status_counts: dict[str, int] = {}
    for row in CATEGORY_LEDGER:
        status_counts[str(row["status"])] = status_counts.get(str(row["status"]), 0) + 1
    add("Totals: "
        + ", ".join(
            f"**{count}** `{status}`" for status, count in sorted(status_counts.items())
        )
        + f" of {len(CATEGORY_LEDGER)} categories.")
    add("")
    add("---")
    add("")
    add("## 5. Global state, major structures and inter-module interfaces")
    add("")
    add("### What is visible in plaintext (documented now)")
    add("")
    add("| Structure | Where | Fields / contract | Confidence |")
    add("|---|---|---|---|")
    for interface in analysis.interfaces_dict()["visible"]:  # type: ignore[union-attr]
        add(f"| {interface['name']} | — | "
            + "; ".join(f"`{field}`" for field in interface["fields"])  # type: ignore[union-attr]
            + f" | {interface['confidence']} |")
    add("")
    add("- **Major structures:** the three descriptor records (with their 82")
    add("  sub-entry slots), the 0x80-byte LOADER record, the two 0x4B metadata")
    add("  blocks, the SPHE15 header and the 16-byte trailer — all re-parsed on")
    add("  every run (`tools/map_bootflow scan`).")
    add("- **Global state:** none observable. There is no plaintext data image;")
    add("  the only mutable-looking region (`config-area`) is ECB-enciphered")
    add("  (PHASE 04).")
    add("- **Boot/update contract:** trailer CRC (whole package) + descriptor")
    add("  geometry (per module) + LOADER pointers (index access).")
    add("")
    add("### What is not visible (blocked, with requirements)")
    add("")
    add("| Missing artefact | Why | Requirement |")
    add("|---|---|---|")
    for interface in analysis.interfaces_dict()["not_visible"]:  # type: ignore[union-attr]
        add(f"| {interface['name']} | {interface['reason']} | "
            f"{interface['requirement']} |")
    add("")
    add("---")
    add("")
    add("## 6. Evidence")
    add("")
    add("The shared evidence ledger lives in [`boot-flow.md`](boot-flow.md) §9")
    add("(`E01`–`E12`) and in `reports/boot-flow.json` (`evidence`). The rows most")
    add("specific to this report:")
    add("")
    add("| ID | Bearing on the module map |")
    add("|---|---|")
    add("| E02 | the index structures and the seven descriptor-addressed modules |")
    add("| E03 | the LOADER record's role as index pointer table |")
    add("| E06 | the metadata copies as update/recovery *data* |")
    add("| E09 | no stray pointers exist that could support another attribution |")
    add("| E11 | the empty code graph that blocks every function-level category |")
    add("")
    add("---")
    add("")
    add("## 7. Verification")
    add("")
    add("Checks that bear on this report (full list in")
    add("[`boot-flow.md`](boot-flow.md) §10):")
    add("")
    add("| Check | Result |")
    add("|---|---|")
    for check in analysis.checks():
        if str(check["check"]).startswith(("module-map", "category", "code-xrefs",
                                           "pointer-xrefs", "anchor-")):
            add(f"| `{check['check']}` | {'**PASS**' if check['passed'] else '**FAIL**'} |")
    add("")
    add("`python3 tools/map_bootflow verify` runs all of them plus the deep")
    add("PHASE 04/05 re-derivation and the product audit.")
    add("")
    add("---")
    add("")
    add("## 8. PHASE 06 exit criteria (module-map view)")
    add("")
    add("| Criterion | Status | Evidence |")
    add("|---|---|---|")
    add("| Major entry points and module boundaries accounted for | **PASS** |")
    add("  §3: 16/16 regions; boot-flow §3/§5 for the boundaries |")
    add("| Candidate modules listed per receiver-function category | **PASS** |")
    add("  §4: every category has status + requirement |")
    add("| Update/startup/failure-recovery paths mapped or listed unresolved |")
    add("  **PASS** | update path: metadata mapped, consumer listed unresolved")
    add("  (boot-flow §6); startup: boot-flow §3 stages 1–5; recovery: **unresolved**")
    add("  — no recovery code exists in plaintext, requirement recorded in §4 |")
    add("| No function claimed without a reference | **PASS** | attribution rules")
    add("  in §2; check `module-map-verdicts-match-phase04` |")
    add("")
    add("---")
    add("")
    add("## 9. Handoff")
    add("")
    add("PHASE 07 inherits the category hypotheses in §4 as *things to confirm or")
    add("refute against decoded code* — starting with `payload-1` (first-stage")
    add("candidate) and `payload-3` (main-application candidate), and the update")
    add("metadata anchors from boot-flow §6 for the project's stated")
    add("OTA-upgrade concern.")
    add("")
    return "\n".join(lines) + "\n"
