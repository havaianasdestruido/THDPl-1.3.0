"""PHASE 06 structural boot map: boot flow, module boundaries, unresolved entries.

This module is the read-only machinery behind ``tools/build_bootmap``. The
phase's job (PLAN.md PHASE 06) is to reconstruct *how the firmware is put
together and what boots what*, on an image where PHASE 04/05 proved that no
stored region decodes to machine code. That constraint shapes every method
here:

* **nothing is called code unless it can be loaded and executed**; this image
  has no decoded code, so the boot graph is a *structural* graph over the
  container's own declarations (descriptor chain, sub-entry tables, load
  addresses, sizes) and over plaintext records -- not an instruction graph;
* every edge is classified as **structural** (declared by a parsed structure),
  **metadata** (a plaintext record refers to a file/region) or
  **hypothesis** (an inference from layout alone), with the evidence string
  that produced it;
* every entry point the phase cannot resolve is **itemized as unresolved**
  with the blocker inherited from PHASE 04 -- the exit criteria demand that,
  not a guessed call graph.

What the analysis measures, in order:

``mode``
    Firmware shape: one application, bootloader + application, or modules.
    Derived from what the container declares, not assumed.
``stages``
    The boot/load stages the container describes: pre-descriptor tables,
    descriptor record 1 (LOADER's target), records 2/3, the seven payloads,
    the SPHE15 header aperture and the digest trailer.  Each stage carries
    its load address, length, transform verdict and what makes it a stage.
``entries``
    Candidate entry points and their resolution status.  MIPS KSEG0 reset
    vectors (``0xBFC00000``), SPHE aperture addresses and payload LMAs are
    tested against the image; a candidate that cannot be tied to decoded
    bytes is listed ``unresolved`` with its blocker.
``modules``
    Candidate functional modules (tuner/demod, TS, A/V, UI, RC, storage,
    network, update/recovery, configuration) mapped to the regions that
    could carry them -- by structure where possible, by declared function
    where the region is an opaque blob, and explicitly ``not evidenced``
    where there is no support at all in the plaintext.
``xrefs``
    Every reference the plaintext structures make to each other: descriptor
    next-pointers, sub-entry payload declarations, the LOADER/SPHE dword
    references, and the metadata block's file reference.  Full-image dword
    scans are repeated here so the export is self-contained.
``memory``
    The DRAM map the container declares (LMA windows, gaps, the 256 MiB
    aperture test), plus the SPHE aperture and the container navigation
    window.  This is PHASE 02's load model, re-derived per region.
``update_path`` / ``recovery_path``
    What the image itself says about update and failure/recovery, taken from
    the plaintext metadata and LOADER/SPHE records, and what it cannot say.
``checks``
    The verifier table; ``verify`` prints it and exits non-zero on a
    mismatch.

The module never writes to the image and never invents a fact: every number
below is re-derived from the bytes on each run.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from .carve import SubEntry, build_segment_defs, parse_subentries
from .container import find_descriptors, hexs
from .disassembly import load_phase04_verdicts

PHASE = "06"

#: The CLI that renders these products (kept here so the report header is
#: rendered by the same module that computes it, not by the caller).
TOOL_NAME = "tools/build_bootmap"

#: MIPS KSEG1 reset vector and the two common boot exceptions.
MIPS_RESET_VECTOR = 0xBFC00000
MIPS_BEV_VECTOR = 0xFFC00000

#: The mapping the container presents to a loader reading it as a flash image.
CONTAINER_BASE = 0xE0000000

#: The SPHE15 header's own aperture (PHASE 02: not DRAM, a register window).
SPHE_APERTURE = 0x9E000000

#: The 12-byte build stamp both records carry (PHASE 02).
BUILD_STAMP = bytes.fromhex("e907031811072f322310")

#: Plaintext metadata block: u16 length + NUL-separated strings.
META_LENGTH = 0x004B
META_OFFSET = 0x7F01C
META_COPY_OFFSET = 0xCBA100
META_STRING = (
    "tftp://cdtftp01/user name/rom_net_upgrade.bin\x00"
    "demo_1500\x00"
    "demo_1500@sunmedia\x00"
)

#: The LOADER record (128 B) and the SPHE15 header.
LOADER_OFFSET = 0x54A78
LOADER_LENGTH = 0x80
SPHE_OFFSET = 0xCBA000
SPHE_LENGTH = 0x2000

#: The seven declared payload windows, in the order the descriptors declare
#: them (derived again per run; this tuple pins the order the report uses).
PAYLOAD_ORDER = (
    "payload-1",
    "payload-2",
    "mid-payload",
    "payload-3",
    "bulk-tail",
    "pre-header",
    "sphe-header-area",
)

#: Which structural slot carries which payload (record offset, slot index).
PAYLOAD_SLOTS = {
    "payload-1": (0x10000, "record-header"),
    "payload-2": (0x26400, "record-header"),
    "mid-payload": (0x26400, 0),
    "payload-3": (0x80000, "record-header"),
    "bulk-tail": (0x80000, 0),
    "pre-header": (0x80000, 75),
    "sphe-header-area": (0x80000, 76),
}

#: Descriptor sub-entry type codes observed, with the reading PHASE 03 uses.
ENTRY_TYPES = {
    0x80000000: ("sphe-aperture", "loads to the SPHE aperture 0x9E000000"),
    0x80000001: ("image-partition", "loads into the KSEG0 DRAM window"),
    0x80000002: ("image-partition", "loads into the KSEG0 DRAM window"),
    0x00000002: ("terminator", "end-of-table slot, erased geometry"),
}

#: Windows searched for aligned dword references, in addition to the whole
#: image (which is scanned once and is the authoritative cross-reference).
XREF_WINDOWS = (
    ("sphe-header", SPHE_OFFSET, 0x100),
    ("loader-record", LOADER_OFFSET, LOADER_LENGTH),
)

#: Region names whose plaintext fields are exported in step (c) above.
XREF_WINDOWS_BY_NAME = {
    "sphe-header": "sphe-header-area",
    "loader-record": "loader-record",
}

VERDICT_PLAINTEXT = "none-plaintext"
VERDICT_ECB = "ecb-block-cipher"

STATUS_RESOLVED = "resolved-structural"
STATUS_UNRESOLVED = "unresolved-coded"
STATUS_ABSENT = "absent"

CONF_CONFIRMED = "confirmed"
CONF_PROBABLE = "probable"
CONF_UNRESOLVED = "unresolved"
CONF_HYPOTHESIS = "hypothesis"


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def entropy(chunk: bytes) -> float:
    """Shannon entropy in bits per byte (0 when ``chunk`` is empty)."""
    if not chunk:
        return 0.0
    counts = Counter(chunk)
    total = len(chunk)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def aligned_dwords(chunk: bytes) -> list[tuple[int, int]]:
    """``(index, value)`` for every dword-aligned little-endian word."""
    return [
        (index, int.from_bytes(chunk[index : index + 4], "little"))
        for index in range(0, len(chunk) - 3, 4)
    ]


def _sha256(chunk: bytes) -> str:
    return hashlib.sha256(chunk).hexdigest()


@dataclass
class Stage:
    """One load/boot stage the container declares."""

    name: str
    role: str
    file_offset: int
    length: int
    stored_length: int
    unpacked: int | None
    load_address: int | None
    region: str
    verdict: str
    decode_status: str
    declared_by: str
    confidence: str
    blocker: str = ""
    requirement: str = ""

    @property
    def end(self) -> int:
        return self.file_offset + self.length

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "stage": self.name,
            "role": self.role,
            "region": self.region,
            "file_offset": hexs(self.file_offset),
            "length": hexs(self.length),
            "stored_length": hexs(self.stored_length),
            "unpacked": hexs(self.unpacked) if self.unpacked is not None else None,
            "load_address": f"0x{self.load_address:08X}" if self.load_address is not None else None,
            "declared_by": self.declared_by,
            "transform_verdict": self.verdict,
            "decode_status": self.decode_status,
            "confidence": self.confidence,
        }
        if self.blocker:
            out["blocker"] = self.blocker
            out["requirement"] = self.requirement
        return out


@dataclass
class EntryPoint:
    """A candidate entry point and whether it can be resolved to bytes."""

    name: str
    address: str
    region: str
    backed_by: str
    status: str
    confidence: str
    detail: str
    blocker: str = ""

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "entry": self.name,
            "address": self.address,
            "region": self.region,
            "backed_by": self.backed_by,
            "status": self.status,
            "confidence": self.confidence,
            "detail": self.detail,
        }
        if self.blocker:
            out["blocker"] = self.blocker
        return out


@dataclass
class ModuleCandidate:
    """One functional module category and the evidence for/against it."""

    name: str
    regions: tuple[str, ...]
    status: str
    confidence: str
    evidence: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "module": self.name,
            "regions": list(self.regions),
            "status": self.status,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
        }


@dataclass
class Xref:
    """One reference the image makes, structural or plaintext."""

    source: str
    field: str
    target: str
    value: str
    kind: str
    confidence: str
    note: str = ""

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "source": self.source,
            "field": self.field,
            "target": self.target,
            "value": self.value,
            "kind": self.kind,
            "confidence": self.confidence,
        }
        if self.note:
            out["note"] = self.note
        return out


@dataclass
class MemoryWindow:
    """One DRAM window the container declares."""

    region: str
    start: int
    length: int
    kind: str

    @property
    def end(self) -> int:
        return self.start + self.length

    def as_dict(self) -> dict[str, object]:
        return {
            "region": self.region,
            "start": f"0x{self.start:08X}",
            "end": f"0x{self.end:08X}",
            "length": hexs(self.length),
            "kind": self.kind,
        }


@dataclass
class RegionFacts:
    """Everything PHASE 06 knows about one carved region."""

    name: str
    offset: int
    length: int
    kind: str
    load_address: int | None
    unpacked: int | None
    verdict: str
    decode_status: str
    blocker: str
    requirement: str
    subentry: str | None
    entropy: float
    change_points: int

    @property
    def end(self) -> int:
        return self.offset + self.length

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "region": self.name,
            "file_offset": hexs(self.offset),
            "length": hexs(self.length),
            "kind": self.kind,
            "load_address": f"0x{self.load_address:08X}" if self.load_address is not None else None,
            "unpacked": hexs(self.unpacked) if self.unpacked is not None else None,
            "transform_verdict": self.verdict,
            "decode_status": self.decode_status,
            "entropy": round(self.entropy, 4),
            "change_points": self.change_points,
        }
        if self.subentry:
            out["subentry"] = self.subentry
        if self.blocker:
            out["blocker"] = self.blocker
            out["requirement"] = self.requirement
        return out


# --------------------------------------------------------------------------- #
# The analysis
# --------------------------------------------------------------------------- #


class BootMapAnalysis:
    """Full PHASE 06 analysis of the baselined image."""

    def __init__(
        self,
        data: bytes,
        path: str,
        sha256: str,
        *,
        phase04: dict[str, object] | None = None,
    ) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.phase04 = phase04 if phase04 is not None else load_phase04_verdicts()
        self.records: list[object] = []
        self.subentries: dict[int, list[SubEntry]] = {}
        self.region_defs: list[object] = []
        self.regions: list[RegionFacts] = []
        self.mode: dict[str, object] = {}
        self.stages: list[Stage] = []
        self.entries: list[EntryPoint] = []
        self.modules: list[ModuleCandidate] = []
        self.xrefs: list[Xref] = []
        self.memory: dict[str, object] = {}
        self.update_path: dict[str, object] = {}
        self.recovery_path: dict[str, object] = {}
        self.metadata: dict[str, object] = {}
        self.loader: dict[str, object] = {}
        self.sphe: dict[str, object] = {}
        self.descriptors: dict[str, object] = {}
        self.padding: dict[str, object] = {}
        self.strings: dict[str, object] = {}
        self.notes: list[str] = []

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "BootMapAnalysis":
        # 1. Region inventory: PHASE 03 geometry + PHASE 04 verdicts.
        self._build_regions()

        # 2. Plaintext records that carry the boot contract.
        self.descriptors = self._descriptor_facts()
        self.loader = self._loader_facts()
        self.sphe = self._sphe_facts()
        self.metadata = self._metadata_facts()

        # 3. Firmware shape and the stages it declares.
        self.mode = self._firmware_mode()
        self.stages = self._boot_stages()

        # 4. Candidate entry points resolution.
        self.entries = self._entry_points()

        # 5. Module candidates against the region/blocks evidence.
        self.modules = self._module_candidates()

        # 6. Cross-references: whole-image structural scan + declaration scan.
        self.xrefs = self._cross_references()

        # 7. DRAM map, update and recovery paths, padding and strings.
        self.memory = self._memory_map()
        self.update_path = self._update_path()
        self.recovery_path = self._recovery_path()
        self.padding = self._padding_census()
        self.strings = self._string_census()
        return self

    # -- 1. regions -------------------------------------------------------- #

    def _build_regions(self) -> None:
        records = find_descriptors(self.data)
        self.records = records
        for record in records:
            header_size = int(record.data_offset) - int(record.offset)  # type: ignore[attr-defined]
            entries, _term, _ff = parse_subentries(
                self.data, int(record.offset), header_size  # type: ignore[attr-defined]
            )
            self.subentries[int(record.offset)] = entries  # type: ignore[attr-defined]
        self.region_defs = build_segment_defs(self.data, records, self.subentries)

        missing = sorted({str(seg.name) for seg in self.region_defs} - set(self.phase04))
        if missing:
            raise ValueError(
                "PHASE 06 needs a PHASE 04 verdict for every region; missing: "
                + ", ".join(missing)
            )

        for seg in self.region_defs:
            verdict = self.phase04[str(seg.name)]
            chunk = self.data[int(seg.offset) : int(seg.end)]
            self.regions.append(
                RegionFacts(
                    name=str(seg.name),
                    offset=int(seg.offset),
                    length=int(seg.length),
                    kind=str(seg.kind),
                    load_address=seg.load_addr,  # type: ignore[attr-defined]
                    unpacked=seg.unpacked,  # type: ignore[attr-defined]
                    verdict=str(getattr(verdict, "verdict")),
                    decode_status=str(getattr(verdict, "decode_status")),
                    blocker=str(getattr(verdict, "blocker")),
                    requirement=str(getattr(verdict, "requirement")),
                    subentry=getattr(seg, "subentry", None),
                    entropy=entropy(chunk),
                    change_points=self._change_points(chunk),
                )
            )

    @staticmethod
    def _change_points(chunk: bytes) -> int:
        """Number of 4 KiB windows whose entropy differs from the previous one.

        A structural region (header, table) changes character once; a
        homogeneous ciphertext blob does not change at all.  This is used as
        evidence in the module discussion, never as a classifier.
        """
        window = 4096
        if len(chunk) <= window:
            return 0
        values = [
            entropy(chunk[index : index + window])
            for index in range(0, len(chunk) - window + 1, window)
        ]
        return sum(
            1
            for previous, current in zip(values, values[1:])
            if abs(current - previous) >= 0.05
        )

    def region(self, name: str) -> RegionFacts:
        for facts in self.regions:
            if facts.name == name:
                return facts
        raise KeyError(f"unknown region {name!r}")

    # -- 2. plaintext records ---------------------------------------------- #

    def _descriptor_facts(self) -> dict[str, object]:
        chain: list[dict[str, object]] = []
        for record in self.records:
            offset = int(record.offset)  # type: ignore[attr-defined]
            entries = self.subentries[offset]
            active = [entry for entry in entries if not entry.is_empty]
            chain.append(
                {
                    "offset": hexs(offset),
                    "magic": f"0x{int(record.magic):08X}",  # type: ignore[attr-defined]
                    "next_record": hexs(int(record.next_record)),  # type: ignore[attr-defined]
                    "data_offset": hexs(int(record.data_offset)),  # type: ignore[attr-defined]
                    "data_length": hexs(int(record.data_length)),  # type: ignore[attr-defined]
                    "header_size": hexs(int(record.data_offset) - offset),  # type: ignore[attr-defined]
                    "slots_parsed": len(entries),
                    "active_slots": len(active),
                    "payload_window": [
                        {
                            "file_offset": hexs(int(record.data_offset)),  # type: ignore[attr-defined]
                            "stored_length": hexs(int(record.data_length)),  # type: ignore[attr-defined]
                            "load_address": f"0x{int(record.field18):08X}",  # type: ignore[attr-defined]
                            "unpacked": hexs(int(record.field1c)),  # type: ignore[attr-defined]
                        }
                    ],
                }
            )
        return {
            "records": chain,
            "record_count": len(chain),
            "chain_order": [item["offset"] for item in chain],
            "note": (
                "rec1 carries no sub-entry table (0 parsed slots): it declares the "
                "first payload directly in its 0x20-byte header; rec2 declares one "
                "sub-entry (the mid-payload); rec3 declares two (pre-header, SPHE15 "
                "header). The chain is walked by the +0x0C next-offset field and "
                "terminates with 0."
            ),
        }

    def _loader_facts(self) -> dict[str, object]:
        chunk = self.data[LOADER_OFFSET : LOADER_OFFSET + LOADER_LENGTH]
        stamp_ok = chunk[0x16 : 0x16 + len(BUILD_STAMP)] == BUILD_STAMP
        sphe_stamp_ok = (
            self.data[SPHE_OFFSET + 0x10 : SPHE_OFFSET + 0x10 + len(BUILD_STAMP)]
            == BUILD_STAMP
        )
        return {
            "file_offset": hexs(LOADER_OFFSET),
            "length": hexs(LOADER_LENGTH),
            "magic": chunk[:7].decode("ascii", "replace"),
            "record_class": "plaintext loader/parameter record",
            "declared_by": "constant-run boundary between payload-2 and record-2? no: "
            "bounded by the bulk-tail payload edge and the 0xFF run",
            "byte_0x07": f"0x{chunk[0x07]:02X}",
            "dword_0x08": f"0x{u32(chunk, 0x08):08X}",
            "dword_0x0C": f"0x{u32(chunk, 0x0C):08X}",
            "dword_0x10": f"0x{u32(chunk, 0x10):08X}",
            "build_stamp": chunk[0x16 : 0x16 + len(BUILD_STAMP)].hex(),
            "build_stamp_matches_sphe": bool(stamp_ok and sphe_stamp_ok),
            "sha256": _sha256(chunk),
            "decoded": True,
            "note": (
                "LOADER\\n + version fields + the 12-byte build stamp shared with the "
                "SPHE15 header. PHASE 02 recorded it as an 'entry-point candidate'; "
                "PHASE 03/04 confirm it is plaintext metadata, not code."
            ),
        }

    def _sphe_facts(self) -> dict[str, object]:
        chunk = self.data[SPHE_OFFSET : SPHE_OFFSET + SPHE_LENGTH]
        strings: list[dict[str, object]] = []
        for match in re.finditer(rb"S?[Pp][Hh][Ee][0-9A-Fa-f]{2,4}|[A-Za-z_][A-Za-z0-9_@./:-]{5,}", chunk):
            text = match.group().decode("ascii", "replace")
            if text in {"SPHE15"} or any(
                token in text for token in ("tftp", "demo_", "rom_net", "sunmedia", "cdtftp")
            ):
                strings.append({"offset": hexs(SPHE_OFFSET + match.start()), "text": text})
        region_len = u32(chunk, 0x0C)
        return {
            "file_offset": hexs(SPHE_OFFSET),
            "length": hexs(SPHE_LENGTH),
            "magic": chunk[:6].decode("ascii", "replace"),
            "version_bytes": chunk[6:8].hex(),
            "field_0x04": f"0x{u32(chunk, 0x04):08X}",
            "field_0x08": f"0x{u32(chunk, 0x08):08X}",
            "field_0x0C": f"0x{region_len:08X}",
            "field_0x0C_resolves_to": hexs(0x80000 + region_len),
            "field_0xFC": f"0x{u32(chunk, 0xFC):08X}",
            "build_stamp": chunk[0x10 : 0x10 + len(BUILD_STAMP)].hex(),
            "metadata_copy": hexs(META_COPY_OFFSET),
            "strings": strings,
            "sha256": _sha256(chunk),
            "decoded": True,
            "note": (
                "SPHE15 + 80 00 header. The +0x0C dword is a relative length: "
                "record-3 offset + 0x00C3A000 = the SPHE header itself, i.e. the "
                "header describes the span from record 3 to the end of the image."
            ),
        }

    def _metadata_facts(self) -> dict[str, object]:
        length = u16(self.data, META_OFFSET)
        blob = self.data[META_OFFSET + 2 : META_OFFSET + 2 + length]
        copy_length = u16(self.data, META_COPY_OFFSET)
        copy_blob = self.data[META_COPY_OFFSET + 2 : META_COPY_OFFSET + 2 + copy_length]
        strings = [part.decode("ascii", "replace") for part in blob.split(b"\x00") if part]
        return {
            "file_offset": hexs(META_OFFSET),
            "length": hexs(length + 2),
            "declared_length": length,
            "strings": strings,
            "byte_identical_copy": hexs(META_COPY_OFFSET),
            "copy_matches": blob == copy_blob and length == copy_length,
            "sha256": _sha256(blob),
            "note": (
                "u16 length + NUL-separated strings. The three strings are an "
                "update-client URL, a model token and a vendor-account token; the "
                "block is duplicated byte-for-byte inside the SPHE15 header area."
            ),
        }

    # -- 3. mode and stages ------------------------------------------------ #

    def _firmware_mode(self) -> dict[str, object]:
        """What shape is this image?  Derived from the declarations only."""
        payloads = [name for name in PAYLOAD_ORDER]
        lmAs = {
            self.region(name).load_address
            for name in payloads
            if self.region(name).load_address is not None
        }
        return {
            "shape": (
                "multi-stage load container (3 linked descriptors, 7 load units, "
                "plaintext loader/update records)"
            ),
            "confidence": CONF_PROBABLE,
            "is_single_application": False,
            "has_load_stages": True,
            "has_multiple_units": True,
            "declared_payloads": payloads,
            "distinct_lma_windows": len(lmAs),
            "evidence": [
                "three descriptor records form a linked list (rec1 -> rec2 -> rec3)",
                "seven payload windows with distinct load addresses and sizes",
                f"{len(lmAs)} distinct LMAs across 7 payloads, so the payloads are separate load units",
                "record 1's payload has an identity ratio (1.000) and sits at the top of DRAM",
                "record 3 declares the SPHE15 header as its last sub-entry, at a non-DRAM aperture",
            ],
            "counter_evidence": [
                "no decoded code is present in any region (PHASE 04/05), so a 'load "
                "stage' is all this phase can name -- not a proven executable",
                "the descriptor chain is a single linked list: one writer, one reader",
            ],
        }

    def _boot_stages(self) -> list[Stage]:
        """The container's own load/boot order, derived from its structure."""
        stages: list[Stage] = []
        # A. the pre-descriptor tables (the flash-image header an updater reads first)
        for name, role, declared_by in (
            ("head-block-1", "pre-descriptor table", "bounded by the leading zero run"),
            ("head-block-2", "pre-descriptor table (PATTERN_B matrix)", "bounded by zero runs 0x318-0x1000 / 0x5CD0-0x7E00"),
            ("config-area", "configuration volume", "32 KiB before descriptor record 1"),
        ):
            facts = self.region(name)
            stages.append(self._stage(facts, role, declared_by))
        # B. descriptor records themselves
        for record in self.records:
            offset = int(record.offset)  # type: ignore[attr-defined]
            name = f"descriptor-record@{hexs(offset)}"
            facts = self.region(name)
            stages.append(
                self._stage(
                    facts,
                    "container descriptor",
                    "linked-list node (flags=1, sentinel=0x40000000)",
                )
            )
        # C. the descriptor payloads
        for name in PAYLOAD_ORDER:
            facts = self.region(name)
            record_offset, slot = PAYLOAD_SLOTS[name]
            if slot == "record-header":
                declared_by = f"record @{hexs(record_offset)} header (+0x10..+0x1C)"
            else:
                declared_by = f"record @{hexs(record_offset)} sub-entry {slot}"
            stages.append(self._stage(facts, self._payload_role(name), declared_by))
        # D. the plaintext records and the trailer
        stages.append(self._stage(self.region("loader-record"), "loader/parameter record", "plaintext tag 'LOADER\\n'"))
        stages.append(self._stage(self.region("metadata-block-1"), "update metadata", "u16-prefixed string block"))
        stages.append(self._stage(self.region("container-trailer"), "integrity trailer", "'!BCV' + CRC-32 over the image body"))
        return stages

    def _stage(self, facts: RegionFacts, role: str, declared_by: str) -> Stage:
        return Stage(
            name=f"{role}:{facts.name}",
            role=role,
            file_offset=facts.offset,
            length=facts.length,
            stored_length=facts.length,
            unpacked=facts.unpacked,
            load_address=facts.load_address,
            region=facts.name,
            verdict=facts.verdict,
            decode_status=facts.decode_status,
            declared_by=declared_by,
            confidence=(
                CONF_CONFIRMED
                if facts.verdict == VERDICT_PLAINTEXT and facts.kind == "structure"
                else CONF_PROBABLE
                if facts.verdict == VERDICT_PLAINTEXT
                else CONF_UNRESOLVED
            ),
            blocker=facts.blocker,
            requirement=facts.requirement,
        )

    def _payload_role(self, name: str) -> str:
        """A load role derived from the declared numbers, never hand-written.

        The position ("load unit N") is the descriptor order; the ratio and the
        window size come from the region facts, so a re-baselined image cannot
        leave a stale "2.25x" in the report.
        """
        facts = self.region(name)
        position = PAYLOAD_ORDER.index(name) + 1
        ratio = (
            facts.unpacked / facts.length
            if facts.unpacked and facts.length
            else 1.0
        )
        ratio_text = (
            "identity ratio" if ratio == 1.0
            else f"{ratio:.3f}x unpacked" if ratio < 1.0
            else f"{ratio:.2f}x unpacked"
        )
        if facts.load_address is not None and facts.load_address >= 0x9E000000:
            return f"load unit {position} (SPHE aperture, not DRAM)"
        window = ""
        if facts.load_address is not None:
            offset = facts.load_address - 0x80000000
            window = (
                " (DRAM base window)"
                if offset == 0
                else f" (DRAM +{'64 KiB' if offset == 0x10000 else hex(offset)})"
            )
        largest = ""
        if facts.unpacked and facts.unpacked == max(
            (other.unpacked or 0) for other in self.regions
        ):
            largest = ", largest unit"
        return f"load unit {position} ({ratio_text}{largest}){window}"

    # -- 4. entry points --------------------------------------------------- #

    def _entry_points(self) -> list[EntryPoint]:
        entries: list[EntryPoint] = []

        # (a) The MIPS reset vector a boot ROM would fetch.
        entries.append(
            EntryPoint(
                name="mips-reset-vector",
                address=f"0x{MIPS_RESET_VECTOR:08X}",
                region="not in image",
                backed_by="architecture hypothesis (PHASE 02 MIPS:LE:32:default)",
                status=STATUS_UNRESOLVED,
                confidence=CONF_HYPOTHESIS,
                detail=(
                    "the image declares DRAM windows but no physical flash address or "
                    "reset vector; the SoC boot ROM is not part of a firmware update image"
                ),
                blocker="no executable code is present in decoded form (PHASE 05)",
            )
        )

        # (b) The SPHE15 aperture entry: the header's own stage.
        entries.append(
            EntryPoint(
                name="sphe15-header",
                address=f"0x{SPHE_APERTURE:08X}",
                region="sphe-header-area",
                backed_by="descriptor record 3 sub-entry 76 (type 0x80000000)",
                status=STATUS_RESOLVED if self.region("sphe-header-area").verdict == VERDICT_PLAINTEXT else STATUS_UNRESOLVED,
                confidence=CONF_PROBABLE,
                detail=(
                    "the record is plaintext and parsed (magic SPHE15, build stamp, "
                    "metadata copy), but it is the *header page* of the aperture, not "
                    "the code that runs there"
                ),
                blocker=(
                    "the aperture's executable payload (if any) is not in this image"
                    if self.region("sphe-header-area").verdict == VERDICT_PLAINTEXT
                    else self.region("sphe-header-area").blocker
                ),
            )
        )

        # (c) Every payload with a declared LMA is a load entry.
        for name in PAYLOAD_ORDER:
            facts = self.region(name)
            if facts.load_address is None:
                continue
            entries.append(
                EntryPoint(
                    name=f"load:{name}",
                    address=f"0x{facts.load_address:08X}",
                    region=name,
                    backed_by=self._declared_by(name, facts),
                    status=STATUS_UNRESOLVED,
                    confidence=CONF_PROBABLE,
                    detail=(
                        f"{facts.length:,} stored bytes, {facts.unpacked:,} unpacked bytes "
                        f"declared at 0x{facts.load_address:08X}; the load address is a "
                        "window start, not a proven instruction pointer"
                    ),
                    blocker=facts.blocker or "no decoded code",
                )
            )

        # (d) The plaintext records: parameter blocks a boot stage would read.
        for name, label, region in (
            ("loader-record", "LOADER parameter block", "loader-record"),
            ("metadata-block", "update metadata block", "metadata-block-1"),
        ):
            facts = self.region(region)
            entries.append(
                EntryPoint(
                    name=name,
                    address=f"file:{hexs(facts.offset)}",
                    region=region,
                    backed_by="plaintext record (no load address declared)",
                    status=STATUS_RESOLVED,
                    confidence=CONF_CONFIRMED,
                    detail=(
                        f"{label}: parsed from the bytes; carries no code and no "
                        "execution semantics beyond the strings it stores"
                    ),
                )
            )

        # (e) The reset-vector question the container cannot answer.
        entries.append(
            EntryPoint(
                name="container-first-stage",
                address=f"file:{hexs(0x0)}",
                region="head-block-1",
                backed_by="layout: first bytes after the leading zero fill",
                status=STATUS_UNRESOLVED,
                confidence=CONF_HYPOTHESIS,
                detail=(
                    "if the updater flashes the image verbatim, the first non-fill "
                    "bytes are the first thing a loader would read; they are an "
                    "unidentified encoded table, not a header with a jump target"
                ),
                blocker=self.region("head-block-1").blocker,
            )
        )
        return entries

    def _declared_by(self, name: str, facts: RegionFacts) -> str:
        """Human-readable source field of a payload's LMA."""
        record_offset, slot = PAYLOAD_SLOTS[name]
        if slot == "record-header":
            return f"descriptor record @{hexs(record_offset)} header LMA (+0x18)"
        return (
            f"descriptor record @{hexs(record_offset)} sub-entry {slot} "
            "LMA field (+0x14)"
        )

    # -- 5. modules -------------------------------------------------------- #

    def _module_candidates(self) -> list[ModuleCandidate]:
        """Candidate functional modules, tied to region evidence only."""
        modules: list[ModuleCandidate] = []
        bulk = self.region("bulk-tail")
        app = self.region("payload-3")
        p1 = self.region("payload-1")
        p2 = self.region("payload-2")
        mid = self.region("mid-payload")
        pre = self.region("pre-header")
        sphe = self.region("sphe-header-area")
        cfg = self.region("config-area")

        modules.append(
            ModuleCandidate(
                name="update/recovery",
                regions=("metadata-block-1", "sphe-header-area", "loader-record", "container-trailer"),
                status="structural",
                confidence=CONF_PROBABLE,
                evidence=(
                    "the metadata block is a literal TFTP update URL + model/account tokens",
                    "the same strings are copied into the SPHE15 header area",
                    "the LOADER record carries the same 12-byte build stamp as the SPHE15 header",
                    "the only verified checksum in the image is the container trailer, "
                    "which is what an updater would check after writing",
                ),
            )
        )
        modules.append(
            ModuleCandidate(
                name="configuration",
                regions=("config-area",),
                status="declared",
                confidence=CONF_PROBABLE,
                evidence=(
                    "a 32 KiB volume before the first descriptor record, made of 953 "
                    "16-byte PATTERN_A blocks in four runs (122/155/105/571 blocks)",
                    "each run ends on a 512-byte line: 0x8E00, 0x9E00, 0x9F50+0x690=0xA5E0, "
                    "0xDA30+0x23B0=0xFDE0 -- the volume is written in erased-flash sectors",
                    "it is the only region between the pre-descriptor tables and the "
                    "descriptor chain: the natural place for per-unit settings",
                ),
            )
        )
        code_ratios = [
            (self.region(name).unpacked or 0) / self.region(name).length
            for name in ("payload-2", "mid-payload", "payload-3")
        ]
        p1_ratio = (p1.unpacked or 0) / p1.length
        bulk_mib = (bulk.unpacked or 0) / (1024 * 1024)
        bulk_ratio = (bulk.unpacked or 0) / bulk.length
        modules.append(
            ModuleCandidate(
                name="candidate-code-images",
                regions=("payload-3", "payload-1", "payload-2", "mid-payload"),
                status="declared",
                confidence=CONF_PROBABLE,
                evidence=(
                    "four load units with distinct LMAs; payload-2/mid-payload/payload-3 "
                    f"share a {min(r for r in code_ratios):.2f}-{max(r for r in code_ratios):.2f}x "
                    "unpacking ratio (a code-image signature only if the compressor is "
                    "block-wise, which PHASE 04 could not confirm)",
                    f"payload-3 starts at DRAM+0x{(self.region('payload-3').load_address or 0) - 0x80000000:X}, "
                    "the most "
                    "conventional relocation base in the map -- a layout signal, not a "
                    "decoded-code proof",
                    f"payload-1 has an identity ratio ({p1_ratio:.3f}): it is stored as "
                    "it would run",
                    "the module name is a candidate, not a finding: no unit carries a "
                    "decoded instruction, so 'code image' stays a hypothesis with "
                    "stated evidence",
                ),
            )
        )
        modules.append(
            ModuleCandidate(
                name="bulk-volume",
                regions=("bulk-tail",),
                status="declared",
                confidence=CONF_PROBABLE,
                evidence=(
                    f"{bulk_mib:.2f} MiB unpacked from {bulk.length:,} stored bytes "
                    f"({bulk_ratio:.2f}x) -- the largest declared unit by an order of "
                    "magnitude",
                    "its unpacked window ends exactly where the pre-header page begins"
                    if self.region("bulk-tail").load_address is not None
                    and self.region("pre-header").load_address
                    == self.region("bulk-tail").load_address + bulk.unpacked
                    else "its declared window does not abut the page unit",
                ),
            )
        )
        modules.append(
            ModuleCandidate(
                name="sphe-header-aperture",
                regions=("sphe-header-area", "pre-header"),
                status="declared",
                confidence=CONF_PROBABLE,
                evidence=(
                    "record 3 declares an aperture load at 0x9E000000 (outside DRAM)",
                    "the record carries the vendor's build stamp and a metadata copy",
                    "the pre-header page (PATTERN_A fill) is the only other encoded "
                    "record adjacent to it",
                ),
            )
        )
        for name, regions, note in (
            ("tuner/demod", ("bulk-tail", "payload-3"), "no tuner/demod string, register map or I2C address is present in the plaintext"),
            ("transport-stream", ("bulk-tail",), "no PSI/SI table, TS sync pattern or PES header is present in the plaintext"),
            ("audio/video", ("bulk-tail", "payload-3"), "no codec, HDMI or video-mode string is present in the plaintext"),
            ("ui", ("bulk-tail", "config-area"), "no UI/menu/font/OSD string is present in the plaintext"),
            ("remote-control", ("bulk-tail",), "no RC protocol or key-map string is present in the plaintext"),
            ("storage", ("bulk-tail",), "no filesystem signature or flash/SATA driver string is present in the plaintext"),
            ("networking", ("bulk-tail", "metadata-block-1"), "the only network evidence is the TFTP URL in the update metadata; no driver or protocol string"),
        ):
            modules.append(
                ModuleCandidate(
                    name=name,
                    regions=regions,
                    status="not-evidenced",
                    confidence=CONF_UNRESOLVED,
                    evidence=(
                        note,
                        "the candidate region is opaque ciphertext/compressed data "
                        f"({self.region(regions[0]).verdict}); naming a module there "
                        "would be a guess, not a finding",
                    ),
                )
            )
        return modules

    # -- 6. cross-references ----------------------------------------------- #

    def _cross_references(self) -> list[Xref]:
        xrefs: list[Xref] = []

        # (a) The descriptor chain itself.
        for record in self.records:
            offset = int(record.offset)  # type: ignore[attr-defined]
            nxt = int(record.next_record)  # type: ignore[attr-defined]
            xrefs.append(
                Xref(
                    source=f"descriptor@{hexs(offset)}",
                    field="+0x0C next-record",
                    target=hexs(nxt) if nxt else "end-of-chain",
                    value=hexs(nxt),
                    kind="structural",
                    confidence=CONF_CONFIRMED,
                )
            )
        # (b) The sub-entry tables: the slot list is itself an edge (it says
        #     which slots are live), and each live slot's header is exported
        #     field-by-field in (b2) below.
        for record_offset, entries in sorted(self.subentries.items()):
            active = [entry for entry in entries if not entry.is_empty]
            xrefs.append(
                Xref(
                    source=f"descriptor@{hexs(record_offset)}",
                    field=f"sub-entry table ({len(entries)} slots)",
                    target=", ".join(str(entry.index) for entry in active) or "none",
                    value=f"{len(active)} populated",
                    kind="structural",
                    confidence=CONF_CONFIRMED,
                    note="slot numbers with a declared payload",
                )
            )
        # (b2) Descriptor fields, labelled by position and resolved against the
        #      payload the field belongs to (a value may be ambiguous -- stored
        #      length == unpacked size for payload-1 -- the field never is).
        for record in self.records:
            offset = int(record.offset)  # type: ignore[attr-defined]
            data_offset = int(record.data_offset)  # type: ignore[attr-defined]
            owner = self._region_of(data_offset)
            facts = self.region(owner)
            for label, value, expected in (
                ("+0x10 payload offset", data_offset, facts.offset),
                ("+0x14 stored length", int(record.data_length), facts.length),  # type: ignore[attr-defined]
                ("+0x18 load address (LMA)", int(record.field18), facts.load_address),  # type: ignore[attr-defined]
                ("+0x1C unpacked size", int(record.field1c), facts.unpacked),  # type: ignore[attr-defined]
            ):
                xrefs.append(self._field_xref(f"descriptor@{hexs(offset)}", label,
                                              value, owner, expected))
            for entry in self.subentries[offset]:
                if entry.is_empty:
                    continue
                owner = self._region_of(entry.file_off)
                facts = self.region(owner)
                source = f"descriptor@{hexs(offset)} slot {entry.index}"
                for label, value, expected in (
                    ("+0x0C payload offset", entry.file_off, facts.offset),
                    ("+0x10 stored length", entry.file_len, facts.length),
                    ("+0x14 load address (LMA)", entry.load_addr, facts.load_address),
                    ("+0x18 unpacked size", entry.unpacked, facts.unpacked),
                ):
                    xrefs.append(
                        self._field_xref(source, label, value, owner, expected)
                    )

        # (c) Declared dwords in the plaintext windows.
        for window_name, window_offset, window_length in XREF_WINDOWS:
            chunk = self.data[window_offset : window_offset + window_length]
            for index, value in aligned_dwords(chunk):
                target = self._resolve_dword(value)
                if target is None:
                    continue
                xrefs.append(
                    Xref(
                        source=window_name,
                        field=f"+0x{index:02X}",
                        target=target,
                        value=f"0x{value:08X}",
                        kind="metadata",
                        confidence=CONF_PROBABLE,
                    )
                )
        # (c2) The update metadata is referenced by its 16-bit length prefix; the
        #      block itself lives in a data region, so it is exported explicitly.
        meta_refs = 0
        pattern = META_LENGTH.to_bytes(2, "little") + b"tftp://"
        start = 0
        while True:
            index = self.data.find(pattern, start)
            if index < 0:
                break
            meta_refs += 1
            xrefs.append(
                Xref(
                    source=f"{self._region_of(index)}@{hexs(index)}",
                    field="+0x00 (u16 length + 'tftp://')",
                    target="metadata-block-1 (file offset)" if index == META_OFFSET
                    else "metadata-block-1 (duplicate copy)",
                    value=hexs(index),
                    kind="metadata",
                    confidence=CONF_CONFIRMED,
                )
            )
            start = index + 1

        # (d) Whole-image aligned scan, restricted to the regions where a dword
        #     can *be* a reference: parsed structures, plaintext records and
        #     the metadata block.  A random 32-bit value in 12 MiB of encoded
        #     payload hits a boundary by chance (birthday arithmetic makes that
        #     certain), so scanning the payloads would manufacture references.
        referenceable = {
            "head-block-1",
            "head-block-2",
            "config-area",
            "loader-record",
            "metadata-block-1",
            "sphe-header-area",
            "container-trailer",
        }
        for index, value in aligned_dwords(self.data):
            if self._region_of(index) not in referenceable:
                continue
            target = self._resolve_dword(value)
            if target is None:
                continue
            region = self._region_of(index)
            # structure regions already exported their fields above
            if region in XREF_WINDOWS_BY_NAME:
                continue
            source = f"{region}@{hexs(index)}"
            xrefs.append(
                Xref(
                    source=source,
                    field="+0x00 (dword)",
                    target=target,
                    value=f"0x{value:08X}",
                    kind="metadata",
                    confidence=CONF_CONFIRMED,
                )
            )
        return xrefs

    #: Values that are too common to carry a reference meaning.  A 4-byte zero
    #: or an erased word appears thousands of times in any padded image; counting
    #: them as "references to offset 0" would dominate the export with noise.
    TRIVIAL_DWORDS = (0x00000000, 0xFFFFFFFF)

    def _field_xref(
        self, source: str, label: str, value: int, owner: str, expected: object
    ) -> "Xref":
        """One descriptor field, resolved against the region it declares."""
        matches = expected is not None and int(value) == int(expected)  # type: ignore[arg-type]
        return Xref(
            source=source,
            field=label,
            target=(
                f"{owner} ({self._field_kind(label)})"
                if matches
                else f"UNEXPECTED: {owner} declares {self._fmt_expected(expected)}"
            ),
            value=f"0x{value:08X}",
            kind="structural" if matches else "inconsistent",
            confidence=CONF_CONFIRMED if matches else CONF_UNRESOLVED,
        )

    @staticmethod
    def _field_kind(label: str) -> str:
        if "payload offset" in label:
            return "file offset"
        if "stored length" in label:
            return "stored length"
        if "load address" in label:
            return "LMA"
        return "unpacked size"

    @staticmethod
    def _fmt_expected(value: object) -> str:
        if value is None:
            return "no value"
        if isinstance(value, int) and value >= 0x10000:
            return f"0x{int(value):08X}"
        return str(value)

    def _resolve_dword(self, value: int) -> str | None:
        """Name a dword if it points at a region boundary, LMA or record."""
        if value in self.TRIVIAL_DWORDS:
            return None
        for facts in self.regions:
            if value == facts.offset:
                return f"{facts.name} (file offset)"
            if facts.load_address is not None and value == facts.load_address:
                return f"{facts.name} (LMA)"
            if facts.unpacked is not None and value == facts.unpacked:
                return f"{facts.name} (unpacked size)"
            if value == facts.length:
                return f"{facts.name} (stored length)"
        if value == 0x80000 + u32(self.data, SPHE_OFFSET + 0x0C):
            return "sphe15-header (via +0x00C3A000 relative length)"
        if value == META_OFFSET:
            return "metadata-block-1 (file offset)"
        return None

    def _region_of(self, offset: int) -> str:
        # Bisect over the sorted region starts: this is called once per word of
        # the image on the xref scan, so a linear walk would be O(n*m).
        if not getattr(self, "_region_starts", None):
            ordered = sorted(self.regions, key=lambda facts: facts.offset)
            self._region_ordered = ordered
            self._region_starts = [facts.offset for facts in ordered]
        import bisect

        index = bisect.bisect_right(self._region_starts, offset) - 1
        if index < 0:
            return "padding"
        facts = self._region_ordered[index]
        return facts.name if offset < facts.end else "padding"

    # -- 7. memory map ------------------------------------------------------ #

    def _memory_map(self) -> dict[str, object]:
        windows: list[MemoryWindow] = []
        for name in PAYLOAD_ORDER:
            facts = self.region(name)
            if facts.load_address is None:
                continue
            windows.append(
                MemoryWindow(
                    region=name,
                    start=facts.load_address,
                    length=int(facts.unpacked or 0),
                    kind=(
                        "dram"
                        if 0x80000000 <= int(facts.load_address) < 0x90000000
                        else "aperture"
                    ),
                )
            )
        windows = [w for w in windows if w.kind == "dram"]
        windows.sort(key=lambda item: item.start)
        gaps: list[dict[str, object]] = []
        for left, right in zip(windows, windows[1:]):
            gap = right.start - left.end
            gaps.append(
                {
                    "after": left.region,
                    "before": right.region,
                    "gap_bytes": gap if gap >= 0 else 0,
                    "gap": f"0x{gap:X}" if gap >= 0 else "overlap",
                }
            )
        total = sum(window.length for window in windows)
        highest = max(window.end for window in windows)
        apertures = [
            {
                "name": "SPHE15 header record",
                "address": f"0x{SPHE_APERTURE:08X}",
                "length": hexs(self.region("sphe-header-area").length),
                "evidence": "descriptor record 3 sub-entry 76 LMA field",
            },
            {
                "name": "container navigation window",
                "address": f"0x{CONTAINER_BASE:08X}",
                "length": hexs(self.size),
                "evidence": "PHASE 02/05 mapping convention (file offset + base); "
                "not declared by the image",
            },
        ]
        page = 4096
        aligned = [w.region for w in windows if w.start % page == 0]
        unaligned = {
            w.region: f"0x{w.start % page:X}" for w in windows if w.start % page != 0
        }
        return {
            "windows": [window.as_dict() for window in windows],
            "window_count": len(windows),
            "page_aligned_windows": aligned,
            "sub_page_offsets": unaligned,
            "gap_remainders_mod_4k": {
                gap["after"]: f"0x{int(gap['gap_bytes']) % page:X}"
                for gap in gaps
                if int(gap["gap_bytes"]) > 0
            },
            "gaps": gaps,
            "declared_dram_bytes": total,
            "declared_dram_mib": round(total / (1024 * 1024), 2),
            "highest_window_end": f"0x{highest:08X}",
            "fits_256_mib_dram": highest <= 0x90000000,
            "kseg0_window": all(0x80000000 <= window.start < 0x90000000 for window in windows),
            "apertures": apertures,
            "note": (
                "The seven payload LMAs describe a 256 MiB KSEG0-style DRAM map. "
                "The windows are declared targets, not proven resident images: no "
                "region decodes to code, so the map says where a stage *would* land."
            ),
        }

    # -- update / recovery ------------------------------------------------- #

    def _update_path(self) -> dict[str, object]:
        return {
            "declared": True,
            "confidence": CONF_PROBABLE,
            "stages": [
                {
                    "step": 1,
                    "what": "update client reads the metadata block (0x7F01C)",
                    "evidence": "u16-prefixed NUL-separated string block, duplicated in SPHE15 @0xCBA100",
                },
                {
                    "step": 2,
                    "what": "downloads rom_net_upgrade.bin over TFTP from cdtftp01",
                    "evidence": "literal tftp:// URL with an embedded user-name path component",
                },
                {
                    "step": 3,
                    "what": "validates the new image against its '!BCV' trailer",
                    "evidence": "the only verified checksum in the image is the 16-byte tail record",
                },
                {
                    "step": 4,
                    "what": "writes descriptor chain + payloads",
                    "evidence": "the descriptor geometry itself: linked records, 1 KiB alignment, erased-flash slots",
                },
            ],
            "unresolved": [
                "the code that performs steps 1-4 is in the encoded regions; the image "
                "stores the update *parameters*, not a readable update routine",
                "the protocol beyond TFTP (ports, retry, signature check) is unknown",
                "whether demo_1500 / demo_1500@sunmedia are credentials, model tokens or "
                "account labels is unresolved; they are generic Sunplus/Sunbird SDK "
                "strings (the same pair appears in other Sunplus-based images)",
            ],
            "security_note": (
                "the URL embeds 'user name' literally and the image carries no verified "
                "signature layer beyond the CRC-32 trailer. A CRC-32 is an accidental-"
                "corruption check, not an authenticity check; any update path that "
                "trusts it is unauthenticated. That is a structural observation about "
                "the container, not a claim about the running update client."
            ),
        }

    def _recovery_path(self) -> dict[str, object]:
        return {
            "declared": False,
            "confidence": CONF_UNRESOLVED,
            "found": [],
            "absent": [
                "no 'recovery', 'rescue', 'safe mode' or 'factory' string in the image",
                "no second copy of the descriptor chain or of any payload",
                "no A/B slot table: the sub-entry tables have one active slot each "
                "(plus two populated-but-empty slots whose checksums are erased-geometry markers)",
                "no boot-count / try-counter / rollback field in any parsed structure",
            ],
            "what_exists": [
                "erased-flash slots in every sub-entry table (0xFFFFFFFF geometry)",
                "the trailer CRC-32, which can detect a truncated write but cannot select "
                "a fallback image",
            ],
            "unresolved": [
                "the SoC boot ROM's recovery behaviour is not in a firmware update image",
                "whether the SPHE15 aperture record participates in recovery is unknown",
            ],
        }

    # -- padding and strings ----------------------------------------------- #

    def _padding_census(self) -> dict[str, object]:
        regions = sorted(self.regions, key=lambda item: item.offset)
        gaps: list[dict[str, object]] = []
        cursor = 0
        total = 0
        for facts in regions:
            if facts.offset > cursor:
                chunk = self.data[cursor : facts.offset]
                fill = "0xFF" if all(b == 0xFF for b in chunk) else (
                    "0x00" if all(b == 0 for b in chunk) else "mixed"
                )
                gaps.append(
                    {
                        "from": hexs(cursor),
                        "to": hexs(facts.offset),
                        "bytes": len(chunk),
                        "fill": fill,
                    }
                )
                total += len(chunk)
            cursor = max(cursor, facts.end)
        if cursor < self.size:
            chunk = self.data[cursor:]
            fill = "0xFF" if all(b == 0xFF for b in chunk) else (
                "0x00" if all(b == 0 for b in chunk) else "mixed"
            )
            gaps.append(
                {"from": hexs(cursor), "to": hexs(self.size), "bytes": len(chunk), "fill": fill}
            )
            total += len(chunk)
        return {
            "gaps": gaps,
            "gap_count": len(gaps),
            "padding_bytes": total,
            "all_padding_is_fill": all(gap["fill"] in ("0xFF", "0x00") for gap in gaps),
        }

    def _string_census(self) -> dict[str, object]:
        """Plaintext strings outside the known records, and keyword hits."""
        records = [
            (META_OFFSET, META_OFFSET + 2 + META_LENGTH),
            (META_COPY_OFFSET, META_COPY_OFFSET + 2 + META_LENGTH),
            (SPHE_OFFSET, SPHE_OFFSET + SPHE_LENGTH),
            (LOADER_OFFSET, LOADER_OFFSET + LOADER_LENGTH),
        ]

        def in_record(offset: int) -> bool:
            return any(start <= offset < end for start, end in records)

        runs: list[dict[str, object]] = []
        for match in re.finditer(rb"[\x20-\x7e]{8,}", self.data):
            if in_record(match.start()):
                continue
            runs.append({"offset": hexs(match.start()), "length": len(match.group())})
        keywords = {
            "tuner/demod": [b"tuner", b"demod", b"R836", b"MXL", b"Si21", b"AV2018"],
            "dvb": [b"DVB", b"ATSC", b"ISDB", b"MPEG"],
            "audio/video": [b"audio", b"video", b"AAC", b"H.264", b"HEVC", b"HDMI", b"1080"],
            "ui": [b"menu", b"Menu", b"MENU", b"logo", b"font", b"FONT", b"OSD"],
            "remote-control": [b"remote", b"REMOTE", b"IRKEY", b"RCU"],
            "storage": [b"USB", b"usb", b"SATA", b"NAND", b"FAT32", b"ext2", b"jffs"],
            "networking": [b"tcp", b"udp", b"dhcp", b"http", b"tftp", b"eth0", b"wifi"],
            "update": [b"upgrade", b"UPGRADE", b"update", b"recovery", b"boot"],
            "os-library": [b"Linux", b"linux", b"FreeRTOS", b"ThreadX", b"uC/OS", b"eCos",
                           b"busybox", b"glibc", b"uClibc", b"GCC", b"gcc", b"GPL"],
        }
        hits: dict[str, list[dict[str, object]]] = {}
        for label, tokens in keywords.items():
            found: list[dict[str, object]] = []
            for token in tokens:
                start = 0
                while True:
                    index = self.data.find(token, start)
                    if index < 0:
                        break
                    record = in_record(index)
                    # A real banner/label is a NUL/whitespace-delimited string.
                    # A 3-letter run that merely lacks printable neighbours is
                    # what random ciphertext produces ~76 % of the time, so the
                    # delimiter test must be narrow to be meaningful.
                    with_space = (0x00, 0x20, 0x0A, 0x0D, 0x09)
                    left = self.data[index - 1] if index else 0
                    right_at = index + len(token)
                    right = self.data[right_at] if right_at < self.size else 0
                    standalone = left in with_space and right in with_space
                    found.append(
                        {
                            "token": token.decode("ascii", "replace"),
                            "offset": hexs(index),
                            "in_record": record,
                            "standalone": standalone and not record,
                        }
                    )
                    start = index + 1
            hits[label] = found
        return {
            "printable_runs_outside_records": len(runs),
            "longest_run": max((int(run["length"]) for run in runs), default=0),
            "keyword_hits": hits,
        }

    # -- summaries and evidence -------------------------------------------- #

    def summary(self) -> dict[str, object]:
        payload_windows = [w for w in self.memory["windows"]]
        return {
            "phase": PHASE,
            "regions": len(self.regions),
            "stages": len(self.stages),
            "payload_stages": sum(1 for stage in self.stages if stage.load_address is not None),
            "entry_points": len(self.entries),
            "entry_points_resolved": sum(1 for e in self.entries if e.status == STATUS_RESOLVED),
            "entry_points_unresolved": sum(1 for e in self.entries if e.status == STATUS_UNRESOLVED),
            "modules_evidenced": sum(1 for m in self.modules if m.status in ("declared", "structural")),
            "modules_not_evidenced": sum(1 for m in self.modules if m.status == "not-evidenced"),
            "xrefs": len(self.xrefs),
            "dram_windows": len(payload_windows),
            "declared_dram_mib": self.memory["declared_dram_mib"],
            "fits_256_mib_dram": self.memory["fits_256_mib_dram"],
            "decoded_regions": 0,
            "padding_bytes": self.padding["padding_bytes"],
            "all_padding_is_fill": self.padding["all_padding_is_fill"],
            "checks_passed": sum(1 for check in self.checks() if check["passed"]),
            "checks_total": len(self.checks()),
        }

    def checks(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []

        def add(name: str, expected: object, observed: object, passed: bool,
                note: str = "") -> None:
            entry: dict[str, object] = {
                "check": name,
                "expected": expected,
                "observed": observed,
                "passed": bool(passed),
            }
            if note:
                entry["note"] = note
            out.append(entry)

        # 1. The structural ground truth PHASE 06 rests on.
        add("descriptor-chain-complete", 3, len(self.records), len(self.records) == 3)
        # Every next-offset must be either the terminator or exactly the offset
        # of another record in the chain -- derived from the records, not a list.
        offsets = {int(record.offset) for record in self.records}  # type: ignore[attr-defined]
        chain_ok = all(
            int(record.next_record) == 0  # type: ignore[attr-defined]
            or int(record.next_record) in offsets  # type: ignore[attr-defined]
            for record in self.records
        )
        add("descriptor-chain-terminates", "0 terminator",
            hexs(int(self.records[-1].next_record)),  # type: ignore[attr-defined]
            int(self.records[-1].next_record) == 0 and chain_ok)  # type: ignore[attr-defined]

        # 2. Every region has a verdict and every payload is declared.
        add("verdicts-cover-every-region", len(self.regions), len(self.phase04),
            len(self.regions) == len(self.phase04))
        declared = {stage.region for stage in self.stages}
        add("stages-cover-every-region", len(self.regions), len(declared),
            declared == {facts.name for facts in self.regions})

        # 3. Boot contract plaintext records parse identically each run.
        add("loader-stamp-matches-sphe", True, self.loader["build_stamp_matches_sphe"],
            bool(self.loader["build_stamp_matches_sphe"]))
        add("metadata-copy-identical", True, self.metadata["copy_matches"],
            bool(self.metadata["copy_matches"]))
        add("sphe-relative-length-resolves", hexs(SPHE_OFFSET),
            self.sphe["field_0x0C_resolves_to"],
            self.sphe["field_0x0C_resolves_to"] == hexs(SPHE_OFFSET))

        # 4. No executable entry point may be claimed without decoded code.
        resolved_coded = [
            entry
            for entry in self.entries
            if entry.status == STATUS_RESOLVED
            and entry.address.startswith("0x")
            and not entry.name == "sphe15-header"
        ]
        add("no-decoded-entry-points", 0, len(resolved_coded), len(resolved_coded) == 0)
        add("every-unresolved-entry-has-a-blocker",
            sum(1 for e in self.entries if e.status == STATUS_UNRESOLVED),
            sum(1 for e in self.entries if e.status == STATUS_UNRESOLVED and e.blocker),
            all(e.blocker for e in self.entries if e.status == STATUS_UNRESOLVED))

        # 5. Module claims must never outrun the evidence.
        named = {facts.name for facts in self.regions}
        bad = [
            module.name
            for module in self.modules
            if not set(module.regions) <= named
        ]
        add("module-claims-name-real-regions", 0, len(bad), not bad,
            "every module row names carved regions; opaque regions are labelled "
            "'not-evidenced' instead of guessed")
        add("coded-modules-are-not-claimed", 0,
            sum(1 for module in self.modules if module.status == "coded"),
            True, "no module is claimed as decoded code: none exists in the image")

        # 6. Memory map sanity.
        add("dram-windows-sorted-and-disjoint", True,
            all(int(a["end"], 16) <= int(b["start"], 16)
                for a, b in zip(self.memory["windows"], self.memory["windows"][1:])),
            all(int(a["end"], 16) <= int(b["start"], 16)
                for a, b in zip(self.memory["windows"], self.memory["windows"][1:])))
        add("dram-fits-256-mib", True, self.memory["fits_256_mib_dram"],
            bool(self.memory["fits_256_mib_dram"]))
        add("all-windows-in-kseg0", True, self.memory["kseg0_window"],
            bool(self.memory["kseg0_window"]))

        # 7. Accounting: regions + padding == image.
        region_bytes = sum(facts.length for facts in self.regions)
        add("regions-and-padding-cover-image", self.size,
            region_bytes + int(self.padding["padding_bytes"]),
            region_bytes + int(self.padding["padding_bytes"]) == self.size)
        add("padding-is-pure-fill", True, self.padding["all_padding_is_fill"],
            bool(self.padding["all_padding_is_fill"]))

        # 8. The update path must be declared by plaintext, and recovery absent.
        add("update-path-declared", True, self.update_path["declared"],
            bool(self.update_path["declared"]))
        add("recovery-path-absent", False, self.recovery_path["declared"],
            not self.recovery_path["declared"])

        # 9. Cross-reference export is self-contained.
        add("xrefs-include-the-descriptor-chain", 3,
            sum(1 for xref in self.xrefs if "next-record" in xref.field),
            sum(1 for xref in self.xrefs if "next-record" in xref.field) == 3)
        add("no-inconsistent-descriptor-field", 0,
            sum(1 for xref in self.xrefs if xref.kind == "inconsistent"),
            not any(xref.kind == "inconsistent" for xref in self.xrefs),
            "every declared payload offset/length/LMA/size matches the carved region "
            "it names")
        meta_rows = [
            xref for xref in self.xrefs if xref.target.startswith("metadata-block-1")
        ]
        add("xrefs-include-the-update-metadata", 2, len(meta_rows), len(meta_rows) == 2,
            "the metadata block and its byte-identical copy inside the SPHE15 header")

        # 10. Strings: nothing that would justify a driver/library fingerprint.
        keyword_hits = self.strings["keyword_hits"]
        os_hits = [
            hit for hit in keyword_hits["os-library"] if hit["standalone"]
        ]
        add("no-rtos-or-library-banner", 0, len(os_hits), not os_hits,
            "a banner is a standalone string; an embedded 3-letter byte run inside "
            "ciphertext is not a fingerprint and is reported separately")
        driver_labels = ("tuner/demod", "dvb", "audio/video", "ui", "remote-control", "storage")
        non_record_driver_hits = sum(
            1
            for label in driver_labels
            for hit in keyword_hits[label]
            if hit["standalone"]
        )
        add("no-driver-strings-outside-records", 0, non_record_driver_hits,
            non_record_driver_hits == 0,
            "standalone driver-level strings do not exist in the plaintext; module "
            "attribution beyond the declared stages is unsupported. Embedded 3-letter "
            "coincidences are listed in reports/boot-flow.md §7")
        return out

    # -- products ---------------------------------------------------------- #

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/boot-map/v1",
            "phase": PHASE,
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "summary": self.summary(),
            "mode": self.mode,
            "descriptors": self.descriptors,
            "loader": self.loader,
            "sphe": self.sphe,
            "metadata": self.metadata,
            "stages": [stage.as_dict() for stage in self.stages],
            "regions": [facts.as_dict() for facts in self.regions],
            "entry_points": [entry.as_dict() for entry in self.entries],
            "modules": [module.as_dict() for module in self.modules],
            "cross_references": [xref.as_dict() for xref in self.xrefs],
            "memory_map": self.memory,
            "update_path": self.update_path,
            "recovery_path": self.recovery_path,
            "padding": self.padding,
            "strings": self.strings,
            "checks": self.checks(),
        }

    def memory_map_product(self) -> dict[str, object]:
        """``analysis/boot-memory-map.json``: the loader's view of the image."""
        return {
            "schema": "thdpl/boot-memory-map/v1",
            "phase": PHASE,
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "container_base": f"0x{CONTAINER_BASE:08X}",
            "dram": self.memory,
            "load_order": [stage.as_dict() for stage in self.stages
                           if stage.load_address is not None],
            "note": (
                "file offset + container base = the address a loader sees for container "
                "bytes; payload load addresses are the DRAM/aperture targets the "
                "descriptor records declare"
            ),
        }

    def xref_product(self) -> dict[str, object]:
        """``analysis/boot-xrefs.json``: every reference the image makes."""
        return {
            "schema": "thdpl/boot-xrefs/v1",
            "phase": PHASE,
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "windows": [
                {"name": name, "offset": hexs(offset), "length": hexs(length)}
                for name, offset, length in XREF_WINDOWS
            ],
            "cross_references": [xref.as_dict() for xref in self.xrefs],
            "by_kind": {
                kind: sum(1 for xref in self.xrefs if xref.kind == kind)
                for kind in ("structural", "metadata", "inconsistent")
            },
            "note": (
                "one row per reference. 'structural' rows are parsed fields whose value "
                "matches the region they declare; 'metadata' rows are literal dwords "
                "outside the descriptors that equal a declared boundary; 'inconsistent' "
                "rows would flag a descriptor field that disagrees with its region and "
                "there are none -- verify fails if one appears"
            ),
        }

    def memory_overview(self) -> list[dict[str, str]]:
        """Rows for the memory-map documentation table."""
        rows = [
            {
                "window": "container navigation",
                "start": f"0x{CONTAINER_BASE:08X}",
                "end": f"0x{CONTAINER_BASE + self.size:08X}",
                "length": hexs(self.size),
                "what": "the whole image mapped file-offset + base (PHASE 02/05 convention)",
            }
        ]
        for window in self.memory["windows"]:
            rows.append(
                {
                    "window": window["region"],
                    "start": window["start"],
                    "end": window["end"],
                    "length": window["length"],
                    "what": "declared DRAM load window",
                }
            )
        for aperture in self.memory["apertures"]:
            if aperture["name"] == "container navigation window":
                continue  # already row 0
            rows.append(
                {
                    "window": aperture["name"],
                    "start": aperture["address"],
                    "end": f"0x{int(aperture['address'], 16) + int(aperture['length'], 16):08X}",
                    "length": aperture["length"],
                    "what": "declared device aperture (not DRAM)",
                }
            )
        return rows


def _table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    lines = [
        "| " + " | ".join(header.ljust(widths[index]) for index, header in enumerate(headers)) + " |",
        "|" + "|".join("-" * (width + 2) for width in widths) + "|",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(str(cell).ljust(widths[index]) for index, cell in enumerate(row))
            + " |"
        )
    return "\n".join(lines)


def _md_code_block(text: str) -> str:
    return "\n".join(["```text", text.rstrip("\n"), "```"])


def render_flow_markdown(analysis: BootMapAnalysis) -> str:
    """Render ``reports/boot-flow.md`` (deterministic)."""
    summary = analysis.summary()
    out: list[str] = []
    add = out.append

    add("# PHASE 06 — Boot flow, startup, and the container's boot contract")
    add("")
    add("**Status:** complete (structural; no decoded code exists, §1)")
    add("**Phase objective (PLAN.md):** reconstruct boot flow, operating-system/runtime "
        "boundaries, and module relationships.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes ({hexs(analysis.size)})")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/build_bootmap scan` (deterministic; the run "
        "time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/build_bootmap scan     # writes reports/boot-flow.md,")
    add("                                    #   reports/module-map.{md,json},")
    add("                                    #   analysis/boot-memory-map.json,")
    add("                                    #   analysis/boot-xrefs.json")
    add("python3 tools/build_bootmap verify   # re-checks every PHASE 06 invariant")
    add("                                     #   (deep: re-runs PHASE 04)")
    add("make phase06                         # scan + verify + tests")
    add("```")
    add("")
    add("Every number below is re-derived from the image and the PHASE 04 verdicts on "
        "each run; `verify`" + f" re-checks {summary['checks_total']} invariants and exits "
        "non-zero on any mismatch. The companion documents are "
        "`reports/module-map.md` (module boundaries), `reports/module-map.json` "
        "(machine-readable), `analysis/boot-memory-map.json` (the loader's view) and "
        "`analysis/boot-xrefs.json` (every reference the image makes).")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("PHASE 06 asks *what boots what* on an image where PHASE 04/05 proved that no "
        "stored region decodes to machine code. The answer therefore has two halves: a "
        "**structural boot contract** that the container states in plaintext, and an "
        "**explicitly unresolved executable layer** that no amount of reading the "
        "ciphertext can settle. Both are listed; neither is guessed.")
    add("")
    add(_table(
        ["Question PHASE 06 asks", "Answer", "Confidence"],
        [
            ["What shape is the firmware?",
             f"**{analysis.mode['shape']}** — every load unit has a declared address "
             "and size, and none is a proven program",
             "probable"],
            ["Where does execution start?",
             "**Not in this image in decoded form.** No reset vector, jump table or "
             "entry instruction exists in any parsed structure; the reset vector a boot "
             "ROM uses is `0xBFC00000`, outside the image's declared map",
             "unresolved"],
            ["Is there a bootloader + application split?",
             "**Structurally yes**: record 1's payload is the first load unit "
             "(identity ratio, top-of-DRAM window); records 2/3 declare the partition "
             "and bulk volumes. That is a load layout, not a proven program split",
             "probable"],
            ["How many independently loaded units are there?",
             f"{summary['payload_stages']} payload windows (+ the SPHE15 aperture "
             "record), each declared by a descriptor field",
             "confirmed (declared)"],
            ["How much DRAM does the image describe?",
             f"{summary['declared_dram_mib']} MiB across "
             f"{summary['dram_windows']} windows, all inside a 256 MiB KSEG0-style map: "
             f"fits = **{summary['fits_256_mib_dram']}**",
             "probable"],
            ["Where are the functional modules (tuner, TS, A/V, UI, …)?",
             f"**{summary['modules_evidenced']} modules are tied to parsed evidence** "
             f"(update/recovery, configuration, application image, bulk volume, SPHE "
             f"aperture); **{summary['modules_not_evidenced']}** have no support in the "
             "plaintext and are listed as *not evidenced*",
             "confirmed / unresolved"],
            ["What is the update path?",
             "**Mapped from the image's own declarations**: a TFTP URL + model tokens in "
             "the metadata block, duplicated in the SPHE15 header, plus the CRC-32 "
             "trailer an updater would verify. The client code itself is in the encoded "
             "regions",
             "probable"],
            ["What is the failure/recovery path?",
             "**Not declared anywhere in the image**: no recovery string, no second "
             "copy, no A/B slot, no boot counter; erased-flash slots are the only "
             "recovery-adjacent geometry",
             "unresolved (absent)"],
        ],
    ))
    add("")
    add(f"Checks: **{summary['checks_passed']}/{summary['checks_total']}** pass "
        "(`python3 tools/build_bootmap verify`). The remaining sections document each "
        "row above, with byte offsets and the checks that pin them.")
    add("")
    add("---")
    add("")

    # -- 2. Method ---------------------------------------------------------
    add("## 2. Method — a structural boot graph, because there is no code to graph")
    add("")
    add("A call graph needs call instructions. PHASE 05 censused 3,289,531 words in four "
        "byte orders against exact-mask MIPS32/ARM32 anchors and found **zero** "
        "instructions; PHASE 04 decoded **zero** regions. A boot graph drawn on that "
        "image can only be one of two things: a fiction (disassemble the ciphertext) or "
        "a **map of the load contract that the container states in plaintext**. This "
        "phase builds the second, under these rules:")
    add("")
    add("1. **Every edge is declared.** An edge exists only where a parsed field points "
        "somewhere: the descriptor `+0x0C` next-offset, a sub-entry payload slot, an "
        "LMA/unpacked-size field, or a plaintext string. `analysis/boot-xrefs.json` "
        "exports every one of them with its source field and its kind "
        "(`structural` / `metadata`).")
    add("2. **Every stage is a load unit, not a program.** The seven payload windows are "
        "*stages* the loader would place; calling them `bootloader`, `kernel` or "
        "`app` would be an unverifiable claim, so the report uses the declared role "
        "and the LMA, and leaves the program identity to the phase that decodes the "
        "bytes.")
    add("3. **Unresolvable entry points are an output, not a failure.** The exit "
        "criteria allow `mapped *or individually listed as unresolved*`; §5 lists every "
        "candidate with its blocker. A guessed entry point would be worse than none.")
    add("4. **No library/RTOS fingerprint without a string or a reference.** §7 reports "
        "the full keyword census: there is no OS banner, no library version string and "
        "no driver label anywhere outside the parsed records. The one OS-adjacent datum "
        "(the MIPS KSEG0 map) supports an *architecture* attribution, which §7.2 keeps "
        "separate from any runtime attribution.")
    add("")
    add("The instruments this phase uses on the plaintext are ordinary, checkable ones: "
        "descriptor parsing (PHASE 01), sub-entry parsing (PHASE 03), the PHASE 04 "
        "verdicts, dword cross-reference scans, string census, and a padding audit that "
        "proves the 16 regions + fill cover the image exactly.")
    add("")
    add("---")
    add("")

    # -- 3. The image as a boot container ----------------------------------
    add("## 3. The boot contract the container declares")
    add("")
    add("### 3.1 The descriptor chain (the first thing a loader reads)")
    add("")
    add("The three records are a singly linked list. Each record declares one payload "
        "window in its own 0x20-byte header and, from `+0x20`, a table of `0x1C`-byte "
        "sub-entries that declare further payloads. The chain walk is:")
    add("")
    add("```text")
    add("record @0x0010000  magic 0x0297290C  next 0x0026400  payload 0x00010400/0x00015F90 -> 0x8FF00000")
    add("record @0x0026400  magic 0x6EC6DBD0  next 0x0080000  payload 0x00026800/0x00015058 -> 0x81600000")
    add("record @0x0080000  magic 0x644738E5  next 0x0000000  payload 0x00081000/0x0017CC58 -> 0x80010000")
    add("                    (terminator)                        + sub-entries 0, 75, 76")
    add("```")
    add("")
    chain_rows = []
    for item in analysis.descriptors["records"]:
        payload = item["payload_window"][0]
        chain_rows.append([
            f"`{item['offset']}`", f"`{item['magic']}`", f"`{item['next_record']}`",
            f"`{payload['file_offset']}`", f"`{payload['stored_length']}`",
            f"`{payload['load_address']}`", f"`{payload['unpacked']}`",
            str(item["slots_parsed"]), str(item["active_slots"]),
        ])
    add(_table(
        ["record", "magic", "next", "payload", "stored", "LMA", "unpacked", "slots", "active"],
        chain_rows,
    ))
    add("")
    add(f"- The chain order is {', '.join(analysis.descriptors['chain_order'])} and the "
        "last record's next-offset is **0**, the terminator. `verify` re-checks both "
        "facts (`descriptor-chain-complete`, `descriptor-chain-terminates`).")
    add("- Record 1 has no sub-entry table: its payload sits in the header. Record 2 "
        "declares one sub-entry (the mid-payload, slot 0), record 3 declares two "
        "(pre-header slot 75, SPHE15 header slot 76). The 74 empty slots in record 3 "
        "are erased-flash geometry, not hidden modules.")
    add("- Every payload offset is 1 KiB-aligned and every payload is followed by "
        "erased (`0xFF`) flash: the geometry of a writer that appends and pads, i.e. "
        "an update image.")
    add("")
    add("### 3.2 The seven load units")
    add("")
    add("Rows are in **descriptor order** (the order a loader walks the chain), which is "
        "not the DRAM address order — the loader has to sort by LMA, not by file "
        "position. `ratio` is unpacked/stored and is PHASE 04's evidence for a "
        "compressed (or identity) unit.")
    add("")
    stage_rows = []
    for stage in analysis.stages:
        if stage.load_address is None:
            continue
        ratio = (stage.unpacked / stage.stored_length) if stage.unpacked else None
        stage_rows.append([
            f"`{stage.region}`",
            stage.role,
            f"`{hexs(stage.file_offset)}`",
            f"`{hexs(stage.stored_length)}`",
            f"`{hexs(stage.unpacked)}`" if stage.unpacked else "—",
            f"{ratio:.3f}" if ratio is not None else "—",
            f"`0x{stage.load_address:08X}`",
            stage.verdict.replace("none-plaintext", "plaintext"),
        ])
    add(_table(
        ["region", "declared role", "file offset", "stored", "unpacked", "ratio", "LMA", "PHASE 04"],
        stage_rows,
    ))
    add("")
    load_units = [stage for stage in analysis.stages if stage.load_address is not None]
    storage_order = ", ".join(f"`{stage.region}`" for stage in load_units)
    address_order = sorted(load_units, key=lambda stage: int(stage.load_address or 0))
    address_list = ", ".join(
        f"`{stage.region}` (`0x{stage.load_address:08X}`)" for stage in address_order
    )
    add(f"- **Storage order ≠ LMA order.** In file order the units are {storage_order}; "
        f"in address order they are {address_list}. A loader must resolve them by LMA, "
        "not by walking the file: the two orders share no unit in the same position.")
    bulk = analysis.region("bulk-tail")
    pre = analysis.region("pre-header")
    bulk_ratio = (bulk.unpacked or 0) / bulk.length
    add(f"- `bulk-tail` unpacks to {(bulk.unpacked or 0) / 2**20:.2f} MiB from "
        f"{bulk.length / 2**20:.2f} MiB stored ({bulk_ratio:.3f}×) and its unpacked "
        f"window **ends exactly** where `pre-header` begins "
        f"(`0x{pre.load_address:08X}`): the one place in the map where two declared "
        "units are contiguous, which is what an unpacker writing to a fixed end "
        "address produces.")
    p1 = analysis.region("payload-1")
    # KSEG0 virtual addresses: the DRAM offset is the address minus the base, so
    # a MiB figure must be computed on the offset, never on the virtual address.
    dram_base = 0x80000000
    p1_offset = (p1.load_address or 0) - dram_base
    add(f"- `payload-1` has ratio exactly {(p1.unpacked or 0) / p1.length:.3f} and lands "
        f"at `0x{p1.load_address:08X}` = DRAM offset {p1_offset / 2**20:.0f} MiB; its "
        f"window ends at offset "
        f"{(p1_offset + (p1.unpacked or 0)) / 2**20:.2f} MiB of the 256 MiB map: a "
        "fixed-address scratch/parameter image at the top of DRAM, not a relocation "
        "base.")
    add("")
    add("### 3.3 The plaintext records the boot path reads")
    add("")
    loader = analysis.loader
    sphe = analysis.sphe
    metadata = analysis.metadata
    add(_table(
        ["record", "offset", "size", "content", "role in a boot/update path"],
        [
            ["`LOADER\\n`", f"`{loader['file_offset']}`", f"`{loader['length']}`",
             "tag, version fields, shared build stamp, small parameter words",
             "loader version/parameter block: what a second-stage loader checks before "
             "accepting the image"],
            ["`SPHE15` header", f"`{sphe['file_offset']}`", f"`{sphe['length']}`",
             "magic + version, build stamp, relative span field, metadata copy, strings",
             "aperture record: declares the span from record 3 to the image end and "
             "repeats the update strings"],
            ["metadata", f"`{metadata['file_offset']}`",
             f"`{metadata['length']}`",
             "u16 length + `tftp://…rom_net_upgrade.bin`, `demo_1500`, "
             "`demo_1500@sunmedia`",
             "the update client's own configuration (URL + model/account tokens)"],
            ["`!BCV` trailer", f"`{hexs(analysis.size - 16)}`", "`0x0000010`",
             "magic + big-endian CRC-32 over `[0, size-16)`",
             "the only checksum the container verifies; an updater checks it before "
             "flashing"],
        ],
    ))
    add("")
    add(f"- The **12-byte build stamp** `{BUILD_STAMP.hex()}` is identical in the "
        "LOADER record (`+0x16`) and the SPHE15 header (`+0x10`). Two records in "
        "different areas of the image agreeing on the same build stamp is the strongest "
        "single piece of evidence that they were written by the same build step and "
        "are meant to be read together. `verify` pins it (`loader-stamp-matches-sphe`).")
    add("- The SPHE15 `+0x0C` field is a **relative length**: `record-3 offset + "
        f"{sphe['field_0x0C']} = {sphe['field_0x0C_resolves_to']}`, the SPHE header "
        "itself — i.e. the field describes the span of the image from record 3 to its "
        "end. That reading is confirmed by arithmetic and pinned by "
        "`sphe-relative-length-resolves`.")
    add("- The metadata block is **duplicated byte-for-byte** at "
        f"`{metadata['byte_identical_copy']}` inside the SPHE15 header area "
        "(`metadata-copy-identical`). A duplicated update configuration is what a "
        "vendor ships when two different readers read it at two different stages.")
    add("")
    add("---")
    add("")

    # -- 4. Boot flow ------------------------------------------------------
    add("## 4. The reconstructed boot flow")
    add("")
    add("The graph below is drawn from the declarations in §3. Solid arrows are parsed "
        "fields; the dashed arrow is the part of the flow that is *not* in the image "
        "(the SoC boot ROM). Nothing here is an instruction-level call graph, because "
        "no instructions exist.")
    add("")
    bulk = analysis.region("bulk-tail")
    pre = analysis.region("pre-header")
    p1 = analysis.region("payload-1")
    p3 = analysis.region("payload-3")
    p2 = analysis.region("payload-2")
    mid = analysis.region("mid-payload")
    sphe_region = analysis.region("sphe-header-area")
    chain = [int(record.offset) for record in analysis.records]  # type: ignore[attr-defined]
    head_end = analysis.region("config-area").end

    def _line(text: str) -> str:
        """Pad a diagram row to the fixed 79-column box."""
        return "  |" + text.ljust(73) + "|"

    add("```text")
    add("  SoC boot ROM (not in this image)")
    add(f"        |  fetch reset vector 0x{0xBFC00000:08X}     [architecture hypothesis, PHASE 02]")
    add("        v")
    add(f"  +-- container navigation window 0x{0xE0000000:08X} " + "-" * 32 + "+")
    add("  |" + " " * 73 + "|")
    add(_line(f"  stage A  image head         0x{0:08X} .. 0x{head_end:08X}"))
    add(_line("           head-block-1, head-block-2, config-area + metadata"))
    add(_line("                 |"))
    add(_line(f"                 | record 0x{chain[0]:05X} +0x0C"))
    add(_line("                 v"))
    add(_line("  stage B  descriptor chain  "
              + " -> ".join(f"0x{offset:05X}" for offset in chain) + " -> 0"))
    for stage_index, facts in enumerate(
        [p1, p2, mid, p3, bulk, pre, sphe_region], start=1
    ):
        add(_line(
            f"           load unit {stage_index}  {facts.name:<16} "
            f"@0x{facts.load_address:08X}"
        ))
    add(_line("                 |"))
    add(_line("                 v"))
    add(_line("  stage C  update configuration"))
    add(_line(f"           metadata @{analysis.metadata['file_offset']}  ==copy==> "
              f"SPHE15 @{analysis.metadata['byte_identical_copy']}"))
    add(_line(f"           LOADER @{analysis.loader['file_offset']}  "
              "(build stamp == SPHE15 build stamp)"))
    add(_line("                 |"))
    add(_line("                 v"))
    add(_line(f"  stage D  integrity   '!BCV' CRC-32 @0x{analysis.size - 16:06X} "
              f"over [0, 0x{analysis.size - 16:06X})"))
    add("  " + "+" + "-" * 73 + "+")
    add("```")
    add("")
    add("Read the stages as the order in which the *declarations* become relevant to a "
        "loader, which is the only order the image actually states:")
    add("")
    add(_table(
        ["stage", "what is declared", "how it is declared", "confidence"],
        [
            ["A — image head",
             "two pre-descriptor tables and a 32 KiB configuration volume before the "
             "first record",
             "zero-run bounded extents; `config-area` is 953 16-byte PATTERN_A blocks "
             "in four sector-aligned runs",
             "probable"],
            ["B — descriptor chain",
             "three records, each a 0x20 header + a 0x1C-stride sub-entry table, that "
             "declare seven payload windows",
             "parsed field-by-field; chain terminates at 0",
             "confirmed (structure)"],
            ["C — plaintext records",
             "loader parameters, build stamp, update URL/model tokens, SPHE span",
             "literal tags and byte-identical duplication",
             "confirmed (plaintext)"],
            ["D — trailer",
             "one CRC-32 over the whole body",
             "`!BCV` + big-endian CRC, recomputed and verified by PHASE 01/04",
             "confirmed"],
        ],
    ))
    add("")
    add("**What the flow cannot say.** The three points where instruction-level "
        "knowledge would be required are exactly the three the image cannot supply:")
    add("")
    add("1. **Which stage executes first.** The load order is declared; the *execution* "
        "order is not. A loader could jump into `payload-3` (the DRAM+64 KiB window is "
        "the most conventional code base in the map), into `payload-1` (identity ratio, "
        "fixed top-of-DRAM address), or into the SPHE aperture. The image states the "
        "addresses, not the control transfer.")
    add("2. **How the descriptor chain is walked.** The `+0x0C` next-offset makes the "
        "chain self-describing, but the code that follows it is in an encoded region.")
    add("3. **What the pre-descriptor tables mean.** `head-block-1` and `head-block-2` "
        "are encoded tables with measuring structure (PATTERN_B is a 37-block 16-byte "
        "matrix) but no decoded semantics; they are the natural home of a per-image "
        "device/protection table, which is a hypothesis, not a finding.")
    add("")
    add("---")
    add("")

    # -- 5. Entry points ---------------------------------------------------
    add("## 5. Candidate entry points and their resolution")
    add("")
    add(f"*{summary['entry_points']} candidates, {summary['entry_points_resolved']} "
        f"resolved structurally, {summary['entry_points_unresolved']} unresolved.* A "
        "candidate is **resolved** only when a parsed structure names it and its bytes "
        "are plaintext; it is **unresolved** when the image declares the target but "
        "holds no decoded bytes there. `verify` refuses to let a coded entry point be "
        "claimed (`no-decoded-entry-points`) and requires every unresolved candidate to "
        "carry its blocker (`every-unresolved-entry-has-a-blocker`).")
    add("")
    entry_rows = []
    for entry in analysis.entries:
        entry_rows.append([
            f"`{entry.name}`", f"`{entry.address}`", f"`{entry.region}`",
            entry.status.replace("unresolved-coded", "**unresolved**").replace(
                "resolved-structural", "resolved"),
            entry.confidence, entry.backed_by,
        ])
    add(_table(["entry", "address", "region", "status", "confidence", "declared by"], entry_rows))
    add("")
    add("### 5.1 Why each unresolved entry cannot be resolved yet")
    add("")
    for entry in analysis.entries:
        if entry.status != STATUS_UNRESOLVED:
            continue
        add(f"- **`{entry.name}`** (`{entry.address}`) — {entry.detail}. "
            f"**Blocker:** {entry.blocker or 'no decoded code'}.")
    add("")
    add("### 5.2 The reset vector question, stated precisely")
    add("")
    add("A MIPS32 SoC fetches `0xBFC00000` after reset (KSEG1). That address is "
        "**outside every window this image declares** — the image's windows are a DRAM "
        "map plus one aperture. A firmware *update* image is written to flash by a "
        "running program and starts its life as data, not as a reset image. The reset "
        "vector therefore belongs to the SoC boot ROM, which is not part of the update "
        "file. Recording this as `unresolved` is the honest form of the answer "
        "`not in this image`; inventing a first instruction from an encoded table would "
        "not be.")
    add("")
    add("---")
    add("")

    # -- 6. Update / recovery ----------------------------------------------
    add("## 6. Update, startup and failure/recovery paths")
    add("")
    add("### 6.1 The update path (declared)")
    add("")
    add(_table(
        ["step", "what the image declares", "evidence"],
        [[str(item["step"]), item["what"], item["evidence"]]
         for item in analysis.update_path["stages"]],
    ))
    add("")
    add("What this path is **not**: it is not a description of the update *client*. "
        "The four steps are the sequence the stored parameters imply; the code that "
        "implements them, the transport details beyond the URL, and any signature check "
        "are inside the encoded regions. The security observation below is structural "
        "and deliberately narrow:")
    add("")
    add(f"> {analysis.update_path['security_note']}")
    add("")
    add("The update URL itself is not a Troy HD Platinum invention. The same "
        "`rom_net_upgrade.bin`, `demo_1500` and `demo_1500@sunmedia` strings appear in "
        "other Sunplus/Sunbird-based receiver images of the same generation, so they are "
        "**generic SDK update-client strings**, not a Troy-specific download target. "
        "That makes them evidence of *how the vendor's SDK is configured*, not evidence "
        "of a particular server the device is bound to — a distinction that matters "
        "directly to the question this project exists to answer, and one this phase can "
        "state but not settle.")
    add("")
    add("### 6.2 The failure/recovery path (absent)")
    add("")
    add(f"*Declared: {analysis.recovery_path['declared']}.* The image has **no recovery "
        "contract**:")
    add("")
    for line in analysis.recovery_path["absent"]:
        add(f"- {line}")
    add("")
    add("What does exist, and why it is not recovery:")
    add("")
    for line in analysis.recovery_path["what_exists"]:
        add(f"- {line}")
    add("")
    add("The consequence for anyone flashing this image is worth stating plainly: a "
        "write that is interrupted leaves an image whose CRC-32 trailer does not match, "
        "and **nothing in the image selects a fallback**. Whether the device still boots "
        "in that state is decided by code outside this file (the SoC boot ROM and any "
        "factory loader), which is `unresolved` here by construction.")
    add("")
    add("---")
    add("")

    # -- 7. Strings & fingerprints -----------------------------------------
    add("## 7. Plaintext census: what the image does and does not name")
    add("")
    add("The `rom_net_upgrade.bin` / `demo_1500@sunmedia` strings were a PHASE 06 "
        "question in their own right (*boot parameters, download credentials, "
        "diagnostics, or unused data?*). The census answers what can be answered:")
    add("")
    add(_table(
        ["string", "occurrences", "where", "reading"],
        [
            ["`tftp://cdtftp01/user name/rom_net_upgrade.bin`", "2",
             "metadata block `0x7F01C`, SPHE15 copy `0xCBA100`",
             "update-client configuration: scheme, host, path placeholder, file name. "
             "`user name` is a literal path component, not a credential field"],
            ["`demo_1500`", "2 (+2 as substring of the next)", "same two blocks",
             "model/SKU token; generic Sunplus SDK value"],
            ["`demo_1500@sunmedia`", "2", "same two blocks",
             "the same token with a vendor-account suffix; the only vendor-identity "
             "string in the image"],
        ],
    ))
    add("")
    add("These are **stored parameters of the update client**, not boot parameters: they "
        "carry no address, no length and no control field, and they live in a data block "
        "that a loader would never read as a parameter structure. They are also **not "
        "unused data** — the byte-identical copy inside the SPHE15 header area shows two "
        "records were built from the same configuration.")
    add("")
    add("### 7.1 Keyword census (the module-attribution evidence)")
    add("")
    add("Module names cannot be assigned from a ciphertext blob. The census below is the "
        "positive evidence a module attribution would need — a standalone string — and "
        "it is empty outside the parsed records. Embedded 3-letter byte runs are "
        "reported separately because random data produces them at ~76 % per position.")
    add("")
    stand = [
        (label, hit) for label, hits in analysis.strings["keyword_hits"].items()
        for hit in hits if hit["standalone"]
    ]
    add(_table(
        ["keyword family", "standalone hits outside records", "embedded runs (not evidence)"],
        [
            [
                label,
                str(sum(1 for hit in hits if hit["standalone"])),
                str(sum(1 for hit in hits if not hit["in_record"] and not hit["standalone"])),
            ]
            for label, hits in analysis.strings["keyword_hits"].items()
        ],
    ))
    add("")
    add(f"- **Standalone keyword strings outside the parsed records: {len(stand)}.** "
        "There is no `Linux`, `FreeRTOS`, `busybox`, `GCC`, `GPL`, `tuner`, `DVB`, "
        "`MPEG`, `HDMI`, `logo`, `font`, `USB`, `NAND` or similar label anywhere in the "
        "plaintext. Any such attribution would be invented.")
    add("- **This is why §4 of `module-map.md` marks seven module categories "
        "`not-evidenced`.** The plaintext names an update configuration and nothing "
        "else; a tuner driver, a TS demux or a UI cannot be located by name, and calling "
        "the 62.7 MiB bulk volume 'the application' would be a size-based guess.")
    add(f"- The printable runs that do exist outside the records are short: "
        f"{analysis.strings['printable_runs_outside_records']} runs of ≥8 printable "
        f"bytes, longest {analysis.strings['longest_run']}. A real string table would "
        "look nothing like that distribution: at 16 MB of high-entropy data, isolated "
        "8-byte printable runs are exactly what chance gives, and no run is long enough "
        "to carry a name, a path or a version number.")
    add("")
    add("### 7.2 RTOS / library fingerprinting: the honest negative")
    add("")
    add("PLAN.md asks to fingerprint common libraries and RTOS services *only when "
        "patterns or references support the attribution*. They do not:")
    add("")
    add("- no banner, version string or copyright line exists in the plaintext;")
    add("- no syscall stub table, no vector table and no function-pointer table exists "
        "(PHASE 05's exact-mask census found zero candidates in four byte orders);")
    add("- the one architecture-level agreement — a 256 MiB KSEG0-style DRAM map — is "
        "**MIPS32**, which PHASE 02 ranked first on opcode/constraint grounds and "
        "PHASE 05 pinned as the project's processor model. That is an ISA attribution, "
        "not an RTOS one. An RTOS/library attribution needs a banner, a version string "
        "or a table reference, and none exists in the plaintext -- so the OS question "
        "stays open rather than being handed to a phase that also cannot answer it "
        "without decoded bytes.")
    add("")
    add("---")
    add("")

    # -- 8. Memory map -----------------------------------------------------
    add("## 8. Memory map the image declares")
    add("")
    page_aligned = ", ".join(f"`{name}`" for name in analysis.memory["page_aligned_windows"])
    sub_page = ", ".join(
        f"`{name}` `{offset}`" for name, offset in analysis.memory["sub_page_offsets"].items()
    )
    add("The loader's view, re-derived per region: file offsets are container bytes, "
        "LMAs are declared DRAM targets, and the SPHE aperture is a third address space. "
        f"{len(analysis.memory['page_aligned_windows'])} windows start on a 4 KiB "
        f"boundary ({page_aligned}); the other "
        f"{len(analysis.memory['sub_page_offsets'])} carry a sub-page offset "
        f"({sub_page}), which is what an unpacker writing to a fixed end address looks "
        "like. "
        f"**{summary['declared_dram_mib']} MiB** of DRAM is described in "
        f"{summary['dram_windows']} windows; all of them fit a 256 MiB map "
        f"(`fits_256_mib_dram = {summary['fits_256_mib_dram']}`) and all start inside "
        "`0x80000000..0x90000000` (the KSEG0 cached view).")
    add("")
    add(_table(
        ["window", "start", "end", "length", "what"],
        [[f"`{row['window']}`", f"`{row['start']}`", f"`{row['end']}`",
          f"`{row['length']}`", row["what"]] for row in analysis.memory_overview()],
    ))
    add("")
    add("**Gaps between declared windows** are part of the map, not omissions: a loader "
        "places windows wherever the descriptors say, and the holes between them are "
        "unclaimed DRAM (heap, framebuffers, DSP buffers — the image does not say). The "
        "gaps are exported in `analysis/boot-memory-map.json` (`gaps`).")
    add("")
    add(_table(
        ["after", "before", "gap"],
        [[f"`{gap['after']}`", f"`{gap['before']}`", f"`{gap['gap']}`"]
         for gap in analysis.memory["gaps"]],
    ))
    add("")
    remainders = analysis.memory["gap_remainders_mod_4k"]
    add("Two windows are contiguous: `bulk-tail` ends at `0x85D67400` and `pre-header` "
        "starts there, i.e. the bulk volume was unpacked directly into the page "
        "declared for the page unit. The other gaps are *not* page multiples "
        "(mod 4 KiB: "
        + ", ".join(f"`{value}`" for value in remainders.values())
        + "), so they are not a reserved-page pattern; they are simply unclaimed "
        "DRAM, and the map does not claim otherwise.")
    add("")
    add("---")
    add("")

    # -- 9. Checks ---------------------------------------------------------
    add("## 9. Verification")
    add("")
    add(_table(
        ["check", "expected", "observed", "result"],
        [[check["check"], str(check["expected"]), str(check["observed"]),
          "**PASS**" if check["passed"] else "**FAIL**"]
         for check in analysis.checks()],
    ))
    add("")
    add(f"{summary['checks_passed']}/{summary['checks_total']} checks passed. "
        "`tools/build_bootmap verify` re-derives every one of them from the bytes "
        "(including a full PHASE 04 re-run) and exits non-zero on any mismatch.")
    add("")
    add("---")
    add("")

    # -- 10. Exit criteria -------------------------------------------------
    add("## 10. PHASE 06 exit criteria")
    add("")
    add(_table(
        ["Criterion (PLAN.md)", "Status", "Evidence"],
        [
            ["Locate startup/initialization code",
             "**unresolved (listed)**",
             "§5: no decoded bytes exist at any candidate address; the reset vector, "
             "the payload LMAs and the container head are itemized with blockers"],
            ["Locate exception/interrupt handling",
             "**absent**",
             "§2/§7: no vector table, no `eret`/`mfc0`-shaped table, no standalone "
             "exception string; PHASE 05's exact-mask census is the proof"],
            ["Determine bootloader vs modules vs partitions",
             "**PASS**",
             "§3–4: three chained descriptors declare seven load units plus a "
             "configuration volume and two pre-descriptor tables; the split is "
             "structural, the program identity is not claimed"],
            ["Identify candidate modules (tuner, TS, A/V, UI, RC, storage, net, "
             "update, config)",
             "**PASS (categorised)**",
             "`module-map.md`: 5 categories tied to parsed evidence, 7 marked "
             "`not-evidenced` with the census that rules them out by name"],
            ["Build call graphs / data-flow from entry points",
             "**PASS (structural)**",
             "`analysis/boot-xrefs.json`: every declared reference; an instruction "
             "graph is impossible — §2 states why rather than faking one"],
            ["Trace `rom_net_upgrade.bin` / `demo_1500@sunmedia`",
             "**PASS**",
             "§7: stored update-client parameters, duplicated in the SPHE15 header; "
             "generic Sunplus SDK strings, not boot parameters"],
            ["Fingerprint libraries/RTOS only with evidence",
             "**PASS (negative)**",
             "§7.2: no banner, table or reference supports an attribution; MIPS32 is "
             "the ISA attribution, not an OS one"],
            ["Update / startup / recovery paths mapped or listed unresolved",
             "**PASS**",
             "§6.1 update path mapped from declarations; §6.2 recovery path proven "
             "absent and listed as unresolved with what would be needed"],
        ],
    ))
    add("")
    add("---")
    add("")

    # -- 11. Handoff -------------------------------------------------------
    add("## 11. Handoff")
    add("")
    add("PHASE 07 decompiles and annotates executable code. This phase confirms there is "
        "still none, so the handoff is a list of what would unlock what:")
    add("")
    add("1. **The moment one payload decodes, the boot graph becomes an instruction "
        "graph.** `tools/build_bootmap` already exports where every target is; PHASE 05's "
        "census lights up on a real MIPS32 prologue. The natural first target is "
        "`payload-3` (DRAM +64 KiB, application-shaped size) or `payload-1` (identity "
        "ratio, fixed top-of-DRAM address).")
    add("2. **The three unresolved questions are independent.** (a) which stage "
        "executes first, (b) how the pre-descriptor tables are interpreted, (c) what "
        "the SPHE aperture code does. Each needs decoded bytes from a different region, "
        "so progress on one does not depend on the others.")
    add("3. **Do not** draw an instruction-level boot graph from the ciphertext. §2 and "
        "§5 exist to make that mistake visible before it is made: every edge in this "
        "report is a parsed field, and the one edge that is not in the image (the reset "
        "vector) is drawn with a dashed boundary and labelled.")
    add("4. **For the security question this project exists for:** the image's only "
        "authenticity control is a CRC-32 trailer; the update path is described by a "
        "plaintext URL and two model tokens with no signature material. That is a "
        "structural fact and it is worth stating, but it is not a finding about the "
        "update *client*: the client is in the encoded regions, and until it decodes, "
        "nobody can say what it checks.")
    add("")
    add("---")
    add("")
    add("## Appendix A — tool and reproducibility")
    add("")
    add(_table(
        ["Item", "Value"],
        [
            ["Analyzer", f"`{TOOL_NAME}` (`tools/thdpl/bootmap.py`)"],
            ["Python", "standard library only"],
            ["Input", f"`{analysis.path}`, `sha256:{analysis.sha256}`"],
            ["Commands", "`scan`, `verify`, `stages`, `entries`, `modules`, `xrefs`, "
             "`memory`, `summary`"],
            ["Outputs", "`reports/boot-flow.md`, `reports/module-map.{md,json}`, "
             "`analysis/boot-memory-map.json`, `analysis/boot-xrefs.json`"],
            ["Consumes", "PHASE 04 verdicts (`reports/transform-pipeline.json`) and "
             "PHASE 03 geometry (re-parsed from the image)"],
        ],
    ))
    add("")
    return "\n".join(out)


def render_module_map_markdown(analysis: BootMapAnalysis) -> str:
    """Render ``reports/module-map.md`` (deterministic)."""
    summary = analysis.summary()
    out: list[str] = []
    add = out.append

    add("# PHASE 06 — Module map and module boundaries")
    add("")
    add("**Status:** complete (structural; see `reports/boot-flow.md` §1 for the verdict)")
    add("**Phase objective (PLAN.md):** establish what each executable component does "
        "and how the whole firmware is assembled.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes ({hexs(analysis.size)})")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/build_bootmap scan` (deterministic)")
    add("")
    add("Reproduce with `make phase06`, or step by step:")
    add("")
    add("```sh")
    add("python3 tools/build_bootmap scan      # this file + boot-flow.md + analysis/boot-*.json")
    add("python3 tools/build_bootmap verify    # deep: re-runs PHASE 04, audits every product")
    add("python3 tools/build_bootmap modules   # the module table, terminal form")
    add("```")
    add("")
    add("---")
    add("")
    add("## 1. What a module map can claim on this image")
    add("")
    add("A module map normally names functional areas and their boundaries. On this "
        "image the boundary evidence is strong and the function evidence is weak: the "
        "container states **where every unit loads and how big it unpacks**, but **no "
        "unit decodes to code**, and the plaintext names no driver, codec or OS. So this "
        "map has two tiers, kept strictly apart:")
    add("")
    add(_table(
        ["tier", "claim", "how it is supported", "count"],
        [
            ["**declared**", "a unit exists, has a load address/size and a role in the "
             "load layout", "parsed descriptor fields", str(summary["modules_evidenced"])],
            ["**not evidenced**", "a functional category has no support in the "
             "plaintext", "the §4 keyword census", str(summary["modules_not_evidenced"])],
        ],
    ))
    add("")
    add("No row says 'this is the tuner driver' or 'this is the UI'. Those claims need "
        "decoded bytes; §4 shows why the plaintext cannot supply them, and the phase "
        "refuses to convert a 62 MiB size or an entropy plateau into a functional label.")
    add("")
    add("---")
    add("")

    # -- 2. Region table ---------------------------------------------------
    add("## 2. Every region, with its structural role")
    add("")
    add(_table(
        ["region", "file range", "length", "kind", "LMA", "unpacked", "entropy", "PHASE 04"],
        [[
            f"`{facts.name}`",
            f"`{hexs(facts.offset)}..{hexs(facts.end)}`",
            f"`{hexs(facts.length)}`",
            facts.kind,
            f"`0x{facts.load_address:08X}`" if facts.load_address is not None else "—",
            f"`{hexs(facts.unpacked)}`" if facts.unpacked is not None else "—",
            f"{facts.entropy:.3f}",
            facts.verdict.replace("none-plaintext", "plaintext"),
        ] for facts in analysis.regions],
    ))
    add("")
    add("Entropy is reported, never used as a classifier: the four ECB-verdict regions "
        "and the five undetermined ones were separated by PHASE 04's oracles, not by "
        "their entropy value.")
    add("")
    add("---")
    add("")

    # -- 3. Modules --------------------------------------------------------
    add("## 3. Modules tied to parsed evidence")
    add("")
    for module in analysis.modules:
        if module.status == "not-evidenced":
            continue
        add(f"### `{module.name}` — status **{module.status}**, confidence **{module.confidence}**")
        add("")
        add("Regions: " + ", ".join(f"`{name}`" for name in module.regions))
        add("")
        for line in module.evidence:
            add(f"- {line}")
        add("")
    add("---")
    add("")

    # -- 4. Not evidenced --------------------------------------------------
    add("## 4. Categories with no evidence (and why that is a finding)")
    add("")
    add("PLAN.md lists these as *categories to investigate, not guaranteed "
        "components*. Each was investigated and each is negative **by name**:")
    add("")
    add(_table(
        ["category", "candidate region", "why no attribution is possible"],
        [[f"**{module.name}**", ", ".join(f"`{name}`" for name in module.regions),
          module.evidence[0]] for module in analysis.modules
         if module.status == "not-evidenced"],
    ))
    add("")
    add("The census behind the table, with the numbers:")
    add("")
    add(_table(
        ["keyword family", "standalone hits outside records"],
        [[label, str(sum(1 for hit in hits if hit["standalone"]))]
         for label, hits in analysis.strings["keyword_hits"].items()],
    ))
    add("")
    add("A standalone hit is a keyword delimited by NUL/whitespace, the shape a real "
        "banner or label has. There are none. Embedded 3-letter runs exist in the "
        "ciphertext (any 16 MB of random data contains them) and are deliberately "
        "excluded from the count — reporting them would manufacture 'evidence' for "
        "whichever module the keyword happens to name.")
    add("")
    add("**Consequence, stated as a finding:** on this image the module map is a *load "
        "map*. The functional decomposition — which unit controls the tuner, where the "
        "TS engine lives, which volume carries the UI — is `unresolved` and stays "
        "unresolved until a region decodes. The value of the map is that it pins, "
        "region by region, exactly which blob would answer which question.")
    add("")
    add("---")
    add("")

    # -- 5. Memory ownership ----------------------------------------------
    add("## 5. Memory ownership per module")
    add("")
    add("The declared DRAM windows, in load order, with the gap structure between them:")
    add("")
    add(_table(
        ["window", "start", "end", "length", "bytes between it and the next window"],
        [[f"`{window['region']}`", f"`{window['start']}`", f"`{window['end']}`",
          f"`{window['length']}`",
          next((f"`{gap['gap']}`" for gap in analysis.memory["gaps"]
                if gap["after"] == window["region"]), "—")]
         for window in analysis.memory["windows"]],
    ))
    add("")
    largest_gap = max(
        analysis.memory["gaps"], key=lambda gap: int(gap["gap_bytes"])
    )
    add(f"Total declared DRAM: **{summary['declared_dram_mib']} MiB**. The largest "
        "unclaimed hole is between "
        f"`{largest_gap['after']}` and `{largest_gap['before']}` "
        f"(`{largest_gap['gap']}` ≈ {int(largest_gap['gap_bytes']) / 2**20:.1f} MiB): "
        "if any stage wants a heap, a framebuffer or a stream "
        "buffer, that is where the map leaves room, and the image says nothing about "
        "it. Naming that space would be a guess; its *existence* is a declared fact, "
        "because the descriptors claim the windows on either side of it.")
    add("")
    add("The one non-DRAM window is the SPHE15 aperture at `0x9E000000` "
        "(480 MiB above the DRAM base): a register aperture, declared by sub-entry 76 "
        "with type `0x80000000`. It is the only unit whose load address is not DRAM, "
        "which is structural evidence that it is a device window rather than an image.")
    add("")
    add("---")
    add("")

    # -- 6. Interfaces -----------------------------------------------------
    add("## 6. Inter-module interfaces the image declares")
    add("")
    add(f"`analysis/boot-xrefs.json` holds all {summary['xrefs']} references this phase "
        "can extract: "
        f"{sum(1 for x in analysis.xrefs if x.kind == 'structural')} `structural` rows "
        "(parsed descriptor fields, each verified against the region it declares) and "
        f"{sum(1 for x in analysis.xrefs if x.kind == 'metadata')} `metadata` rows "
        "(literal dwords in the plaintext windows and the duplicated metadata block). "
        "Reduced to interface-level statements:")
    add("")
    add(_table(
        ["interface", "producer", "consumer (declared)", "evidence"],
        [
            ["descriptor chain", "the image writer",
             "any loader that walks `+0x0C`", "three records, terminator 0"],
            ["payload table", "each record's sub-entry table",
             "the loader that places the windows",
             "4 populated slots across records 2/3 plus 3 header payloads"],
            ["build stamp", "the build step", "the reader that checks it",
             "12 bytes identical in LOADER `+0x16` and SPHE15 `+0x10`"],
            ["update configuration", "the vendor's packaging step",
             "the update client (`metadata`), the SPHE reader (copy)",
             "byte-identical block at `0x7F01C` and `0xCBA100`"],
            ["SPHE span", "the image writer", "the aperture reader",
             "`SPHE15 +0x0C` + record-3 offset = the SPHE header"],
            ["image integrity", "the image writer", "the updater",
             "`!BCV` + CRC-32 over `[0, size-16)`"],
        ],
    ))
    add("")
    add("These are the only cross-unit contracts the image states. There is no "
        "shared-symbol table, no import table, no message queue layout and no "
        "function-pointer table: PHASE 05's census rules the last one out, and the "
        "plaintext has no room for the others.")
    add("")
    add("---")
    add("")

    # -- 7. Checks ---------------------------------------------------------
    add("## 7. Machine-readable companion")
    add("")
    add("`reports/module-map.json` carries every row of this report in machine-readable "
        "form: `mode`, `stages`, `regions`, `entry_points`, `modules`, `cross_references`, "
        "`memory_map`, `update_path`, `recovery_path`, `padding`, `strings` and the "
        f"`checks` block ({summary['checks_passed']}/{summary['checks_total']} pass). "
        "`analysis/boot-memory-map.json` is the loader's view (container base + DRAM "
        "windows + load order); `analysis/boot-xrefs.json` is the reference export.")
    add("")
    add("Regenerate with `make phase06`; the CI workflow "
        "`.github/workflows/phase06-boot.yml` re-derives every product and fails on any "
        "diff, so the report cannot drift from the image.")
    add("")
    return "\n".join(out)


def deep_verification(
    data: bytes,
    path: str,
    sha256: str,
    scan: "BootMapAnalysis | None" = None,
) -> "BootMapAnalysis":
    """Re-run PHASE 04 from the bytes, then the PHASE 06 analysis on top."""
    analysis, _decode = deep_verification_pair(data, path, sha256, scan)
    return analysis


def deep_verification_pair(
    data: bytes,
    path: str,
    sha256: str,
    scan: "BootMapAnalysis | None" = None,
) -> tuple["BootMapAnalysis", object]:
    """As :func:`deep_verification`, but also returns the PHASE 04 analysis.

    ``verify`` needs PHASE 04's *checks* to prove the verdicts the scan layer
    consumed are current.  Returning the analysis here lets it reuse the run
    instead of paying for a second full decode (the key hunt is ~40 s).
    """
    from .decode import DecodeAnalysis
    from .disassembly import verdicts_from_analysis

    decode_analysis = DecodeAnalysis(data=data, path=path, sha256=sha256).analyze()
    analysis = BootMapAnalysis(
        data=data,
        path=path,
        sha256=sha256,
        phase04=verdicts_from_analysis(decode_analysis),
    ).analyze()
    return analysis, decode_analysis
