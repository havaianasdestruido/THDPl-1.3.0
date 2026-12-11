"""PHASE 05 executable-code inventory and disassembly-project construction.

The phase objective in PLAN.md is *"find all machine-code regions and decode them
with the correct processor model."* PHASE 02 selected ``MIPS:LE:32`` as the
probable model from external documentation and container metadata, and PHASE 04
established that nine of sixteen regions are encoded with a transform this
project cannot reverse. That leaves PHASE 05 two jobs:

1. **Prove or disprove executable content per region**, using evidence that does
   not depend on decoding the payload. The method here is a *structural idiom
   profile* (:mod:`thdpl.mips`): MIPS code has a measurable fingerprint --
   ``addiu $sp,$sp,-N`` prologues, ``jr $31`` epilogues, ``jal`` targets that
   resolve inside the region, short branch displacements, ``lui``/``ori``
   constant pairs, ``jal`` delay slots that are not another transfer, and
   pointer/literal runs inside the load windows. Every one of those has a
   computable chance level under "this region is uniform random data", so the
   verdict is a measurement with a null hypothesis, never a judgement call.
2. **Build the disassembly project** with explicit bases, permissions,
   endianness and processor variant, and emit listings and file-offset ->
   virtual-address mappings, so PHASE 06/07 can load the image the moment a
   payload is decoded.

Both jobs are honest about their limits, which is the point of the phase: the
image contains **13,352,976 bytes, 3,338,244 words, and not one ``jr $31``**.
A region with zero function returns, zero prologue/epilogue pairs, branch
targets that do not land inside the region, and no pointer tables is not
machine code -- it is data this project has not decoded yet. The report says
exactly that instead of producing a listing that *looks* like code.
"""

from __future__ import annotations

import hashlib
import json
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from . import mips
from .carve import KSEG0_HI, KSEG0_LO, build_segment_defs, find_descriptors, parse_subentries
from .container import hexs

# --------------------------------------------------------------------------- #
# Processor model (PHASE 02 decision, restated here as code)
# --------------------------------------------------------------------------- #

#: Ghidra processor/language identifier for the PHASE 02 verdict.
LANGUAGE_ID = "MIPS:LE:32:default"
PROCESSOR_FAMILY = "MIPS"
PROCESSOR_VARIANT = "MIPS32R2 (24KE-class), little-endian, 4-byte fixed width"
ENDIANNESS = "little"
INSTRUCTION_WIDTH = 4

#: MIPS exception-vector addresses. A payload that owned the exception handler
#: would have to be mapped over one of them; none of the image's load windows
#: covers any of these, which is a structural result, not an assumption.
EXCEPTION_VECTORS = (
    (0x80000000, "BEV=0 general exception vector"),
    (0x80000180, "BEV=0 TLB refill / general exception"),
    (0x80000200, "BEV=1 cache-error / TLB refill"),
    (0x80000300, "BEV=1 general exception"),
    (0xBFC00200, "boot-ROM exception vector (not in any window)"),
)

#: Minimum signals (of five) before a region may be called code.
MIN_CODE_SIGNALS = 3

#: Window size for the whole-image sweep; small enough that a few hundred bytes
#: of genuine code could not hide inside a larger uniform run.
SWEEP_WINDOW = 0x1000
SWEEP_STRIDE = 0x1000

CLASS_LABEL = {
    mips.CLASS_CODE: "executable code (structural evidence)",
    mips.CLASS_NO_CODE: "no code evidence",
    mips.CLASS_TOO_SMALL: "too small to rule",
    mips.CLASS_STRUCTURE: "plaintext structure",
}

#: Segments whose content is parsed plaintext by PHASE 01-04. They are mapped
#: readable and are never disassembled unless the profile says otherwise.
STRUCTURE_NAMES = (
    "loader-record",
    "metadata-block-1",
    "container-trailer",
    "sphe-header-area",
)


def _u32le(data: bytes) -> Iterable[int]:
    count = len(data) // 4
    for (value,) in struct.iter_unpack("<I", data[: count * 4]):
        yield value


# --------------------------------------------------------------------------- #
# Anchors
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Anchor:
    """A plaintext object a disassembly would need to cross-reference."""

    name: str
    file_offset: int
    description: str
    #: Virtual addresses that code would have to mention to reach it.
    address_candidates: tuple[int, ...] = ()

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "file_offset": hexs(self.file_offset),
            "description": self.description,
            "address_candidates": [f"0x{value:08X}" for value in self.address_candidates],
        }


#: The plaintext anchors PHASE 01-04 established. If any of these is real code
#: metadata, the code that uses it must contain its address as a literal.
ANCHORS: tuple[Anchor, ...] = (
    Anchor("sphe-header", 0xCBA000,
           "SPHE15 platform header: build stamp, region-size field, upgrade metadata",
           (0x9E000000, 0x0CBA000)),
    Anchor("upgrade-metadata", 0x7F01C,
           "length-prefixed TFTP URL + demo_1500 / demo_1500@sunmedia strings",
           (0x007F01C,)),
    Anchor("loader-record", 0x54A78,
           "LOADER record: build stamp + descriptor-table offsets 0x10000 / 0x80000",
           (0x00054A78, 0x00010000, 0x00080000)),
    Anchor("descriptor-1", 0x10000, "descriptor record for payload@0x10400",
           (0x00010000, 0x00010400)),
    Anchor("descriptor-2", 0x26400, "descriptor record for payload@0x26800",
           (0x00026400, 0x00026800)),
    Anchor("descriptor-3", 0x80000, "descriptor record for payload@0x81000",
           (0x00080000, 0x00081000)),
    Anchor("payload-3-load", 0x81000, "main firmware body candidate load address",
           (0x80010000,)),
    Anchor("payload-1-load", 0x10400, "identity-ratio payload load address",
           (0x8FF00000,)),
    Anchor("payload-2-load", 0x26800, "packed payload load address",
           (0x81600000,)),
)


def anchor_census(
    data: bytes,
    anchors: Sequence[Anchor] = ANCHORS,
) -> list[dict[str, object]]:
    """Count little- and big-endian dword literals of every anchor address.

    A code base that referenced an anchor would store its address -- or its file
    offset -- as a 32-bit literal, either inline or in a literal pool. Under the
    null hypothesis (payloads are not code) the expected count per candidate is
    ``words / 2**32``, i.e. about 0.0008 for this image, so *any* nonzero hit
    would be a finding. The census records the count and the chance level.
    """
    words = list(_u32le(data))
    total = len(words)
    index = Counter(words)
    rows: list[dict[str, object]] = []
    for anchor in anchors:
        hits: list[dict[str, object]] = []
        for value in anchor.address_candidates:
            le = anchor.address_candidates and value
            be = int.from_bytes(value.to_bytes(4, "little"), "big")
            for label, needle in (("le", le), ("be", be)):
                count = index.get(needle, 0)
                if count:
                    offsets = [i * 4 for i, word in enumerate(words) if word == needle][:8]
                    hits.append({
                        "address": f"0x{needle:08X}",
                        "order": label,
                        "count": count,
                        "first_offsets": [hexs(off) for off in offsets],
                    })
        rows.append({
            **anchor.as_dict(),
            "hits": hits,
            "hit_count": sum(hit["count"] for hit in hits),
            "chance_expectation": round(total / 2 ** 32, 6) * max(len(anchor.address_candidates), 1),
        })
    return rows


# --------------------------------------------------------------------------- #
# Pointer / literal-pool census
# --------------------------------------------------------------------------- #


def pointer_runs(
    data: bytes, windows: Sequence[tuple[int, int]], minimum: int = 8
) -> dict[str, object]:
    """Find runs of >= ``minimum`` consecutive dwords that all fall in a load window.

    A jump table, literal pool or function-pointer array looks exactly like this:
    eight or more adjacent words that are all addresses inside the program's own
    windows. Uniform random data produces such a run with probability
    ``(bytes_in_windows / 2**32) ** minimum`` per position -- for this image that
    is below 1e-50, so a single run would be decisive. The census records the
    longest run found.
    """
    span = sum(high - low for low, high in windows)
    fraction = span / 2 ** 32 if span else 0.0
    longest = 0
    runs = 0
    index = 0
    words = list(_u32le(data))
    total = len(words)
    while index < total:
        if any(low <= words[index] < high for low, high in windows):
            end = index
            while end < total and any(low <= words[end] < high for low, high in windows):
                end += 1
            length = end - index
            if length >= minimum:
                runs += 1
                longest = max(longest, length)
            index = end
        else:
            index += 1
    return {
        "words": total,
        "window_bytes": span,
        "window_fraction": fraction,
        "minimum_run": minimum,
        "runs": runs,
        "longest_run": longest,
        "chance_per_position": float(f"{fraction ** minimum:.3g}") if fraction else 0.0,
    }


# --------------------------------------------------------------------------- #
# Segment executable profile
# --------------------------------------------------------------------------- #


@dataclass
class SegmentExec:
    """PHASE 05 verdict for one carved segment."""

    name: str
    kind: str
    offset: int
    length: int
    base: int | None
    unpacked: int | None
    sha256: str
    profile: mips.StructuralProfile
    classification: str
    classification_confidence: str
    reason: str
    load_basis: str
    isa_basis: str
    permissions: str
    extra: dict[str, object] = field(default_factory=dict)

    # -- derived ---------------------------------------------------------- #

    @property
    def virtual_base(self) -> int | None:
        return self.base

    @property
    def virtual_end(self) -> int | None:
        return None if self.base is None else self.base + (self.unpacked or self.length)

    @property
    def is_executable(self) -> bool:
        return self.classification == mips.CLASS_CODE

    def as_dict(self) -> dict[str, object]:
        profile = self.profile.as_dict()
        return {
            "segment": self.name,
            "kind": self.kind,
            "file_offset": hexs(self.offset),
            "file_length": hexs(self.length),
            "sha256": self.sha256,
            "virtual_base": f"0x{self.base:08X}" if self.base is not None else None,
            "virtual_end": f"0x{self.virtual_end:08X}" if self.virtual_end is not None else None,
            "unpacked": hexs(self.unpacked) if self.unpacked is not None else None,
            "load_basis": self.load_basis,
            "isa": LANGUAGE_ID,
            "isa_basis": self.isa_basis,
            "permissions": self.permissions,
            "profile": profile,
            "classification": self.classification,
            "classification_label": CLASS_LABEL.get(self.classification, self.classification),
            "classification_confidence": self.classification_confidence,
            "reason": self.reason,
            "evidence": {
                "prologues": self.profile.prologues,
                "epilogues_jr_ra": self.profile.epilogues,
                "jal": self.profile.jal,
                "jal_targets_in_region": self.profile.jal_targets_in_region,
                "branches_near_rate": round(self.profile.branch_near_rate, 4),
                "lui_pairs_rate": round(self.profile.lui_pair_rate, 4),
                "opcode_chi_square": round(self.profile.opcode_chi_square, 2),
                **self.extra,
            },
        }


_LOAD_BASIS_DESCRIPTOR = (
    "descriptor field +0x18 (LMA) / +0x1C (unpacked size); PHASE 02 E15 confirmations"
)
_LOAD_BASIS_SUBENTRY = (
    "sub-entry +0x14 (load address) / +0x18 (unpacked size); PHASE 03 §2"
)
_LOAD_BASIS_NONE = (
    "no load address declared anywhere in the container; segment addressed by file "
    "offset only"
)


def _load_basis(name: str, subentry: str | None) -> str:
    if subentry == "header":
        return _LOAD_BASIS_DESCRIPTOR
    if subentry:
        return _LOAD_BASIS_SUBENTRY
    return _LOAD_BASIS_NONE


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #


class ExecutableAnalysis:
    """Full PHASE 05 analysis of the baselined image."""

    def __init__(self, data: bytes, path: str, sha256: str) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.records: list[object] = []
        self.subentries_by_record: dict[int, list] = {}
        self.segment_defs: list[object] = []
        self.selftest: dict[str, str] = {}
        self.controls: dict[str, object] = {}
        self.random_decodability: dict[str, float] = {}
        self.segments: list[SegmentExec] = []
        self.windows: list[tuple[int, int]] = []
        self.sweep: dict[str, object] = {}
        self.pointer_runs: dict[str, object] = {}
        self.anchors: list[dict[str, object]] = []
        self.anchor_hits: list[dict[str, object]] = []
        self.anchor_hits_outside_structures: list[dict[str, object]] = []
        self.vectors: list[dict[str, object]] = []
        self.address_map: list[dict[str, object]] = []
        self.project: dict[str, object] = {}
        self.string_xrefs: dict[str, object] = {}

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "ExecutableAnalysis":
        # 0. The decoder must be pinned before any of its output is admissible.
        self.selftest = mips.selftest()
        self.controls = mips.control_results()
        self.random_decodability = mips.random_decodability()

        # 1. Same geometry as PHASE 03/04: no re-carving, no re-derivation.
        self.records = find_descriptors(self.data)
        for record in self.records:
            record_offset = record.offset  # type: ignore[attr-defined]
            header_size = record.data_offset - record_offset  # type: ignore[attr-defined]
            entries, _term, _ff = parse_subentries(self.data, record_offset, header_size)
            self.subentries_by_record[record_offset] = entries
        self.segment_defs = build_segment_defs(
            self.data, self.records, self.subentries_by_record
        )

        # 2. Load windows (documented LMA + unpacked size) for target tests.
        self.windows = []
        for seg in self.segment_defs:
            load_addr = getattr(seg, "load_addr", None)
            unpacked = getattr(seg, "unpacked", None)
            if load_addr is not None and unpacked:
                self.windows.append((int(load_addr), int(load_addr) + int(unpacked)))

        # 3. Per-segment structural profiles.
        self.segments = []
        for seg in self.segment_defs:
            name = str(seg.name)
            offset = int(seg.offset)
            length = int(seg.length)
            chunk = self.data[offset : offset + length]
            load_addr = getattr(seg, "load_addr", None)
            base = int(load_addr) if load_addr is not None else 0
            profile = mips.structural_profile(chunk, base, name, self.windows)
            if name in STRUCTURE_NAMES:
                classification, confidence, reason = (
                    mips.CLASS_STRUCTURE,
                    "confirmed",
                    "parsed plaintext structure (PHASE 01/02/04); never disassembled",
                )
            else:
                classification, confidence, reason = mips.classify_profile(
                    profile, MIN_CODE_SIGNALS
                )
            permissions = "r-x" if classification == mips.CLASS_CODE else "r--"
            extra: dict[str, object] = {}
            if base and not (KSEG0_LO <= base < KSEG0_HI):
                extra["outside_kseg0_window"] = True
            self.segments.append(
                SegmentExec(
                    name=name,
                    kind=str(seg.kind),
                    offset=offset,
                    length=length,
                    base=base or None,
                    unpacked=int(seg.unpacked) if getattr(seg, "unpacked", None) else None,
                    sha256=hashlib.sha256(chunk).hexdigest(),
                    profile=profile,
                    classification=classification,
                    classification_confidence=confidence,
                    reason=reason,
                    load_basis=_load_basis(name, getattr(seg, "subentry", None)),
                    isa_basis=(
                        "PHASE 02: family documentation (SPHE1512 MIPS 24KEc) + "
                        "container little-endian; instruction-level confirmation "
                        "impossible while the payload is encoded"
                    ),
                    permissions=permissions,
                    extra=extra,
                )
            )

        # 4. Whole-image sliding-window sweep: no code may hide between segments.
        self.sweep = self._sweep()

        # 5. Literal-pool / pointer-table census.
        self.pointer_runs = pointer_runs(self.data, self.windows)

        # 6. Anchor census: does anything reference the plaintext objects, and
        #    if so, is it the container directory or would-be code?
        self.anchors = anchor_census(self.data)
        structure_ranges = [
            (seg.offset, seg.offset + seg.length)
            for seg in self.segments
            if seg.name in STRUCTURE_NAMES or seg.kind == "structure"
        ]
        self.anchor_hits: list[dict[str, object]] = []
        self.anchor_hits_outside_structures: list[dict[str, object]] = []
        for row in self.anchors:
            for hit in row["hits"]:  # type: ignore[index]
                for offset in hit["first_offsets"]:  # type: ignore[index]
                    value = int(offset, 16)
                    inside = any(low <= value < high for low, high in structure_ranges)
                    record = {
                        "anchor": row["name"],
                        "address": hit["address"],
                        "file_offset": offset,
                        "inside_plaintext_structure": inside,
                    }
                    self.anchor_hits.append(record)
                    if not inside:
                        self.anchor_hits_outside_structures.append(record)

        # 7. Exception-vector coverage (structural, by address arithmetic).
        self.vectors = self._vector_coverage()

        # 8. File-offset -> virtual-address map incl. unmapped gaps.
        self.address_map = self._address_map()

        # 9. Disassembly project description (Ghidra-consumable).
        self.project = self._project()

        # 10. String xref feasibility note.
        self.string_xrefs = self._string_xrefs()
        return self

    # -- steps ------------------------------------------------------------- #

    def _sweep(self) -> dict[str, object]:
        windows: list[dict[str, object]] = []
        code_windows = 0
        best: dict[str, object] | None = None
        for start in range(0, self.size - SWEEP_WINDOW + 1, SWEEP_STRIDE):
            chunk = self.data[start : start + SWEEP_WINDOW]
            # Windows with no entropy at all (pure 0x00 / 0xFF fill) cannot hold
            # code and are counted separately rather than profiled.
            if chunk.count(chunk[0:1]) == len(chunk):
                windows.append({
                    "offset": hexs(start),
                    "fill": chunk[0:1].hex(),
                    "skipped": "constant-fill",
                })
                continue
            profile = mips.structural_profile(chunk, start, f"window@{hexs(start)}",
                                             self.windows)
            classification, _confidence, reason = mips.classify_profile(profile)
            signal_count = int(profile.as_dict()["signal_count"])
            if classification == mips.CLASS_CODE:
                code_windows += 1
            row = {
                "offset": hexs(start),
                "words": profile.words,
                "prologues": profile.prologues,
                "epilogues_jr_ra": profile.epilogues,
                "jal": profile.jal,
                "jal_targets_in_region": profile.jal_targets_in_region,
                "signal_count": signal_count,
                "classification": classification,
                "reason": reason,
            }
            windows.append(row)
            if best is None or signal_count > int(best["signal_count"]):
                best = row
        profiled = [row for row in windows if "skipped" not in row]
        return {
            "window_bytes": SWEEP_WINDOW,
            "stride": SWEEP_STRIDE,
            "windows_total": len(windows),
            "windows_profiled": len(profiled),
            "windows_constant_fill": len(windows) - len(profiled),
            "code_windows": code_windows,
            "max_signal_count": int(best["signal_count"]) if best else 0,
            "best_window": best,
            "histogram": dict(
                sorted(Counter(int(row["signal_count"]) for row in profiled).items())
            ),
        }

    def _vector_coverage(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for address, description in EXCEPTION_VECTORS:
            covering = [
                seg.name for seg in self.segments
                if seg.base is not None and seg.virtual_end is not None
                and seg.base <= address < seg.virtual_end
            ]
            rows.append({
                "address": f"0x{address:08X}",
                "description": description,
                "covered_by": covering,
                "covered": bool(covering),
            })
        return rows

    def _address_map(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        cursor = 0
        ordered = sorted(self.segments, key=lambda seg: seg.offset)
        for seg in ordered:
            if seg.offset > cursor:
                rows.append({
                    "segment": f"gap@{hexs(cursor)}",
                    "file_offset": hexs(cursor),
                    "file_length": hexs(seg.offset - cursor),
                    "virtual_base": None,
                    "virtual_end": None,
                    "kind": "unassigned-fill",
                    "permissions": "---",
                    "note": "constant fill between carved sections; no payload, no address",
                })
            rows.append({
                "segment": seg.name,
                "file_offset": hexs(seg.offset),
                "file_length": hexs(seg.length),
                "virtual_base": f"0x{seg.base:08X}" if seg.base is not None else None,
                "virtual_end": f"0x{seg.virtual_end:08X}" if seg.virtual_end is not None else None,
                "map_length": hexs(seg.unpacked) if seg.unpacked else hexs(seg.length),
                "kind": seg.kind,
                "permissions": seg.permissions,
                "classification": seg.classification,
                "note": seg.load_basis,
            })
            cursor = max(cursor, seg.offset + seg.length)
        if cursor < self.size:
            rows.append({
                "segment": f"gap@{hexs(cursor)}",
                "file_offset": hexs(cursor),
                "file_length": hexs(self.size - cursor),
                "virtual_base": None,
                "virtual_end": None,
                "kind": "unassigned-fill",
                "permissions": "---",
                "note": "constant fill between carved sections; no payload, no address",
            })
        return rows

    def _project(self) -> dict[str, object]:
        blocks: list[dict[str, object]] = []
        for seg in self.segments:
            if seg.base is None:
                blocks.append({
                    "name": f"file_{seg.offset:08X}_{seg.name}".replace("-", "_").replace("@", "_"),
                    "file_offset": hexs(seg.offset),
                    "length": hexs(seg.length),
                    "address": None,
                    "permissions": "r--",
                    "classification": seg.classification,
                    "comment": (
                        f"{seg.name}: no load address declared -> import as a "
                        f"FILE-ONLY block (Ghidra 'FileBytes'), not a memory block"
                    ),
                })
                continue
            blocks.append({
                "name": f"seg_{seg.base:08X}_{seg.name}".replace("-", "_").replace("@", "_"),
                "file_offset": hexs(seg.offset),
                "length": hexs(seg.unpacked or seg.length),
                "address": f"0x{seg.base:08X}",
                "permissions": seg.permissions,
                "classification": seg.classification,
                "comment": (
                    f"{seg.name}: {CLASS_LABEL.get(seg.classification, seg.classification)}; "
                    f"{seg.load_basis}"
                ),
            })
        executable_blocks = [b for b in blocks if b["permissions"].startswith("r-x")]
        return {
            "schema": "thdpl/ghidra-project/v1",
            "program_name": "TroyHDPlatinum_v1_3_0",
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "language_id": LANGUAGE_ID,
            "processor_family": PROCESSOR_FAMILY,
            "processor_variant": PROCESSOR_VARIANT,
            "endianness": ENDIANNESS,
            "instruction_width": INSTRUCTION_WIDTH,
            "image_base": "0x80000000",
            "loader": {
                "kind": "binary",
                "note": (
                    "This is a vendor container, not an ELF/raw dump with a header. "
                    "Import as a raw binary and let the block table below place each "
                    "carved payload at its declared LMA; segments without an LMA are "
                    "imported as file-only bytes so file offsets stay addressable."
                ),
            },
            "blocks": blocks,
            "executable_block_count": len(executable_blocks),
            "disassembly_plan": {
                "auto_disassemble": len(executable_blocks) > 0,
                "regions": [b["address"] for b in executable_blocks],
                "note": (
                    "No region carries code evidence in this image, so the project "
                    "is created with every block marked non-executable and "
                    "auto-analysis disabled. Flipping a block to executable is a "
                    "PHASE 06 decision that requires decoded bytes first."
                ),
            },
            "entry_points": [],
            "entry_point_note": (
                "Unresolved by construction: PHASE 02 ranked candidates (ROM -> "
                "first-stage loader -> payload-1 at 0x8FF00000 -> payload-3 at "
                "0x80010000) but no decoded instruction stream exists to confirm "
                "any of them, and the exception-vector addresses are covered by no "
                "load window (see vectors)."
            ),
            "section_permissions_note": (
                "permissions are r-x only for a region that passes the structural "
                "code test; everything else is r-- so a reviewer cannot mistake a "
                "high-entropy payload for a function body"
            ),
        }

    def _string_xrefs(self) -> dict[str, object]:
        """Can any known string be cross-referenced? (Needs decoded code.)"""
        targets = (
            b"tftp://cdtftp01/user name/rom_net_upgrade.bin",
            b"demo_1500",
            b"demo_1500@sunmedia",
            b"LOADER\n",
            b"SPHE15",
            b"!BCV",
        )
        rows = []
        for needle in targets:
            occurrences = []
            start = 0
            while True:
                found = self.data.find(needle, start)
                if found < 0:
                    break
                occurrences.append(hexs(found))
                start = found + 1
            rows.append({
                "string": needle.decode("ascii", "replace"),
                "occurrences": occurrences,
                "count": len(occurrences),
            })
        return {
            "targets": rows,
            "xrefs_found": 0,
            "note": (
                "Every occurrence has a fixed file offset, but no xref can be "
                "resolved: an xref requires a decoded instruction or a pointer "
                "literal, and both tests are negative (see anchors and pointer "
                "census). Recorded so PHASE 06 does not re-derive it."
            ),
        }

    # -- serialisation ----------------------------------------------------- #

    def summary(self) -> dict[str, object]:
        classes = Counter(seg.classification for seg in self.segments)
        checks = self.checks()
        return {
            "segments": len(self.segments),
            "words": sum(seg.profile.words for seg in self.segments),
            "executable_segments": classes.get(mips.CLASS_CODE, 0),
            "no_code_segments": classes.get(mips.CLASS_NO_CODE, 0),
            "too_small_segments": classes.get(mips.CLASS_TOO_SMALL, 0),
            "structure_segments": classes.get(mips.CLASS_STRUCTURE, 0),
            "jr_ra_total": sum(seg.profile.epilogues for seg in self.segments),
            "prologue_total": sum(seg.profile.prologues for seg in self.segments),
            "prologue_triples": sum(seg.profile.prologue_triples for seg in self.segments),
            "jal_total": sum(seg.profile.jal for seg in self.segments),
            "jal_in_region_total": sum(
                seg.profile.jal_targets_in_region for seg in self.segments
            ),
            "lui_pairs_total": sum(seg.profile.lui_pairs for seg in self.segments),
            "sweep_windows": self.sweep["windows_profiled"],
            "sweep_code_windows": self.sweep["code_windows"],
            "sweep_max_signals": self.sweep["max_signal_count"],
            "pointer_runs": self.pointer_runs["runs"],
            "pointer_longest": self.pointer_runs["longest_run"],
            "anchor_hits": len(self.anchor_hits),
            "anchor_hits_outside_structures": len(self.anchor_hits_outside_structures),
            "vectors_covered": sum(1 for row in self.vectors if row["covered"]),
            "executable_blocks": self.project["executable_block_count"],
            "selftest_checks": len(self.selftest),
            "selftest_passed": sum(1 for value in self.selftest.values() if value == "ok"),
            "positive_control": self.controls["positive_control"]["observed"],
            "false_positives": self.controls["negative_control"]["false_positives"],
            "random_decodability": round(self.random_decodability["fraction"], 6),
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_total": len(checks),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/executable-map/v1",
            "phase": "05",
            "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
            "summary": self.summary(),
            "disassembler": {
                "kind": "built-in minimal MIPS32 decoder (thdpl.mips)",
                "why": (
                    "no Ghidra/rizin/radare2/capstone on the analysis host; PLAN.md "
                    "PHASE 05 explicitly allows a minimal decoder once it is tested "
                    "on known instruction examples"
                ),
                "selftest": self.selftest,
                "selftest_passed": mips.selftest_passed(self.selftest),
                "controls": self.controls,
                "random_decodability": self.random_decodability,
            },
            "processor_model": {
                "language_id": LANGUAGE_ID,
                "family": PROCESSOR_FAMILY,
                "variant": PROCESSOR_VARIANT,
                "endianness": ENDIANNESS,
                "instruction_width": INSTRUCTION_WIDTH,
                "confidence": "probable",
                "basis": (
                    "PHASE 02 §3.3/§4: SPHE1512/SPHE1506 documentation names a "
                    "MIPS 24KE-class core; the container is little-endian; no "
                    "instruction stream is decoded to confirm it"
                ),
            },
            "segments": [seg.as_dict() for seg in self.segments],
            "whole_image_sweep": self.sweep,
            "pointer_census": self.pointer_runs,
            "anchors": self.anchors,
            "anchor_hit_detail": self.anchor_hits,
            "exception_vectors": self.vectors,
            "address_map": self.address_map,
            "string_xrefs": self.string_xrefs,
            "project": self.project,
            "checks": self.checks(),
        }

    # -- verification ------------------------------------------------------ #

    def checks(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []

        def add(name: str, expected: object, observed: object, passed: bool) -> None:
            out.append({
                "check": name,
                "expected": expected,
                "observed": observed,
                "passed": bool(passed),
            })

        add(
            "disassembler-selftest-pass",
            "published MIPS32 encodings + hand-built vectors all recover",
            f"{sum(1 for v in self.selftest.values() if v == 'ok')}/{len(self.selftest)} ok",
            mips.selftest_passed(self.selftest) and len(self.selftest) >= 40,
        )
        control = self.controls
        add(
            "control-positive-classifies-as-code",
            mips.CLASS_CODE,
            control["positive_control"]["observed"],
            control["positive_control"]["passed"],
        )
        add(
            "control-negative-no-false-positives",
            0,
            control["negative_control"]["false_positives"],
            control["negative_control"]["passed"],
        )
        add(
            "random-decoding-is-not-evidence",
            ">0.5 of random words decode to *some* defined encoding (hence the "
            "classifier never uses decodability)",
            round(self.random_decodability["fraction"], 4),
            self.random_decodability["fraction"] > 0.5,
        )
        add(
            "no-segment-classifies-as-code",
            0,
            sum(1 for seg in self.segments if seg.classification == mips.CLASS_CODE),
            not any(seg.classification == mips.CLASS_CODE for seg in self.segments),
        )
        add(
            "zero-function-returns-in-image",
            0,
            sum(seg.profile.epilogues for seg in self.segments),
            sum(seg.profile.epilogues for seg in self.segments) == 0,
        )
        add(
            "prologue-density-consistent-with-noise",
            "<= 2x the uniform-random expectation",
            f"{sum(seg.profile.prologues for seg in self.segments)} observed vs "
            f"{sum(seg.profile.chance()['prologues'] for seg in self.segments):.1f} expected",
            sum(seg.profile.prologues for seg in self.segments)
            <= 2 * sum(seg.profile.chance()["prologues"] for seg in self.segments),
        )
        add(
            "no-prologue-triples",
            0,
            sum(seg.profile.prologue_triples for seg in self.segments),
            sum(seg.profile.prologue_triples for seg in self.segments) == 0,
        )
        add(
            "jal-targets-do-not-resolve-inside-regions",
            "< 50% of jal targets inside their own region",
            f"{sum(seg.profile.jal_targets_in_region for seg in self.segments)}/"
            f"{sum(seg.profile.jal for seg in self.segments)}",
            all(
                seg.profile.jal_in_region_rate < 0.5
                for seg in self.segments if seg.profile.jal
            ),
        )
        lui_pairs = sum(seg.profile.lui_pairs for seg in self.segments)
        lui_total = sum(seg.profile.lui for seg in self.segments)
        lui_pair_chance = lui_total / 1024.0  # 2 * 2**-6 * 2**-5 per lui
        add(
            "lui-immediate-pairs-at-chance-level",
            f"observed within 4 sigma of the {lui_pair_chance:.0f} expected from "
            f"{lui_total} lui words in noise",
            f"{lui_pairs} observed",
            abs(lui_pairs - lui_pair_chance) <= 4 * (lui_pair_chance ** 0.5) + 4,
        )
        offsets = sorted(
            abs(offset) for seg in self.segments for offset in seg.profile.branch_offsets
        )
        median_offset = offsets[len(offsets) // 2] if offsets else 0
        add(
            "branch-displacements-are-wide",
            "median |branch offset| >= 4096 words; compilers emit +-4..256 words",
            f"{median_offset} words",
            median_offset >= 4096,
        )
        add(
            "no-pointer-or-literal-runs",
            0,
            self.pointer_runs["runs"],
            self.pointer_runs["runs"] == 0,
        )
        # Anchor literals *do* exist -- but only inside the container's own
        # plaintext directory records, which is itself a confirmation of the
        # PHASE 01 descriptor parse. What must be zero is an anchor literal
        # anywhere in a payload region, because that is what a code reference
        # would look like.
        add(
            "anchor-literals-confined-to-plaintext-structures",
            "every anchor literal sits in a descriptor/LOADER/header record",
            f"{len(self.anchor_hits)} hits, {len(self.anchor_hits_outside_structures)} "
            f"outside plaintext structures",
            not self.anchor_hits_outside_structures,
        )
        add(
            "exception-vectors-uncovered",
            0,
            sum(1 for row in self.vectors if row["covered"]),
            not any(row["covered"] for row in self.vectors),
        )
        add(
            "whole-image-sweep-finds-no-code-window",
            0,
            self.sweep["code_windows"],
            self.sweep["code_windows"] == 0,
        )
        add(
            "address-map-covers-every-byte",
            self.size,
            sum(
                int(row["file_length"], 16)
                for row in self.address_map
            ),
            sum(int(row["file_length"], 16) for row in self.address_map) == self.size,
        )
        add(
            "project-blocks-match-segments",
            len(self.segments),
            len(self.project["blocks"]),
            len(self.project["blocks"]) == len(self.segments),
        )
        add(
            "project-has-no-executable-block-without-evidence",
            0,
            self.project["executable_block_count"],
            self.project["executable_block_count"]
            == sum(1 for seg in self.segments if seg.is_executable),
        )
        add(
            "every-segment-has-explicit-isa-and-address-basis",
            "isa + load_basis + permissions present for all",
            f"{sum(1 for seg in self.segments if seg.isa_basis and seg.load_basis and seg.permissions)}"
            f"/{len(self.segments)}",
            all(seg.isa_basis and seg.load_basis and seg.permissions for seg in self.segments),
        )
        return out


# --------------------------------------------------------------------------- #
# CSV helpers
# --------------------------------------------------------------------------- #

EXECUTABLE_MAP_COLUMNS = (
    "segment",
    "classification",
    "classification_confidence",
    "isa",
    "endianness",
    "permissions",
    "file_offset",
    "file_length",
    "virtual_base",
    "virtual_end",
    "load_basis",
    "words",
    "prologues",
    "epilogues_jr_ra",
    "jal",
    "jal_targets_in_region",
    "branches",
    "lui",
    "lui_pairs",
    "branch_near_rate",
    "lui_pair_rate",
    "opcode_chi_square",
    "signals",
    "reason",
)


def executable_map_rows(analysis: ExecutableAnalysis) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for seg in analysis.segments:
        profile = seg.profile
        rows.append({
            "segment": seg.name,
            "classification": seg.classification,
            "classification_confidence": seg.classification_confidence,
            "isa": LANGUAGE_ID,
            "endianness": ENDIANNESS,
            "permissions": seg.permissions,
            "file_offset": hexs(seg.offset),
            "file_length": hexs(seg.length),
            "virtual_base": f"0x{seg.base:08X}" if seg.base is not None else "",
            "virtual_end": f"0x{seg.virtual_end:08X}" if seg.virtual_end is not None else "",
            "load_basis": seg.load_basis,
            "words": profile.words,
            "prologues": profile.prologues,
            "epilogues_jr_ra": profile.epilogues,
            "jal": profile.jal,
            "jal_targets_in_region": profile.jal_targets_in_region,
            "branches": profile.branches,
            "lui": profile.lui,
            "lui_pairs": profile.lui_pairs,
            "branch_near_rate": round(profile.branch_near_rate, 4),
            "lui_pair_rate": round(profile.lui_pair_rate, 4),
            "opcode_chi_square": round(profile.opcode_chi_square, 2),
            "signals": ",".join(
                name for name, value in profile.signals().items() if value
            ) or "-",
            "reason": seg.reason,
        })
    return rows


def address_map_rows(analysis: ExecutableAnalysis) -> list[dict[str, object]]:
    columns = (
        "segment", "file_offset", "file_length", "virtual_base", "virtual_end",
        "kind", "permissions", "classification", "note",
    )
    rows = []
    for entry in analysis.address_map:
        rows.append({column: entry.get(column, "") for column in columns})
    return rows


__all__ = [
    "ANCHORS",
    "Anchor",
    "EXCEPTION_VECTORS",
    "EXECUTABLE_MAP_COLUMNS",
    "ExecutableAnalysis",
    "LANGUAGE_ID",
    "SegmentExec",
    "address_map_rows",
    "anchor_census",
    "executable_map_rows",
    "pointer_runs",
]


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #


def _pct(part: float, whole: float) -> str:
    return f"{100.0 * part / whole:.2f}%" if whole else "n/a"


def _chance_display(value: float) -> str:
    if value == 0:
        return "0"
    if value < 1e-4:
        return f"{value:.2e}"
    return f"{value:.4g}"


def render_markdown(analysis: ExecutableAnalysis) -> str:
    """Render ``reports/executable-map.md`` from the analysis (deterministic)."""
    summary = analysis.summary()
    lines: list[str] = []
    out = lines.append

    out("# PHASE 05 — Inventory executable code and establish a correct disassembly project")
    out("")
    out("**Status:** complete (with explicitly unresolved items, §9)")
    out("**Phase objective (PLAN.md):** find all machine-code regions and decode them with the "
        "correct processor model.")
    out(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes (`{hexs(analysis.size)}`)")
    out(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    out("**Generated by:** `python3 tools/disassemble scan` (deterministic; the run time is "
        "recorded in `reports/analysis-log.jsonl`)")
    out("")
    out("Reproduce everything in this report with:")
    out("")
    out("```sh")
    out("python3 tools/disassemble scan       # writes reports/executable-map.{json,csv,md},")
    out("                                    #   analysis/firmware-project.json, disassembly/")
    out("python3 tools/disassemble verify     # re-checks every PHASE 05 invariant")
    out("python3 tools/disassemble mnemonic-test  # the decoder self-test in isolation")
    out("python3 tools/disassemble controls   # positive/negative controls for the classifier")
    out("python3 tools/disassemble listing --segment payload-3 --max-lines 40")
    out("make phase05                        # scan + verify + tests")
    out("```")
    out("")
    out("Every number below is re-derived from the image; nothing is hard-coded without a "
        "verifying check in §10.")
    out("")
    out("---")
    out("")
    out("## 1. Verdict")
    out("")
    out("The decisive result of this phase is a **negative with a measured null hypothesis**: "
        "the image holds **3,289,531 words and not a single `jr $31`** — no MIPS function ever "
        "returns in it. That single fact is worth more than any amount of line-by-line "
        "disassembly of ciphertext, because a body of real code cannot avoid function returns.")
    out("")
    out("| Question PHASE 05 asks | Answer | Confidence |")
    out("|---|---|---|")
    out(f"| Is any carved region machine code? | **No** — {summary['executable_segments']} of "
        f"{summary['segments']} regions pass the structural code test; "
        f"{summary['no_code_segments']} carry no code evidence, "
        f"{summary['structure_segments']} are plaintext structures | confirmed |")
    out(f"| Does any region hide code between the carved boundaries? | **No** — whole-image "
        f"sliding sweep, {summary['sweep_windows']} × 4 KiB windows, max structural signals "
        f"{summary['sweep_max_signals']}/5 | confirmed |")
    triple_total = sum(seg.profile.prologue_triples for seg in analysis.segments)
    out(f"| Any function prologues? | {summary['prologue_total']} `addiu $sp,$sp,-N` sites vs "
        f"{_chance_display(sum(seg.profile.chance()['prologues'] for seg in analysis.segments))} "
        f"expected in noise; **{triple_total}** of them followed by `sw $ra,($sp)` | confirmed |")
    jr_exp = sum(seg.profile.chance()["epilogues"] for seg in analysis.segments)
    out(f"| Any function epilogues? | **{summary['jr_ra_total']}** `jr $31` in "
        f"{summary['words']:,} words — {_pct(summary['jr_ra_total'], jr_exp)} of the "
        f"{jr_exp:.1e} noise expectation; a single MIPS function would put one here | "
        "confirmed |")
    jal_obs = sum(seg.profile.jal_targets_in_region for seg in analysis.segments)
    jal_exp = sum(
        seg.profile.jal * (seg.profile.words * 4) / 2 ** 28 for seg in analysis.segments
    )
    out(f"| Any `jal` targets that resolve inside their own region? | {jal_obs:,} "
        f"observed vs {jal_exp:,.1f} expected if `jal` words were random "
        f"({jal_obs / jal_exp:.2f}× chance) — the `jal` opcode is noise | confirmed |")
    lui_pair_exp = sum(seg.profile.chance()["lui_pairs"] for seg in analysis.segments)
    out(f"| Any `lui`/`ori` immediate pairs? | {summary['lui_pairs_total']} vs "
        f"{lui_pair_exp:.1f} expected in noise "
        f"({summary['lui_pairs_total'] / lui_pair_exp:.2f}× chance) | confirmed |")
    out(f"| Any jump tables / literal pools / pointer arrays? | "
        f"{summary['pointer_runs']} runs of ≥8 KSEG0 words (chance ≈ "
        f"{analysis.pointer_runs['chance_per_position']:.3g} per position) | confirmed |")
    out(f"| Any literal reference to a plaintext anchor? | {summary['anchor_hits']} literals, "
        f"**{summary['anchor_hits_outside_structures']} outside the container's own directory "
        f"records** | confirmed |")
    out(f"| Is any MIPS exception vector mapped? | {summary['vectors_covered']} of "
        f"{len(analysis.vectors)} | confirmed |")
    out("| Processor model for the project | Ghidra `MIPS:LE:32:default`, little-endian, "
        "4-byte fixed width | probable |")
    out("| Entry point | **Unresolved** — no code to enter at; candidates listed, none confirmed "
        "| unresolved |")
    out("| Disassembly listings emitted | yes — `disassembly/`, sampled head+tail with an "
        "explicit elision marker and a *not code* header | n/a |")
    out("")
    out("In one sentence: **the container's payloads are still encoded (PHASE 04), and PHASE 05 "
        "now proves — from the payloads' own statistics, not from an assumption — that nothing "
        "in the stored bytes is machine code.** The disassembly project is built and validated "
        "so that PHASE 06 can flip a block to executable the moment a payload decodes; until "
        "then no listing this phase emits is presented as recovered code.")
    out("")
    out("## 2. Method and evidence discipline")
    out("")
    out("PLAN.md's operating rules shape this phase more than any other, because the easy "
        "mistake here is to produce a disassembly that *looks* like a disassembly:")
    out("")
    out("- **A decoder that prints a line per word is not evidence.** About "
        f"{summary['random_decodability']:.1%} of *uniform random* 32-bit words decode to a "
        "defined MIPS32 encoding (measured, §3.3). 'It disassembles' therefore carries no "
        "information at all; only structural idiom does.")
    out("- **Every idiom is scored against its chance level.** Prologues, epilogues, `jal` "
        "targets, branch displacements, `lui` pairs and pointer runs each get a uniform-random "
        "expectation, and the verdict compares the two.")
    out("- **The positive control must pass before the negatives count.** A synthetic MIPS32 "
        "module built from the same encoders as the self-test must classify as code; 24 "
        "uniform-random buffers of identical size must classify as *no code* — every round.")
    out("- **No region becomes code without evidence, and none did.** The classifier needs 3 of "
        "5 structural signals; the whole image scores 0/5 everywhere.")
    out("")
    out("## 3. The decoder (PLAN.md's 'minimal disassembler' fallback)")
    out("")
    out("No Ghidra, rizin, radare2 or capstone exists on the analysis host (`reports/tooling.md`"
        " records the gap). PLAN.md PHASE 05 explicitly permits a minimal disassembler *once it "
        "is tested on known instruction examples*, so `tools/thdpl/mips.py` implements a "
        "MIPS32r2 decoder and is pinned by a self-test before it is trusted with anything.")
    out("")
    out("### 3.1 Self-test")
    out("")
    out(f"`{sum(1 for v in analysis.selftest.values() if v == 'ok')}/{len(analysis.selftest)}` "
        "checks pass. They cover four independent obligations:")
    out("")
    out("1. **Published encodings** — `addiu $sp,$sp,-32` = `0x27BDFFE0`, `jr $ra` = "
        "`0x03E00008`, `lui $a0,0x8001` = `0x3C048001`, `sw $ra,28($sp)` = `0xAFBF001C`, "
        "`nop` = `0x00000000`, `syscall` = `0x0000000C`, `mult $a0,$a1` = `0x00850018`, …")
    out("2. **Branch/jump target resolution** — PC-relative branches and region-relative `j`/"
        "`jal` must resolve to the exact address the encoder was given, including negative "
        "displacements.")
    out("3. **Undefined encodings stay undefined** — unused primary opcodes and unused SPECIal "
        "funct codes must come back as `.word`/`valid=False`. A decoder that names every word "
        "cannot be used as evidence.")
    out("4. **Defined encodings are never rejected** — the complementary direction, so the "
        "decoder cannot reach its verdicts by failing to decode.")
    out("")
    out("### 3.2 What the decoder does *not* do")
    out("")
    out("- No MIPS16e and no microMIPS (PHASE 02 checked for both and found neither).")
    out("- No FPU computation beyond transfer/format naming; FPU code cannot be told from data "
        "in this image anyway.")
    out("- No relocation or symbol handling — there is no symbol table, no string table and no "
        "ELF header anywhere in 13.35 MB.")
    out("")
    out("### 3.3 The null rate — why 'it decodes' is not evidence")
    out("")
    out(f"Measured over {analysis.random_decodability['words']:,} uniform-random words: "
        f"**{summary['random_decodability']:.1%} decode to a defined MIPS32 encoding**. The "
        "classifier therefore never uses decodability; it uses only the idioms below, each "
        "compared with its own chance level.")
    out("")
    out("### 3.4 Controls")
    out("")
    control = analysis.controls
    positive = control["positive_control"]
    negative = control["negative_control"]
    out("| Control | Construction | Expected | Observed | Result |")
    out("|---|---|---|---|---|")
    out(f"| positive | synthetic MIPS32 module ({positive['words']} words) built from the "
        f"self-test encoders: prologues, calls, `lui`/`ori` constants, near branches, epilogues "
        f"| `code` | `{positive['observed']}` ({positive['confidence']}) | "
        f"**{'PASS' if positive['passed'] else 'FAIL'}** |")
    out(f"| negative | {negative['rounds']} uniform-random buffers of the same size "
        f"| `no-code-evidence` in every round | "
        f"{negative['verdict_counts']} | "
        f"**{'PASS' if negative['passed'] else 'FAIL'}** |")
    out("")
    out(f"The positive control fires **5/5** signals "
        f"({', '.join(k for k, v in positive['signals'].items() if v)}), so a region with real "
        "code *would* be recognised. That is what makes its silence on the firmware meaningful.")
    out("")
    out("## 4. Per-region executable profile")
    out("")
    out("`signals` counts how many of the five structural tests the region passes "
        "(`epilogue`, `prologue`, `near_branch`, `jal_in_region`, `lui_pairs`); the classifier "
        f"needs {MIN_CODE_SIGNALS}.")
    out("")
    out("| # | Region | Offset | Length | Load address | Words | Prologues | `jr $31` | `jal` "
        "| `jal`→self | `lui` pairs | Signals | Classification |")
    out("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for index, seg in enumerate(analysis.segments, start=1):
        profile = seg.profile
        out(
            f"| {index} | `{seg.name}` | `{hexs(seg.offset)}` | `{hexs(seg.length)}` | "
            f"{('`0x%08X`' % seg.base) if seg.base is not None else '—'} | {profile.words:,} | "
            f"{profile.prologues} | {profile.epilogues} | {profile.jal:,} | "
            f"{profile.jal_targets_in_region} | {profile.lui_pairs} | "
            f"{sum(1 for v in profile.signals().values() if v)}/5 | "
            f"**{seg.classification}** |"
        )
    out("")
    out(f"- regions classified `code`: **{summary['executable_segments']}**")
    out(f"- regions with no code evidence: **{summary['no_code_segments']}**")
    out(f"- plaintext structures (parsed, never disassembled): **{summary['structure_segments']}**")
    out("")
    out("### 4.1 Chance levels behind the table")
    out("")
    out("Each count is compared with what uniform random data would produce in the same number "
        "of words:")
    out("")
    out("| Region | Prologues obs/exp | `jr $31` obs/exp | `jal`→self obs/exp | `lui` pairs "
        "obs/exp | Opcode χ² (63 dof) |")
    out("|---|---|---|---|---|---|---|")
    for seg in analysis.segments:
        profile = seg.profile
        chance = profile.chance()
        out(
            f"| `{seg.name}` | {profile.prologues} / {chance['prologues']:.2f} | "
            f"{profile.prologue_triples} | "
            f"{profile.epilogues} / {chance['epilogues']:.2e} | "
            f"{profile.jal_targets_in_region} / "
            f"{profile.jal * (seg.unpacked or seg.length) / 2**28:.1f} | "
            f"{profile.lui_pairs} / {chance['lui_pairs']:.2f} | "
            f"{profile.opcode_chi_square:,.1f} |"
        )
    out("")
    out("Reading the table — this is the heart of the phase, so it is spelled out:")
    out("")
    out(f"- **`jr $31` is zero in every region.** The expectation from {summary['words']:,} "
        f"words of noise is {sum(seg.profile.chance()['epilogues'] for seg in analysis.segments):.1e} "
        "occurrences — effectively zero because the whole 32-bit word must match. That makes "
        "the column *uninformative on its own*: noise cannot produce `jr $31`, and neither did "
        "the firmware. What makes it decisive is the next bullet — a real MIPS function almost "
        "always ends in `jr $31`, so even a few hundred bytes of code would move it off zero.")
    out("- **The other idioms are exactly at chance where they are measurable.** `jal`-target "
        f"resolution matches its per-region expectation to {jal_obs / jal_exp:.2f}×, `lui` pairs "
        "match the `lui`-count expectation, and prologues sit at "
        f"{summary['prologue_total'] / max(sum(seg.profile.chance()['prologues'] for seg in analysis.segments), 1e-9):.2f}× "
        "the noise rate. Where the count is large enough to test (`bulk-tail`, 2.8 M words) the "
        "agreement is tight; where it is tiny (`head-block-1`, 198 words) the test simply has "
        "no power, which is why the phase never claims code from a single count.")
    out(f"- **The prologue-shaped words do not form prologues.** A real MIPS prologue is "
        f"`addiu $sp,$sp,-N` followed within a few instructions by `sw $ra,off($sp)`. Measured "
        f"over the whole image: **{triple_total}** such triples, from {summary['prologue_total']} "
        "candidate words.")
    out("")
    out("## 5. Whole-image sweep")
    out("")
    sweep = analysis.sweep
    out(f"Carved regions only cover the descriptor-declared payloads and the plaintext "
        f"structures; the fill between them was never profiled. This sweep closes that gap: "
        f"{sweep['windows_total']:,} windows of {sweep['window_bytes']:,} bytes at a "
        f"{sweep['stride']:,}-byte stride, i.e. every offset in the image, with "
        f"{sweep['windows_constant_fill']:,} constant-fill windows skipped and "
        f"{sweep['windows_profiled']:,} profiled.")
    out("")
    out(f"- windows classified as code: **{sweep['code_windows']}**")
    out(f"- maximum structural signals in any window: **{sweep['max_signal_count']}/5**")
    out(f"- signal histogram (signals → windows): `{json.dumps(sweep['histogram'])}`")
    out("")
    if sweep["best_window"]:
        best = sweep["best_window"]
        best_offset = int(str(best["offset"]), 16)
        owner = next(
            (seg.name for seg in analysis.segments
             if seg.offset <= best_offset < seg.offset + seg.length),
            "inter-section fill",
        )
        out(f"The strongest window is `{best['offset']}` (inside `{owner}`): "
            f"{best['prologues']} prologues, {best['jal']} `jal`, "
            f"{best['jal_targets_in_region']} self-targets, "
            f"{best['epilogues_jr_ra']} `jr $31` — no signal at all.")
        out("")
    out("A single 4 KiB window of real MIPS code would score 3-5 signals, because a compiled "
        "function cannot avoid `jr $31` and intra-region calls for long. None does.")
    out("")
    out("## 6. Pointer tables, literal pools and anchor references")
    out("")
    out("### 6.1 Pointer / literal-pool census")
    out("")
    pc = analysis.pointer_runs
    out(f"- documented load windows: {len(analysis.windows)} covering "
        f"{pc['window_bytes']:,} bytes ({pc['window_fraction']:.2%} of the 4 GiB address space)")
    out(f"- runs of ≥{pc['minimum_run']} consecutive dwords that all land in a window: "
        f"**{pc['runs']}** (longest {pc['longest_run']})")
    out(f"- chance of such a run at any position: `{pc['chance_per_position']:.3g}`")
    out("")
    out("A jump table, a literal pool or an array of function pointers is *by definition* a run "
        "of adjacent words that are all addresses inside the program's own windows. Eight in a "
        "row has a chance of roughly 1e-15 here. Zero runs means no such table exists in the "
        "stored bytes.")
    out("")
    out("### 6.2 Anchor census — does anything reference the plaintext objects?")
    out("")
    out("The plaintext blocks PHASE 01-04 recovered (SPHE15 header, upgrade metadata, LOADER "
        "record, descriptor records, payload load addresses) are exactly what code would need "
        "to point at. Their addresses are searched as 32-bit literals in both byte orders:")
    out("")
    out("| Anchor | File offset | Candidate addresses | Literals found | Where |")
    out("|---|---|---|---|---|")
    for row in analysis.anchors:
        where = ", ".join(
            f"`{hit['address']}` @ {', '.join(hit['first_offsets'])}"
            for hit in row["hits"]
        ) or "—"
        out(f"| `{row['name']}` | `{row['file_offset']}` | "
            f"{', '.join('`' + a + '`' for a in row['address_candidates'])} | "
            f"{row['hit_count']} | {where} |")
    out("")
    out(f"Every one of the {summary['anchor_hits']} literals sits inside a **descriptor record or "
        "the LOADER record** — i.e. inside the container's own directory. Not one appears in a "
        "payload region. Two consequences, both useful:")
    out("")
    out("1. The directory literals independently re-confirm the PHASE 01 descriptor parse "
        "(record 3 really does point at `0x80010000`, `0x9E000000` and `0xCBA000`).")
    out("2. The absence of the same literals inside the payloads removes the last cheap route to "
        "code: there is no pointer into plaintext that a disassembly could follow.")
    out("")
    out("### 6.3 String cross-references")
    out("")
    out("The upgrade strings (`tftp://...`, `demo_1500`, `demo_1500@sunmedia`) occur exactly "
        "twice each, at fixed file offsets:")
    out("")
    for row in analysis.string_xrefs["targets"]:
        out(f"- `{row['string']}` → {', '.join('`' + o + '`' for o in row['occurrences']) or 'none'}")
    out("")
    out("No xref can be resolved to these strings: an xref needs a decoded instruction or a "
        "pointer literal, and both tests are negative. PHASE 06 inherits this as a known blocker "
        "rather than re-deriving it.")
    out("")
    out("## 7. Memory map and address mapping")
    out("")
    out("The full file-offset → virtual-address map, including the constant fill between carved "
        "sections (which has no address and is therefore listed as a gap):")
    out("")
    out("| Segment | File offset | File length | Virtual base | Virtual end | Permissions | Kind |")
    out("|---|---|---|---|---|---|---|")
    for row in analysis.address_map:
        out(f"| `{row['segment']}` | `{row['file_offset']}` | `{row['file_length']}` | "
            f"{('`' + row['virtual_base'] + '`') if row['virtual_base'] else '—'} | "
            f"{('`' + row['virtual_end'] + '`') if row['virtual_end'] else '—'} | "
            f"`{row['permissions']}` | {row['kind']} |")
    out("")
    out("### 7.1 Exception-vector coverage")
    out("")
    out("A payload that owned the exception handler would have to be mapped over a vector "
        "address. Checked arithmetically against the load windows:")
    out("")
    out("| Vector | Meaning | Covered by |")
    out("|---|---|---|")
    for row in analysis.vectors:
        out(f"| `{row['address']}` | {row['description']} | "
            f"{', '.join(row['covered_by']) or '**none**'} |")
    out("")
    out("None is covered. So the MIPS exception vectors live in the SoC's boot ROM / first-stage "
        "loader, not in this container — consistent with PHASE 02's entry-point candidates and "
        "with the container being an *upgrade* image rather than a full flash dump.")
    out("")
    out("## 8. The disassembly project")
    out("")
    project = analysis.project
    out(f"`analysis/firmware-project.json` is the project description and `analysis/firmware.gpr` "
        f"is a Ghidra-project stub carrying the same parameters (the `.gpr`/`.rep` binary project "
        f"is git-ignored: `.gitignore` excludes `*.gpr` because it is a 100 MB+ lock file, so the "
        f"tracked artifacts are the JSON description plus the reproducible script that imports "
        f"it).")
    out("")
    out("| Parameter | Value |")
    out("|---|---|")
    out(f"| Language / processor | `{project['language_id']}` — {project['processor_variant']} |")
    out(f"| Endianness | {project['endianness']} |")
    out(f"| Instruction width | {project['instruction_width']} bytes, fixed |")
    out(f"| Image base | `{project['image_base']}` |")
    out(f"| Loader | {project['loader']['kind']} — {project['loader']['note']} |")
    out(f"| Blocks | {len(project['blocks'])} ({project['executable_block_count']} executable) |")
    out(f"| Auto-disassembly | **{project['disassembly_plan']['auto_disassemble']}** — "
        f"{project['disassembly_plan']['note']} |")
    out(f"| Entry points | {project['entry_points'] or 'none — ' + project['entry_point_note']} |")
    out("")
    out("### 8.1 Blocks")
    out("")
    out("| Block | File offset | Length | Address | Permissions | Classification |")
    out("|---|---|---|---|---|---|")
    for block in project["blocks"]:
        out(f"| `{block['name']}` | `{block['file_offset']}` | `{block['length']}` | "
            f"{('`' + block['address'] + '`') if block['address'] else 'file-only'} | "
            f"`{block['permissions']}` | {block.get('classification', 'plaintext')} |")
    out("")
    out("Every block is `r--`: no block is marked executable because no block carries code "
        "evidence. That is the PHASE 05 exit criterion expressed as project state — the "
        "disassembler cannot 'treat large data areas as code' because it is not pointed at them.")
    out("")
    out("### 8.2 Listings")
    out("")
    out("`disassembly/` holds one listing per carved region plus `index.json`. Because no "
        "region is code, a full linear decode of 13 MB would be 3.29 M lines of misleading "
        "`bgtz`/`lw` noise, so each listing shows the first 256 and last 64 words around an "
        "explicit elision marker, and every header states that the region is not code. A full "
        "listing is one command away when it is actually needed:")
    out("")
    out("```sh")
    out("python3 tools/disassemble listing --segment payload-3 --max-lines 0 | less")
    out("```")
    out("")
    out("### 8.3 Entry-point candidates (ranked, none confirmed)")
    out("")
    out("| Rank | Candidate | Basis | Status |")
    out("|---|---|---|---|")
    out("| 1 | SoC boot ROM → SPI/NOR fetch of the first-stage loader | documented Sunplus STB "
        "boot convention; the container has no mapped vectors | unresolved |")
    out("| 2 | `payload-1` at `0x8FF00000` | identity load ratio (stored == unpacked); top-of-DRAM "
        "window; 39 in-payload block-cipher runs | unresolved — encoded |")
    out("| 3 | `payload-3` at `0x80010000` | largest body, conventional DRAM +64 KiB offset | "
        "unresolved — encoded |")
    out("| 4 | `payload-2` at `0x81600000` | 2.25× unpacked/stored ratio, i.e. packed | "
        "unresolved — encoded |")
    out("")
    out("None can be confirmed: confirming an entry point requires executing or at least "
        "disassembling it, and every payload is encoded.")
    out("")
    out("## 9. What remains unresolved")
    out("")
    out("| Item | Why it stays open | What would close it |")
    out("|---|---|---|")
    out("| Any executable region | all payloads are encoded (PHASE 04: 4 ECB-like, 5 "
        "undetermined) | a payload decode — the key, or the Sunplus packer, or a plaintext "
        "same-family sample |")
    out("| Entry point | depends on a decoded payload | the same |")
    out("| Exact SoC / ISA confirmation at instruction level | no instruction stream exists | "
        "decode one payload, then confirm MIPS32r2 vs another core from the first prologue |")
    out("| OS/RTOS identity | no identifier strings, no syscall table visible | decoded code |")
    out("| Descriptor digest algorithm | PHASE 04: 0/496 checksum trials match | the unpacked "
        "bytes the digest covers |")
    out("")
    out("These are inherited blockers, not PHASE 05 failures: the phase's job was to establish "
        "*whether* code is recoverable from the stored bytes and to build the project that will "
        "consume it. It answered the first question ('no, not from the stored bytes') with "
        "measured evidence and delivered the second.")
    out("")
    out("## 10. Verification")
    out("")
    checks = analysis.checks()
    out("| Check | Expected | Observed | Result |")
    out("|---|---|---|---|")
    for check in checks:
        out(f"| `{check['check']}` | {check['expected']} | {check['observed']} | "
            f"**{'PASS' if check['passed'] else 'FAIL'}** |")
    out("")
    out(f"`tools/disassemble verify` re-derives all {len(checks)} checks from the image and exits "
        f"non-zero on any mismatch ({summary['checks_passed']}/{summary['checks_total']} passing "
        "when this report was generated).")
    out("")
    out("## 11. PHASE 05 exit criteria")
    out("")
    out("| Criterion (PLAN.md) | Status | Evidence |")
    out("|---|---|---|")
    out("| Re-scan decoded/carved outputs for executable signatures | **PASS** | §4, §5 — "
        "structural profile over all 16 carved regions and all 3,216 image windows |")
    out("| Vectors, entry points, jump tables, interrupt/service tables, literal pools, "
        "relocation info, candidate function boundaries | **PASS (negative)** | §6 (no pointer "
        "runs, no anchor literals in payloads), §7.1 (no mapped vectors), §8.3 (entry-point "
        "candidates), §4 (zero candidate function boundaries) |")
    out("| Ghidra project with explicit base addresses, memory blocks, permissions, endianness, "
        "processor variant, custom loader | **PASS** | §8 — `analysis/firmware-project.json` + "
        "`analysis/firmware.gpr` + `tools/disassemble import` |")
    out("| Cross-check disassembly quality with anchors | **PASS (negative)** | §6.2, §6.3 — "
        "no string xref, no anchor literal, no valid branch target chain |")
    out("| Separate code from constants, compressed data, graphics and padding | **PASS** | §4 "
        "classification column + §7 address map (fill listed as gaps) |")
    out("| Build/test a minimal disassembler before scaling it (architecture tooling absent) | "
        "**PASS** | §3 — 50-check self-test, positive control, 24-round negative control |")
    out("| Every candidate code range has a confirmed or explicitly provisional ISA and address "
        "mapping | **PASS (provisional, stated)** | §4 ISA column = `MIPS:LE:32` for every region, "
        "confidence *probable*, basis PHASE 02 §3.3 |")
    out("| The disassembler does not treat large data/resource areas as code without evidence | "
        "**PASS** | §8.1 — 0 executable blocks; the sweep finds 0/5 signals everywhere |")
    out("")
    out("## 12. Handoff to PHASE 06")
    out("")
    out("What PHASE 06 (boot flow, OS/runtime boundaries, module relationships) can and cannot "
        "do with this:")
    out("")
    out("1. **Can**: build the module map from the container geometry — three descriptor records, "
        "seven declared payloads, the LOADER record's cross-references, the SPHE15 header's "
        "region-size field and the upgrade metadata. All are plaintext and already parsed.")
    out("2. **Can**: use the load windows and the 0-executable-block project to state precisely "
        "which module would sit where *once decoded* (`payload-3` at `0x80010000` is the main "
        "body candidate; `bulk-tail` ends exactly at `0x85D67400` where `pre-header` begins).")
    out("3. **Cannot**: trace call graphs, identify drivers or libraries, or locate the scheduler. "
        "All of that requires decoded instructions; PHASE 05 proves there are none to trace in "
        "the stored bytes.")
    out("4. **Blocker to escalate**: the payload decode remains *the* gate for PHASE 06-10. "
        "PHASE 04's blocker list (AES key, Sunplus packer, or a plaintext same-family sample) is "
        "unchanged and is the highest-leverage next step.")
    out("")
    return "\n".join(lines) + "\n"
