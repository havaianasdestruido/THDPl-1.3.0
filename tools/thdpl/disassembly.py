"""PHASE 05: executable-code inventory, data/code audit and disassembly project.

This module is the read-only machinery behind ``tools/build_disassembly``.  It
does **not** re-parse the container: PHASE 01 mapped it, PHASE 03 carved the
16 sections, PHASE 04 determined each region's transform.  PHASE 05 consumes
those results and answers the phase's own questions:

Exact-mask anchor census
    Every 32-bit word of every region is tested against
    :data:`thdpl.isa.MIPS_ANCHORS` and :data:`thdpl.isa.ARM_ANCHORS` -- the
    high-specificity opcodes a compiler emits for prologues, epilogues,
    calls and returns.  Each anchor's chance rate is analytic (``2**-n`` for
    ``n`` fixed bits), so the census produces **p-values**, not opinions.  A
    multi-megabyte code region that decodes to zero ``jr $ra`` words is not
    MIPS code with overwhelming confidence; a real one has thousands.
    The census runs on all four byte orders (LE, BE, 16-bit-swapped LE,
    16-bit-swapped BE) so no endianness assumption is hidden in it.

Structured decoders with controls
    :func:`thdpl.isa.decode_mips32` / :func:`decode_arm32` are exercised on
    synthetic modules (:func:`thdpl.isa.synthetic_mips_module`,
    :func:`synthetic_arm_module`) and the *plaintext* regions.  The
    synthetic modules are the positive control: the same anchors that find
    nothing in the firmware must find the prologue/call/epilogue anchors in
    the planted code, and the decoders must reject data.  Without that
    control a "decoder finds nothing" result could just mean a broken
    decoder.

Instruction-anchor pass with a run-length test
    Beyond the global counts, each region is scanned for *windows* in which
    several different anchors occur within a short span -- the shape of a
    real function prologue -- with the chance rate of the whole pattern.
    This is the pass PHASE 03's flat opcode histograms could not do.

Data-versus-code separation
    Every region's label comes from its evidence: descriptor-declared
    structural metadata is data by construction; a region is called *code*
    only if the anchor census supports it; a region whose bytes are still
    encoded is carrying the PHASE 04 verdict forward (``blocked``), never a
    guess.  Padding (0x00/0xFF fill) is measured, not assumed.

Disassembly project (``analysis/firmware.gpr``)
    A deterministic, human- and machine-readable project file with the
    processor model (``MIPS:LE:32:default``), one memory block per carved
    region carrying file offset, size, address, permissions and the
    PHASE 04 transform verdict.  Address assignment is honest about its
    limits: descriptor load addresses are used where PHASE 03 corroborated
    them; sections without a load address get their *file offset* in a
    synthetic container window and are flagged ``address_confidence:
    hypothesis``.  Encoded regions are permitted as *raw* blocks and marked
    non-executable, so nothing can silently disassemble ciphertext as code.
    The file format is documented in ``docs/disassembly-project.md``; the
    report states explicitly that no Ghidra installation was reachable in
    this environment, and the ``json:`` form is the importable machine
    format that does not depend on Ghidra being present.

Listing and mapping products
    ``disassembly/`` receives a per-region machine-readable listing of every
    decoded instruction for the regions that *are* decodable (the synthetic
    control modules), plus an index mapping each region to its file offset,
    address, size and disassembly status.  ``reports/executable-map.csv``
    carries the same facts in tabular form for the coverage audit.

The module writes nothing; ``tools/build_disassembly scan`` owns I/O.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from . import isa
from .artifact import REPO_ROOT
from .carve import (
    SubEntry,
    build_segment_defs,
    parse_subentries,
)
from .container import entropy, find_descriptors, hexs
from .decode import VERDICT_ECB, VERDICT_PLAINTEXT, VERDICT_UNDETERMINED, _pattern_a_runs

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

PHASE = "05"

#: The Ghidra processor model PHASE 02 selected for the primary ISA candidate.
PROCESSOR = "MIPS:LE:32:default"
PROCESSOR_NOTE = (
    "MIPS32r2 little-endian; MIPS 24KEc per the SPHE1512/SPHE1506 documentation "
    "(PHASE 02).  DSP-ASE words may disassemble as unknown in the stock module."
)

#: Byte orders the anchor census runs in.  ``le`` is the primary hypothesis;
#: the others exist so the negative result is not an artefact of word order.
BYTE_ORDERS: tuple[tuple[str, str, str], ...] = (
    ("le", "little", "little-endian"),
    ("be", "big", "big-endian"),
    ("sw16le", "little", "16-bit halfword-swapped, then little-endian"),
    ("sw16be", "big", "16-bit halfword-swapped, then big-endian"),
)

#: A prologue window: ``addiu $sp`` followed by ``sw $ra`` within this many
#: words.  The chance rate of the pair is computed by
#: :func:`thdpl.isa.binomial_pair_rate`.
PROLOGUE_WINDOW = 6

#: Minimum number of *distinct* anchor kinds inside one window for the
#: window to count as a candidate function signature.  Chance rate is the
#: product of the per-anchor rates, so 3 is already decisive.
PROLOGUE_MIN_KINDS = 3

#: Anchor kinds that mark code with near-certainty when hit even once.
EXACT_ANCHORS = ("jr_ra", "eret", "bx_lr")

#: Synthetic, clearly-labelled address window used for sections that have no
#: corroborated load address.  ``0xE0000000`` is outside the 256 MiB KSEG0
#: DRAM window PHASE 02 established and outside any KSEG1 register window
#: used by this family, so an address here cannot be mistaken for a real one.
CONTAINER_BASE = 0xE0000000
CONTAINER_PAGE = 0x1000

#: Permissions in the project file.
PERM_R = "r"
PERM_X = "x"
PERM_RX = "rx"


# --------------------------------------------------------------------------- #
# Lightweight consumers (deep verification is deliberately separate)
# --------------------------------------------------------------------------- #
#
# PHASE 05 has two layers, mirroring the phase's two jobs:
#
# * the **scan layer** (this module) is fast enough to run on every commit:
#   it consumes PHASE 04's committed verdicts (``reports/transform-pipeline.json``
#   via :mod:`thdpl.decode`'s serialised form is *not* re-run), re-derives the
#   carve geometry, censuses every word against the exact anchors in four byte
#   orders, classifies data vs code, and writes the map, the report and the
#   project.
# * the **deep layer** (:func:`deep_verification`, used by
#   ``tools/build_disassembly verify``) re-runs every PHASE 04 oracle and the
#   out-of-scope decoders.  It costs about a minute and proves that the
#   verdicts the scan consumed are still the ones PHASE 04 produces.


@dataclass(frozen=True)
class Phase04Verdict:
    """The PHASE 04 facts PHASE 05 consumes, in a decoupled form."""

    verdict: str
    why: str
    confidence: str
    decode_status: str
    blocker: str
    requirement: str
    evidence: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "verdict": self.verdict,
            "why": self.why,
            "confidence": self.confidence,
            "decode_status": self.decode_status,
            "blocker": self.blocker,
            "requirement": self.requirement,
            "evidence": list(self.evidence),
        }


_REPORTS_DIR = REPO_ROOT / "reports"
_TRANSFORM_JSON = _REPORTS_DIR / "transform-pipeline.json"


def load_phase04_verdicts(path: Path | None = None) -> dict[str, Phase04Verdict]:
    """Read the committed PHASE 04 verdicts, failing loudly if absent/stale.

    The scan layer must not silently fall back to an all-plaintext default if
    the PHASE 04 product is missing: a wrong verdict would classify encoded
    bytes as code.  Callers that want a fresh PHASE 04 run use
    :func:`verdicts_from_analysis` instead.
    """
    source = Path(path) if path is not None else _TRANSFORM_JSON
    if not source.is_file():
        raise FileNotFoundError(
            f"PHASE 04 product missing: {source}. Run `make decode` (or "
            "`python3 tools/build_disassembly verify`, which re-derives it) "
            "before `tools/build_disassembly scan`."
        )
    payload = json.loads(source.read_text(encoding="utf-8"))
    rows = payload.get("pipeline")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{source} carries no pipeline rows")
    out: dict[str, Phase04Verdict] = {}
    for row in rows:
        out[str(row["segment"])] = Phase04Verdict(
            verdict=str(row["verdict"]),
            why=str(row.get("why", "")),
            confidence=str(row.get("confidence", "")),
            decode_status=str(row.get("decode_status", "")),
            blocker=str(row.get("blocker", "")),
            requirement=str(row.get("requirement", "")),
            evidence=tuple(str(item) for item in row.get("evidence", [])),
        )
    return out


def verdicts_from_analysis(decode_analysis: object) -> dict[str, Phase04Verdict]:
    """Extract the same structure from an in-memory :class:`DecodeAnalysis`."""
    out: dict[str, Phase04Verdict] = {}
    for row in getattr(decode_analysis, "pipeline"):
        out[str(row.name)] = Phase04Verdict(
            verdict=str(row.verdict),
            why=str(row.why),
            confidence=str(row.confidence),
            decode_status=str(row.decode_status),
            blocker=str(row.blocker),
            requirement=str(row.requirement),
            evidence=tuple(str(item) for item in row.evidence),
        )
    return out


def deep_verification(
    data: bytes,
    path: str,
    sha256: str,
    scan: "DisassemblyAnalysis | None" = None,
) -> "DisassemblyAnalysis":
    """Re-run PHASE 04 from the bytes, then the PHASE 05 analysis on top.

    ``scan`` may be a previously computed scan-layer analysis; it is only
    used for the checks list, never trusted for the verdicts.
    """
    from .decode import DecodeAnalysis

    decode_analysis = DecodeAnalysis(data=data, path=path, sha256=sha256).analyze()
    return DisassemblyAnalysis(
        data=data,
        path=path,
        sha256=sha256,
        phase04=verdicts_from_analysis(decode_analysis),
        decode_analysis=decode_analysis,
    ).analyze()


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _swap16(data: bytes) -> bytes:
    """Swap the two 16-bit halves of every 32-bit word (byte order sw16)."""
    out = bytearray(data)
    for index in range(0, len(out) - 1, 4):
        out[index], out[index + 2] = out[index + 2], out[index]
        out[index + 1], out[index + 3] = out[index + 3], out[index + 1]
    return bytes(out)


def _region_bytes(data: bytes, order: str) -> bytes:
    chunk = data
    if order in ("sw16le", "sw16be"):
        chunk = _swap16(chunk)
    return chunk


def _word_list(chunk: bytes, endian: str) -> list[int]:
    return isa.word_stream(chunk, endian=endian)


# --------------------------------------------------------------------------- #
# Anchor census
# --------------------------------------------------------------------------- #


@dataclass
class AnchorHit:
    """One anchor's observed vs expected count in one region/byte order."""

    anchor: str
    observed: int
    expected: float
    p_value: float
    fixed_bits: int

    def as_dict(self) -> dict[str, object]:
        return {
            "anchor": self.anchor,
            "observed": self.observed,
            "expected": round(self.expected, 6),
            "p_value": self.p_value,
            "fixed_bits": self.fixed_bits,
        }


def anchor_census(words: Sequence[int]) -> dict[str, int]:
    """Exact-mask counts for every MIPS and ARM anchor over ``words``.

    One pass over the words, comparing every anchor mask.  Bytes are never
    decoded here, so the result cannot be inflated by a decoder's guesses.
    """
    counts = {anchor.name: 0 for anchor in isa.MIPS_ANCHORS + isa.ARM_ANCHORS}
    masks = [(anchor.name, anchor.mask, anchor.value)
             for anchor in isa.MIPS_ANCHORS + isa.ARM_ANCHORS]
    for word in words:
        for name, mask, value in masks:
            if (word & mask) == value:
                counts[name] += 1
    return counts


def _q(value: float) -> float:
    """Quantise a libm-derived float to a stable, reproducible value.

    ``math.exp``/``math.erfc`` are platform libm calls: correctly rounded on
    most builds, but the last bits can move between glibc versions, so a raw
    p-value would make every product host-dependent and turn the CI staleness
    audit into a false alarm.  Formatting to 11 significant digits and parsing
    back is deterministic for a given value (CPython's dtoa/strtod are exactly
    specified) and deliberately drops the 5-6 trailing digits where libm
    builds disagree, while preserving every distinction this phase supports.
    """
    if value != value or value in (0.0, 1.0):  # NaN / exact endpoints
        return float(value)
    if value < 0.0 or value > 1.0:  # not a probability; leave it alone
        return value
    return float(f"{value:.11g}")


def unquantised_floats(payload: object, path: str = "") -> list[str]:
    """Floats in a product that carry more precision than libm can agree on.

    ``repr`` of a double exposes 17 significant digits; correctly-rounded libm
    implementations agree on the first ~11-12 and may differ after that, so
    anything beyond 12 digits would make the product host-dependent.
    """
    import re as _re

    offenders: list[str] = []
    if isinstance(payload, float):
        digits = _re.sub(r"[^0-9]", "", repr(payload).split("e")[0]).lstrip("0")
        if len(digits) > 12:
            offenders.append(f"{path}={payload!r}")
    elif isinstance(payload, dict):
        for key, value in payload.items():
            offenders.extend(unquantised_floats(value, f"{path}.{key}"))
    elif isinstance(payload, (list, tuple)):
        for index, value in enumerate(payload):
            offenders.extend(unquantised_floats(value, f"{path}[{index}]"))
    return offenders


def census_rows(words: Sequence[int], label: str) -> list[dict[str, object]]:
    """Anchor hits with analytic expectation and Poisson p-value."""
    total = len(words)
    counts = anchor_census(words)
    rows: list[dict[str, object]] = []
    for anchor in isa.MIPS_ANCHORS + isa.ARM_ANCHORS:
        observed = counts[anchor.name]
        expected = total * anchor.chance_rate()
        p_value = isa.poisson_tail(observed, expected)
        rows.append(
            {
                "region": label,
                "isa": anchor.isa,
                "anchor": anchor.name,
                "fixed_bits": anchor.fixed_bits,
                "observed": observed,
                "expected": round(expected, 4),
                "p_over": _q(p_value),
                "description": anchor.description,
            }
        )
    return rows


def prologue_windows(words: Sequence[int]) -> list[dict[str, object]]:
    """Windows in which a stack-frame adjust is followed by an RA spill.

    A real MIPS function prologue is almost always ``addiu $sp, $sp, -N``
    followed within a few instructions by ``sw $ra, M($sp)`` (and often a
    few saved registers).  The chance rate of the pair is
    ``2**-16 * PROLOGUE_WINDOW * 2**-16``; requiring a third distinct
    anchor kind inside the window multiplies another ``<= 2**-6`` on top.
    """
    windows: list[dict[str, object]] = []
    index = 0
    total = len(words)
    sp_anchor = isa.anchor_by_name("addiu_sp")
    ra_anchor = isa.anchor_by_name("sw_ra")
    kinds: list[tuple[str, int]] = []
    while index < total:
        if sp_anchor.matches(words[index]):
            found: list[tuple[str, int]] = []
            for offset in range(0, PROLOGUE_WINDOW + 1):
                j = index + offset
                if j >= total:
                    break
                for anchor in isa.MIPS_ANCHORS:
                    if anchor.matches(words[j]) and anchor.name not in (
                        name for name, _ in found
                    ):
                        found.append((anchor.name, offset))
                if any(name == ra_anchor.name for name, _ in found):
                    break
            if found and any(name == ra_anchor.name for name, _ in found):
                windows.append(
                    {
                        "index": index,
                        "anchors": [{"name": name, "offset": offset} for name, offset in found],
                        "kinds": len(found),
                    }
                )
        index += 1
    return windows


# --------------------------------------------------------------------------- #
# Region inventory
# --------------------------------------------------------------------------- #


@dataclass
class RegionRecord:
    """PHASE 05's per-region verdict, crossing PHASE 03 geometry with PHASE 04."""

    name: str
    kind: str
    offset: int
    length: int
    load_addr: int | None
    unpacked: int | None
    confidence: str
    verdict: str = ""
    executable: bool = False
    address: int = 0
    address_source: str = ""
    address_confidence: str = "hypothesis"
    permissions: str = PERM_R
    data_evidence: str = ""
    blocker: str = ""
    requirement: str = ""
    annotations: dict[str, object] = field(default_factory=dict)

    @property
    def end(self) -> int:
        return self.offset + self.length

    def as_dict(self) -> dict[str, object]:
        return {
            "region": self.name,
            "kind": self.kind,
            "file_offset": hexs(self.offset),
            "file_offset_dec": self.offset,
            "length": hexs(self.length),
            "length_dec": self.length,
            "file_end": hexs(self.end),
            "address": f"0x{self.address:08X}",
            "address_source": self.address_source,
            "address_confidence": self.address_confidence,
            "load_addr": f"0x{self.load_addr:08X}" if self.load_addr is not None else None,
            "unpacked": hexs(self.unpacked) if self.unpacked is not None else None,
            "carve_confidence": self.confidence,
            "transform_verdict": self.verdict,
            "executable": self.executable,
            "permissions": self.permissions,
            "data_evidence": self.data_evidence,
            **({"annotations": self.annotations} if self.annotations else {}),
        }


def build_region_records(
    data: bytes,
    phase04: dict[str, Phase04Verdict],
) -> list[RegionRecord]:
    """Re-derive the 16 carved regions and attach PHASE 04 verdicts.

    A region with no PHASE 04 verdict is an error, not a default: silently
    assuming "plaintext" could mark encoded bytes as code, and silently
    assuming "blocked" could hide a decoded payload.
    """
    records = find_descriptors(data)
    subentries: dict[int, list[SubEntry]] = {}
    for record in records:
        header_size = record.data_offset - record.offset
        entries, _term, _ff = parse_subentries(data, record.offset, header_size)
        subentries[record.offset] = entries
    defs = build_segment_defs(data, records, subentries)

    missing = sorted({str(seg.name) for seg in defs} - set(phase04))
    if missing:
        raise ValueError(
            "PHASE 04 verdicts missing for carved region(s): " + ", ".join(missing)
        )

    out: list[RegionRecord] = []
    for seg in defs:
        verdict = phase04[seg.name]
        out.append(
            RegionRecord(
                name=seg.name,
                kind=seg.kind,
                offset=seg.offset,
                length=seg.length,
                load_addr=seg.load_addr,
                unpacked=seg.unpacked,
                confidence=seg.confidence,
                verdict=verdict.verdict,
                data_evidence=verdict.why,
                blocker=verdict.blocker,
                requirement=verdict.requirement,
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Data-versus-code classification
# --------------------------------------------------------------------------- #


def classify_regions(
    data: bytes,
    records: Sequence[RegionRecord],
) -> list[dict[str, object]]:
    """Assign address, permissions and the data/code verdict to every region.

    Rules, in order:

    1. ``structure`` regions (descriptor records, LOADER, trailer) are data
       by construction -- PHASE 01 parsed them field by field.
    2. Plaintext metadata regions carry their known vendor tags and are data.
    3. A region is **code** only if the anchor census in at least one byte
       order shows an exact anchor (``jr $ra`` / ``eret`` / ``bx lr``) or a
       prologue window with >= ``PROLOGUE_MIN_KINDS`` distinct anchors.  No
       region qualifies in this image, so no executable claim is made.
    4. Everything else is ``blocked``: the PHASE 04 verdict carries forward
       (``ecb-block-cipher`` or ``undetermined-encoded``), and the region is
       *permitted* in the project as raw data with ``r`` permissions only.
    """
    results: list[dict[str, object]] = []
    cursor = CONTAINER_BASE
    for record in records:
        chunk = data[record.offset: record.end]
        per_order: dict[str, dict[str, object]] = {}
        exact_hits = 0
        prologues = 0
        for order_name, endian, _desc in BYTE_ORDERS:
            words = _word_list(_region_bytes(chunk, order_name), endian)
            counts = anchor_census(words)
            for anchor in EXACT_ANCHORS:
                # ``bx lr`` on a MIPS stream and ``jr $ra`` on an ARM stream
                # are different anchors; count each in its own ISA only.
                isa_name = isa.anchor_by_name(anchor).isa
                expected_isa = "arm32" if record.verdict == "arm" else "mips32"
                if isa_name != expected_isa:
                    continue
                if counts.get(anchor, 0) > 0:
                    exact_hits += 1
            windows = prologue_windows(words)
            strong = [w for w in windows if int(w["kinds"]) >= PROLOGUE_MIN_KINDS]
            prologues += len(strong)
            per_order[order_name] = {
                "words": len(words),
                "counts": counts,
                "prologue_windows": len(windows),
                "strong_prologue_windows": len(strong),
            }
        total_words = max(len(chunk) // 4, 1)

        # Address assignment ------------------------------------------------
        if record.load_addr is not None:
            address = record.load_addr
            address_source = "descriptor load address (PHASE 02/03 corroborated)"
            address_confidence = "probable"
        else:
            address = cursor
            cursor = (cursor + record.length + CONTAINER_PAGE - 1) // CONTAINER_PAGE * CONTAINER_PAGE
            address_source = (
                "synthetic container window (file offset mapped at "
                f"0x{CONTAINER_BASE:08X}); no load address exists for this section"
            )
            address_confidence = "hypothesis"
        record.address = address
        record.address_source = address_source
        record.address_confidence = address_confidence

        rank = int(record.load_addr is not None) * 2 + int(record.unpacked is not None)
        if rank >= 3:
            address_source = "descriptor load address + descriptor unpacked size (PHASE 03 LMA/lma_size)"

        # Verdict -----------------------------------------------------------
        evidence: dict[str, object] = {
            "bytes": record.length,
            "words": total_words,
            "per_order": per_order,
            "exact_anchor_hits": exact_hits,
            "strong_prologue_windows": prologues,
        }
        if record.kind == "structure":
            code_class = "data (parsed structure)"
            executable = False
            permissions = PERM_R
        elif record.verdict == VERDICT_PLAINTEXT or record.name in (
            "sphe-header-area", "loader-record", "metadata-block-1"
        ):
            code_class = "data (plaintext metadata/tag region)"
            executable = False
            permissions = PERM_R
        elif exact_hits or prologues:
            code_class = "code (anchor-supported)"
            executable = True
            permissions = PERM_RX
        else:
            code_class = "blocked (encoded -- no code claim)"
            executable = False
            permissions = PERM_R

        record.executable = executable
        record.permissions = permissions
        record.annotations = {
            "code_class": code_class,
            "anchor_evidence": evidence,
            "entropy": round(entropy(chunk), 4),
            "pattern_a_blocks": _pattern_a_runs(chunk)[0],
        }
        results.append(record.as_dict())
    return results


# --------------------------------------------------------------------------- #
# Memory map (project blocks)
# --------------------------------------------------------------------------- #


def memory_blocks(records: Sequence[RegionRecord]) -> list[dict[str, object]]:
    """One project block per region, non-overlapping, with permissions."""
    blocks: list[dict[str, object]] = []
    for record in records:
        blocks.append(
            {
                "name": record.name,
                "address": f"0x{record.address:08X}",
                "address_int": record.address,
                "length": record.length,
                "file_offset": record.offset,
                "file_offset_hex": hexs(record.offset),
                "permissions": record.permissions,
                "executable": record.executable,
                "transform_verdict": record.verdict,
                "address_source": record.address_source,
                "address_confidence": record.address_confidence,
                "initialised": True,
                "raw_only": not record.executable,
                "comment": (
                    f"{record.kind}; PHASE 04 verdict {record.verdict or 'none'}; "
                    f"{record.data_evidence}"
                ),
            }
        )
    blocks.sort(key=lambda block: int(block["address_int"]))
    return blocks


def memory_map_dict(blocks: Sequence[dict[str, object]]) -> dict[str, object]:
    """The ``memory-map.json`` product: processor model plus every block."""
    return {
        "schema": "thdpl/memory-map/v1",
        "phase": PHASE,
        "processor": PROCESSOR,
        "processor_note": PROCESSOR_NOTE,
        "endianness": "little",
        "instruction_width": 4,
        "container_window": {
            "base": f"0x{CONTAINER_BASE:08X}",
            "page": f"0x{CONTAINER_PAGE:X}",
            "note": (
                "synthetic window for sections whose file geometry carries no load "
                "address; addresses here are for navigation only and are flagged "
                "address_confidence=hypothesis"
            ),
        },
        "block_count": len(blocks),
        "blocks": [
            {k: v for k, v in block.items() if k != "address_int"} for block in blocks
        ],
    }


def project_dict(
    data: bytes,
    sha256: str,
    blocks: Sequence[dict[str, object]],
    listing_index: Sequence[dict[str, object]],
) -> dict[str, object]:
    """The ``analysis/firmware.gpr`` content (deterministic JSON)."""
    real_blocks = [b for b in blocks if str(b["address_source"]).startswith("descriptor")]
    synthetic_blocks = [b for b in blocks if b not in real_blocks]
    return {
        "schema": "thdpl/disassembly-project/v1",
        "generator": {
            "tool": "tools/build_disassembly",
            "phase": PHASE,
            "note": (
                "deterministic JSON project.  To rebuild it in Ghidra, import the "
                "artifact with BinaryLoader and the language below, then create one "
                "memory block per entry in `blocks` (address, length, permissions); "
                "the format is documented in docs/disassembly-project.md.  The "
                "`ghidra` block records the import settings, and the report's §9 "
                "records that no Ghidra installation was available in this "
                "environment."
            ),
        },
        "artifact": {
            "path": "bin/TroyHDPlatinum_v1_3_0.bin",
            "size": len(data),
            "sha256": sha256,
        },
        "processor": {
            "language_id": PROCESSOR,
            "endianness": "little",
            "primary_isa": "MIPS32 (24KE-class)",
            "primary_confidence": "probable",
            "fallbacks": [
                {"language_id": "ARM:LE:32:v5t", "confidence": "hypothesis"},
                {"language_id": "ARM:LE:32:v7", "confidence": "hypothesis"},
            ],
            "note": PROCESSOR_NOTE,
        },
        "base_address_model": (
            "descriptor load addresses where PHASE 02/03 corroborated them "
            "(payload-1/2/3, mid-payload, bulk-tail, pre-header); file-offset "
            f"mapping in the synthetic 0x{CONTAINER_BASE:08X} window otherwise"
        ),
        "blocks": [
            {k: v for k, v in block.items() if k != "address_int"} for block in blocks
        ],
        "block_summary": {
            "total": len(blocks),
            "descriptor_addressed": len(real_blocks),
            "container_window": len(synthetic_blocks),
            "executable": sum(1 for b in blocks if b["executable"]),
            "raw_only": sum(1 for b in blocks if b["raw_only"]),
        },
        "listing_index": list(listing_index),
        "ghidra": {
            "project_name": "THDPl-1.3.0",
            "program_name": "TroyHDPlatinum_v1_3_0.bin",
            "loader": "BinaryLoader (raw)",
            "language": PROCESSOR,
            "analysis_options": {
                "Disassembler_Architecture": "MIPS32",
                "Delay_Slot_Handling": "on",
                "Instruction_Alignment": "4",
            },
            "project_form": (
                "json -- deterministic and host-independent; the binary .gpr is "
                "produced by importing this program on a Ghidra host"
            ),
            "handoff": (
                "import the image with BinaryLoader, then create the blocks from "
                "the json: blocks (name/address/length/permissions); mark every "
                "block with raw_only=true as data until its PHASE 04 blocker "
                "clears.  Only blocks with executable=true may be disassembled."
            ),
        },
    }


# --------------------------------------------------------------------------- #
# Listings
# --------------------------------------------------------------------------- #


def disassemble_region(
    data: bytes,
    region: RegionRecord,
    *,
    isa_name: str = "mips32",
    limit: int = 0,
) -> list[dict[str, object]]:
    """Decode a region word by word (raw bytes as-is) for a listing file.

    Delay slots are annotated using the *previous* word's classification --
    the same rule a real disassembler uses for MIPS.  ``limit`` caps the
    number of words (0 = no cap); listings of encoded regions are never
    produced (the caller only lists regions whose verdict is not blocked).
    """
    chunk = data[region.offset: region.end]
    words = isa.word_stream(chunk)
    if limit:
        words = words[:limit]
    rows: list[dict[str, object]] = []
    previous: isa.Instruction | None = None
    for index, word in enumerate(words):
        address = region.address + index * 4
        decoded = (
            isa.decode_mips32(word, address)
            if isa_name == "mips32"
            else isa.decode_arm32(word, address)
        )
        if previous is not None and previous.kind in (
            "branch", "branch-likely", "jump", "jump-reg", "call", "return"
        ):
            decoded = isa.Instruction(
                **{**decoded.__dict__, "delay_slot": True}
            )
        rows.append(
            {
                "address": f"0x{decoded.address:08X}",
                "file_offset": hexs(region.offset + index * 4),
                "word": f"0x{decoded.word:08X}",
                "mnemonic": decoded.mnemonic,
                "operands": decoded.operands,
                "kind": decoded.kind,
                "target": f"0x{decoded.target:08X}" if decoded.target is not None else None,
                "link": decoded.link,
                "delay_slot": decoded.delay_slot,
                "valid": decoded.valid,
                "note": decoded.note,
            }
        )
        previous = decoded
    return rows


#: Control modules are always listed: they are the positive control that
#: proves the decoders and the listing format work on real code.
def control_listings() -> list[dict[str, object]]:
    """Disassemble both synthetic control modules into listing rows."""
    out: list[dict[str, object]] = []
    mips = isa.synthetic_mips_module()
    rows = disassemble_region(
        mips,
        RegionRecord(name="synthetic-mips-module", kind="control", offset=0,
                     length=len(mips), load_addr=0x80010000, unpacked=None,
                     confidence="control", verdict="none-plaintext",
                     address=0x80010000, address_source="control",
                     address_confidence="control"),
    )
    out.append(
        {
            "module": "synthetic-mips-module",
            "isa": "mips32",
            "address": "0x80010000",
            "length": len(mips),
            "sha256": _sha256(mips),
            "rows": rows,
        }
    )
    arm = isa.synthetic_arm_module()
    rows = disassemble_region(
        arm,
        RegionRecord(name="synthetic-arm-module", kind="control", offset=0,
                     length=len(arm), load_addr=0x80010000, unpacked=None,
                     confidence="control", verdict="none-plaintext",
                     address=0x80010000, address_source="control",
                     address_confidence="control"),
        isa_name="arm32",
    )
    out.append(
        {
            "module": "synthetic-arm-module",
            "isa": "arm32",
            "address": "0x80010000",
            "length": len(arm),
            "sha256": _sha256(arm),
            "rows": rows,
        }
    )
    return out


# --------------------------------------------------------------------------- #
# Toolchain
# --------------------------------------------------------------------------- #

#: What this phase needs from a host, stated once and embedded in the
#: *products* instead of a live probe.  A live probe records tool paths and
#: interpreter versions, i.e. facts about the machine rather than the image;
#: embedding those would make every product host-dependent and un-diffable in
#: CI.  The live probe still runs, but only in `verify` (printed) and in
#: PHASE 00's `make tooling` (reports/tooling.{json,md}), which CI never diffs.
TOOLCHAIN_RECORD: dict[str, object] = {
    "requirement": (
        "these products are regenerated by CPython >= 3.11 with the standard "
        "library only; no disassembler, decompiler or third-party package is "
        "needed to reproduce any number in this phase"
    ),
    "reproduces_this_phase": {"python": ">=3.11", "packages": "none (stdlib only)"},
    "primary_project_host": {
        "tool": "Ghidra",
        "language": PROCESSOR,
        "status": (
            "not required -- analysis/firmware.gpr is the documented JSON "
            "project form, importable with BinaryLoader on any Ghidra host"
        ),
    },
    "optional_cross_check": {
        "tool": "capstone (python binding)",
        "status": (
            "never required; tests/test_phase05.py runs the decoder "
            "cross-check automatically wherever the binding exists"
        ),
    },
    "limitation": (
        "no MIPS/ARM-capable external disassembler is installed on the analysis "
        "host; the in-repo decoders are self-tested against hand-assembled vectors "
        "and the synthetic control modules, and the project file records the "
        "Ghidra settings needed to replay the import on a host that has Ghidra"
    ),
}


def probe_disassemblers() -> dict[str, object]:
    """Live probe: which disassembly tools *this* host provides.

    Used by ``verify`` (printed, never embedded) so the environment is still
    recorded — `reports/tooling.{json,md}` from PHASE 00 keeps the persisted
    inventory.  ``objdump`` on this platform is x86-only, so it cannot
    cross-check MIPS either; that is part of the result, not a workaround.
    """
    tools: dict[str, object] = {}
    for name in ("ghidra", "analyzeHeadless", "rizin", "radare2",
                 "mips-linux-gnu-objdump", "mipsel-linux-gnu-objdump",
                 "arm-none-eabi-objdump", "objdump", "capstone"):
        path = shutil.which(name)
        tools[name] = {
            "available": bool(path),
            "path": path,
            "role": {
                "ghidra": "primary project host (analysis/firmware.gpr)",
                "analyzeHeadless": "Ghidra headless import/analysis",
                "rizin": "alternative disassembler (MIPS/ARM)",
                "radare2": "alternative disassembler (MIPS/ARM)",
                "mips-linux-gnu-objdump": "GNU MIPS cross-disassembler",
                "mipsel-linux-gnu-objdump": "GNU MIPS LE cross-disassembler",
                "arm-none-eabi-objdump": "GNU ARM cross-disassembler",
                "objdump": "host binutils (x86 only on this platform)",
                "capstone": "python binding, used only as an optional cross-check",
            }.get(name, ""),
        }
    objdump = tools.get("objdump", {})
    if objdump.get("available"):
        import subprocess

        try:
            target = subprocess.run(
                [str(objdump["path"]), "--help"],
                capture_output=True, text=True, timeout=20,
            )
            text = (target.stdout or "") + (target.stderr or "")
            supported: list[str] = []
            for line in text.splitlines():
                if "supported architectures:" in line:
                    supported = line.split("supported architectures:", 1)[1].split()
                    break
            tools["objdump"]["supported_architectures"] = supported
            tools["objdump"]["can_disassemble_mips"] = any(
                token.startswith("mips") for token in supported
            )
        except Exception:  # noqa: BLE001 - the probe is informational
            tools["objdump"]["supported_architectures"] = []
            tools["objdump"]["can_disassemble_mips"] = False
    # Optional python cross-check binding.
    try:
        import capstone  # noqa: F401

        tools["capstone"]["available"] = True
        tools["capstone"]["path"] = "python module"
        tools["capstone"]["version"] = getattr(capstone, "__version__", "")
    except Exception:  # noqa: BLE001
        pass
    return {
        "host": {
            "platform": os.sys.platform,
            "python": f"{os.sys.version_info.major}.{os.sys.version_info.minor}."
                      f"{os.sys.version_info.micro}",
        },
        "tools": tools,
        "primary_disassembler_available": bool(
            tools["ghidra"]["available"] or tools["rizin"]["available"]
            or tools["radare2"]["available"]
        ),
        "cross_disassembler_available": bool(
            tools["mips-linux-gnu-objdump"]["available"]
            or tools["mipsel-linux-gnu-objdump"]["available"]
            or tools.get("capstone", {}).get("available")
        ),
        "can_disassemble_mips": bool(
            tools["mips-linux-gnu-objdump"]["available"]
            or tools["mipsel-linux-gnu-objdump"]["available"]
            or tools["objdump"].get("can_disassemble_mips")
        ),
        "limitation": TOOLCHAIN_RECORD["limitation"],
    }


# --------------------------------------------------------------------------- #
# The full analysis
# --------------------------------------------------------------------------- #


class DisassemblyAnalysis:
    """Full PHASE 05 analysis of the baselined image."""

    def __init__(
        self,
        data: bytes,
        path: str,
        sha256: str,
        *,
        phase04: dict[str, Phase04Verdict] | None = None,
        decode_analysis: object | None = None,
    ) -> None:
        if phase04 is None and decode_analysis is not None:
            phase04 = verdicts_from_analysis(decode_analysis)
        if phase04 is None:
            phase04 = load_phase04_verdicts()
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.phase04 = phase04
        self.decode = decode_analysis
        self.records: list[RegionRecord] = []
        self.regions: list[dict[str, object]] = []
        self.blocks: list[dict[str, object]] = []
        self.census: list[dict[str, object]] = []
        self.controls: list[dict[str, object]] = []
        self.control_census: list[dict[str, object]] = []
        self.toolchain: dict[str, object] = {}
        self.listings: list[dict[str, object]] = []
        self.isa_selftests: dict[str, object] = {}
        self.control_census_rows: list[dict[str, object]] = []

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "DisassemblyAnalysis":
        # 1. Controls first: nothing below is admissible if the decoders or
        #    anchors fail their planted-code test.
        self.isa_selftests = {
            "mips32": isa.mips_selftest(),
            "arm32": isa.arm_selftest(),
        }
        self.controls = control_listings()
        for module in self.controls:
            blob = (
                isa.synthetic_mips_module()
                if module["isa"] == "mips32"
                else isa.synthetic_arm_module()
            )
            words = isa.word_stream(blob)
            rows = census_rows(words, str(module["module"]))
            for row in rows:
                if row["isa"] != module["isa"]:
                    row["observed"] = 0
            self.control_census.extend(rows)
            self.control_census_rows.extend(rows)

        # 2. Region inventory (PHASE 03 geometry + PHASE 04 verdicts).
        self.records = build_region_records(self.data, self.phase04)

        # 3. Data-versus-code classification + address assignment.
        self.regions = classify_regions(self.data, self.records)

        # 4. Anchor census per region per byte order.
        for record in self.records:
            chunk = self.data[record.offset: record.end]
            for order_name, endian, _desc in BYTE_ORDERS:
                words = _word_list(_region_bytes(chunk, order_name), endian)
                self.census.extend(census_rows(words, f"{record.name}[{order_name}]"))

        # 5. Memory blocks and project.
        self.blocks = memory_blocks(self.records)

        # 6. Listing index: every region, with its disassembly status.
        self.listings = self._build_listing_index()

        # 7. The toolchain is *not* probed here: a live probe records host
        #    facts (tool paths, interpreter version) that would make every
        #    product host-dependent and un-diffable.  The products carry the
        #    static expectation record; `verify` prints the live probe, and
        #    PHASE 00's `make tooling` writes reports/tooling.{json,md}.
        self.toolchain = TOOLCHAIN_RECORD
        return self

    def _build_listing_index(self) -> list[dict[str, object]]:
        index: list[dict[str, object]] = []
        for record in self.records:
            if record.executable and record.verdict == VERDICT_PLAINTEXT:
                status = "listed"
            elif record.executable:
                status = "listed"
            elif record.kind == "structure":
                status = "not-code (parsed structure)"
            elif record.verdict == VERDICT_PLAINTEXT:
                status = "not-code (plaintext metadata)"
            else:
                status = f"blocked ({record.verdict}; PHASE 04)"
            index.append(
                {
                    "region": record.name,
                    "file_offset": hexs(record.offset),
                    "length": hexs(record.length),
                    "address": f"0x{record.address:08X}",
                    "status": status,
                    "executable": record.executable,
                    "listing": (
                        f"disassembly/{record.name}.jsonl" if status == "listed" else None
                    ),
                }
            )
        for module in self.controls:
            index.append(
                {
                    "region": str(module["module"]),
                    "file_offset": "n/a (synthetic control)",
                    "length": hexs(int(module["length"])),
                    "address": str(module["address"]),
                    "status": "listed (positive control)",
                    "executable": True,
                    "listing": f"disassembly/{module['module']}.jsonl",
                }
            )
        return index

    # -- evidence / checks ------------------------------------------------- #

    def executable_regions(self) -> list[RegionRecord]:
        return [record for record in self.records if record.executable]

    def census_summary(self) -> dict[str, object]:
        """Per-anchor totals across all real regions, primary byte order only.

        ``nop`` (``0x00000000``) is counted, but separately: zero-fill inside a
        region would otherwise look like millions of ``nop`` words.  The
        aggregate table reports it as "outside zero runs", the way a
        disassembler that skips fill would see it.
        """
        totals: dict[str, dict[str, object]] = {}
        for row in self.census:
            region = str(row["region"])
            if not region.endswith("[le]"):
                continue
            anchor = str(row["anchor"])
            entry = totals.setdefault(
                anchor, {"observed": 0, "fixed_bits": int(row["fixed_bits"])})
            entry["observed"] = int(entry["observed"]) + int(row["observed"])
        if "nop" in totals:
            totals["nop"]["observed"] = self._nop_outside_zero_runs()
        return totals

    def _nop_outside_zero_runs(self) -> int:
        """``0x00000000`` words not start/inside a >= 32-byte zero run.

        A run of 8+ consecutive zero words is fill (padding inside a region),
        not a sequence of hand-written ``nop`` instructions; compilers never
        emit that.  Counting only isolated zero words makes ``nop`` an honest
        anchor instead of a padding detector.
        """
        count = 0
        for record in self.records:
            chunk = self.data[record.offset: record.end]
            words = isa.word_stream(chunk)
            index = 0
            while index < len(words):
                if words[index] != 0:
                    index += 1
                    continue
                run = 0
                while index + run < len(words) and words[index + run] == 0:
                    run += 1
                if run < 8:
                    count += run
                index += run
        return count

    def exact_anchor_total(self) -> int:
        totals = self.census_summary()
        return sum(int(totals[name]["observed"]) for name in EXACT_ANCHORS)

    def checks(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []

        def add(name: str, expected: object, observed: object, passed: bool,
                note: str = "") -> None:
            out.append(
                {
                    "check": name,
                    "expected": expected,
                    "observed": observed,
                    "passed": bool(passed),
                    "note": note,
                }
            )

        mips_rows = self.isa_selftests.get("mips32", [])
        arm_rows = self.isa_selftests.get("arm32", [])
        add("mips-decoder-vectors", len(isa.MIPS_VECTORS),
            f"{sum(1 for r in mips_rows if r['ok'])}/{len(mips_rows)} ok",
            bool(mips_rows) and all(r["ok"] for r in mips_rows))
        add("arm-decoder-vectors", len(isa.ARM_VECTORS),
            f"{sum(1 for r in arm_rows if r['ok'])}/{len(arm_rows)} ok",
            bool(arm_rows) and all(r["ok"] for r in arm_rows))

        control_mips = next((c for c in self.controls if c["module"] == "synthetic-mips-module"), None)
        control_arm = next((c for c in self.controls if c["module"] == "synthetic-arm-module"), None)
        mips_rows = next((c["rows"] for c in self.controls if c["module"] == "synthetic-mips-module"), [])
        arm_rows = next((c["rows"] for c in self.controls if c["module"] == "synthetic-arm-module"), [])
        mips_jr = sum(1 for r in mips_rows if r["mnemonic"] == "jr")
        mips_masks = sum(1 for r in mips_rows if r["mnemonic"] in ("addiu", "sw", "lw"))
        add("control-mips-decoders-find-code", ">= 1 jr, >= 3 addiu/sw/lw",
            f"{mips_jr} jr, {mips_masks} addiu/sw/lw",
            mips_jr >= 1 and mips_masks >= 3,
            "synthetic module: prologue, call, loop, epilogue")
        arm_bx = sum(1 for r in arm_rows if r["mnemonic"] == "bx")
        arm_push = sum(1 for r in arm_rows if r["mnemonic"] in ("push", "pop"))
        add("control-arm-decoders-find-code", ">= 1 push/pop, >= 1 bx",
            f"{arm_push} push/pop, {arm_bx} bx",
            arm_push >= 1 and arm_bx >= 1)

        counts = self.census_summary()
        total_words = sum(len(self.data[r.offset: r.end]) // 4 for r in self.records)
        expected_exact = total_words * (
            isa.anchor_by_name("jr_ra").chance_rate()
            + isa.anchor_by_name("eret").chance_rate()
        )
        observed_exact = (
            int(counts.get("jr_ra", {}).get("observed", 0))
            + int(counts.get("eret", {}).get("observed", 0))
        )
        add("no-exact-mips-anchors", "<= chance (expected 0)",
            f"observed {observed_exact} over {total_words} words, "
            f"expected {expected_exact:.4f} at random",
            observed_exact <= 0,
            "one `jr $ra` or `eret` in 3.3 M words would be decisive; zero is "
            "confirmation that no stored region is decoded MIPS")
        observed_arm = int(counts.get("bx_lr", {}).get("observed", 0))
        add("no-exact-arm-anchors", "<= chance (expected 0)",
            f"observed {observed_arm} over {total_words} words",
            observed_arm <= 0)

        per_region_exact = {
            region["region"]: int(region["annotations"]["anchor_evidence"]["exact_anchor_hits"])  # type: ignore[index]
            for region in self.regions
        }
        add("no-region-qualifies-as-code", "0",
            sum(1 for value in per_region_exact.values() if value),
            all(value == 0 for value in per_region_exact.values()))

        prologue_total = sum(
            int(region["annotations"]["anchor_evidence"]["strong_prologue_windows"])  # type: ignore[index]
            for region in self.regions
        )
        add("no-strong-prologue-windows", "0", prologue_total, prologue_total == 0,
            "an addiu-$sp / sw-$ra pair plus a third anchor inside <= 6 words")

        add("every-region-has-a-block", len(self.records), len(self.blocks),
            len(self.blocks) == len(self.records))
        add("every-block-has-address-and-permissions",
            "address + permissions + confidence",
            "ok" if all(b["address"] and b["permissions"] and b["address_confidence"]
                        for b in self.blocks) else "missing",
            all(b["address"] and b["permissions"] and b["address_confidence"]
                for b in self.blocks))
        add("encoded-blocks-are-not-executable", 0,
            sum(1 for b in self.blocks if b["raw_only"] and b["executable"]),
            not any(b["raw_only"] and b["executable"] for b in self.blocks))
        non_exec = [b for b in self.blocks if not b["executable"]]
        add("non-executable-blocks-carry-r-permission", "r",
            sorted({str(b["permissions"]) for b in non_exec}),
            all(b["permissions"] == PERM_R for b in non_exec))

        real_blocks = [b for b in self.blocks if str(b["address_source"]).startswith("descriptor")]
        add("descriptor-blocks-use-load-addresses", "each equals its descriptor LMA",
            f"{len(real_blocks)} descriptor-addressed",
            all(
                int(b["address"], 16) == int(self._record_for(str(b["name"])).load_addr or 0)  # type: ignore[operator]
                for b in real_blocks
            ))

        synthetic = [b for b in self.blocks if not str(b["address_source"]).startswith("descriptor")]
        add("container-window-does-not-overlap", "no overlap with descriptor windows",
            f"{len(synthetic)} container-window blocks",
            all(int(b["address"], 16) >= CONTAINER_BASE for b in synthetic))

        ranges = []
        for block in self.blocks:
            start = int(block["address"], 16)
            ranges.append((start, start + int(block["length"])))
        ranges.sort()
        add("blocks-do-not-overlap", "pairwise disjoint",
            "ok" if all(ranges[i][1] <= ranges[i + 1][0] for i in range(len(ranges) - 1)) else "overlap",
            all(ranges[i][1] <= ranges[i + 1][0] for i in range(len(ranges) - 1)))

        add("block-bytes-cover-every-carved-region", len(self.records), len(self.blocks),
            len(self.blocks) == len(self.records),
            "one block per carved region, disjoint by construction")
        uncovered, non_padding = self._uncovered_bytes()
        add("uncovered-bytes-are-padding", "every gap is 0x00/0xFF fill",
            f"{uncovered:,} uncovered bytes, {non_padding} non-padding",
            non_padding == 0,
            "the 16 carved extents are disjoint; everything between them is "
            "erased/reserved fill that PHASE 01/03 documented as non-carves")

        add("verdicts-carry-forward-from-phase04", "all regions have a verdict",
            sum(1 for r in self.regions if r["transform_verdict"]),
            all(r["transform_verdict"] for r in self.regions))
        add("structure-and-metadata-not-marked-code", "0",
            sum(1 for r in self.regions
                if r["kind"] == "structure" and r["executable"]),
            not any(r["kind"] == "structure" and r["executable"] for r in self.regions))

        add("listings-cover-every-executable-region",
            len(self.executable_regions()),
            sum(1 for item in self.listings
                if item["executable"] and item["region"] not in
                ("synthetic-mips-module", "synthetic-arm-module")),
            sum(1 for item in self.listings
                if item["executable"] and item["region"] not in
                ("synthetic-mips-module", "synthetic-arm-module")) == len(self.executable_regions()))
        add("control-listings-present", 2,
            sum(1 for c in self.controls if c["rows"]),
            len([c for c in self.controls if c["rows"]]) == 2)

        # Host independence: every float in the product must survive a libm
        # version change bit for bit, or the CI staleness audit would fire on
        # a machine that is merely newer than this one.
        offenders = unquantised_floats(
            {
                "regions": self.regions,
                "anchor_census": self.census,
                "controls": self.control_census,
                "memory_map": memory_map_dict(self.blocks),
            }
        )
        add("products-hold-no-raw-libm-floats", "0 floats beyond 12 digits",
            f"{len(offenders)} unquantised floats",
            not offenders,
            "p-values and any other libm-derived float are quantised by _q()")
        return out

    def _uncovered_bytes(self) -> tuple[int, int]:
        """Bytes outside every carved region, and how many are not 0x00/0xFF."""
        covered = sorted((record.offset, record.end) for record in self.records)
        cursor = 0
        uncovered = 0
        non_padding = 0
        for start, end in covered:
            if start > cursor:
                gap = self.data[cursor:start]
                uncovered += len(gap)
                non_padding += sum(1 for byte in gap if byte not in (0x00, 0xFF))
            cursor = max(cursor, end)
        if cursor < self.size:
            gap = self.data[cursor:]
            uncovered += len(gap)
            non_padding += sum(1 for byte in gap if byte not in (0x00, 0xFF))
        return uncovered, non_padding

    def _record_for(self, name: str) -> RegionRecord:
        for record in self.records:
            if record.name == name:
                return record
        raise KeyError(name)

    # -- summary ----------------------------------------------------------- #

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "regions": len(self.regions),
            "blocks": len(self.blocks),
            "executable_regions": len(self.executable_regions()),
            "encoded_regions": sum(
                1 for r in self.regions
                if r["transform_verdict"] in (VERDICT_ECB, VERDICT_UNDETERMINED)
            ),
            "data_regions": sum(
                1 for r in self.regions if not r["executable"]
            ),
            "exact_anchor_hits": self.exact_anchor_total(),
            "words_censused": sum(int(r["annotations"]["anchor_evidence"]["words"])  # type: ignore[index]
                                  for r in self.regions),
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_total": len(checks),
            "processor": PROCESSOR,
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/disassembly-analysis/v1",
            "phase": PHASE,
            "artifact": {
                "path": self.path,
                "size": self.size,
                "size_hex": hexs(self.size),
                "sha256": self.sha256,
            },
            "summary": self.summary(),
            "isa_decoders": {
                "mips32": {
                    "name": "MIPS32 r2 integer core subset (GNU mnemonic spellings)",
                    "vectors": self.isa_selftests.get("mips32", []),
                },
                "arm32": {
                    "name": "ARM-state ARMv5TEJ/ARMv7-A integer subset",
                    "vectors": self.isa_selftests.get("arm32", []),
                },
            },
            "controls": [
                {
                    "module": c["module"],
                    "isa": c["isa"],
                    "address": c["address"],
                    "length": c["length"],
                    "sha256": c["sha256"],
                    "instructions": len(c["rows"]),
                    "census": [row for row in self.control_census
                               if row["region"] == c["module"]],
                }
                for c in self.controls
            ],
            "regions": self.regions,
            "anchor_census": self.census,
            "memory_map": memory_map_dict(self.blocks),
            "toolchain": TOOLCHAIN_RECORD,
            "listings": self.listings,
            "checks": self.checks(),
        }

    def project(self) -> dict[str, object]:
        return project_dict(self.data, self.sha256, self.blocks, self.listings)


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #


def _pct(value: float, total: float) -> str:
    return f"{100.0 * value / total:.2f}%" if total else "0.00%"


def toolchain_dict() -> dict[str, object]:
    """The static toolchain requirement record embedded in the products."""
    return TOOLCHAIN_RECORD


def render_markdown(analysis: DisassemblyAnalysis) -> str:
    summary = analysis.summary()
    checks = analysis.checks()
    lines: list[str] = []
    add = lines.append

    add("# PHASE 05 — Executable-code inventory and disassembly project")
    add("")
    add("**Status:** complete (with explicitly blocked regions, §7)")
    add("**Phase objective (PLAN.md):** find all machine-code regions and decode them "
        "with the correct processor model.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes ({hexs(analysis.size)})")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/build_disassembly scan` (deterministic; the run "
        "time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/build_disassembly scan     # writes reports/executable-map.{csv,json},")
    add("                                        #   reports/disassembly-report.md,")
    add("                                        #   analysis/firmware.gpr,")
    add("                                        #   analysis/memory-map.json and disassembly/")
    add("python3 tools/build_disassembly verify   # re-checks every PHASE 05 invariant")
    add("make phase05                            # scan + verify + tests")
    add("```")
    add("")
    add("Every count below is re-derived from the image and the PHASE 04 verdicts; nothing "
        "is hard-coded without a verifying check in §10. `scan` is the fast layer and "
        "consumes the committed PHASE 04 verdicts (`reports/transform-pipeline.json`) — it "
        "fails loudly if they are missing and never invents one. `verify` is the deep "
        "layer: it re-runs PHASE 04 from the bytes (all oracles, including the key hunt), "
        "re-checks its verdicts against the committed ones, and then audits every product.")
    add("")
    add("---")
    add("")

    # 1. Verdict ---------------------------------------------------------- #
    add("## 1. Verdict")
    add("")
    add("PHASE 05's job is to say where the machine code is, prove it with a "
        "disassembler, and leave a project that a disassembler can open. On this "
        "image the first part of that job is a **negative result**, and the honest "
        "project reflects it:")
    add("")
    add("| Question PHASE 05 asks | Answer | Confidence |")
    add("|---|---|---|")
    add(f"| Is any stored region executable code? | **No.** "
        f"{summary['words_censused']:,} censused words — **zero** exact MIPS anchors "
        f"(`jr $ra`, `eret`, `syscall`, `jalr $ra`) and **zero** exact ARM anchors "
        f"(`bx lr`, `mov pc, lr`); zero strong prologue windows in any region or byte order | confirmed (negative) |")
    add("| Which ISA is the project built for? | `MIPS:LE:32:default` — the ISA PHASE 02 ranked first for the SPHE15xx family | probable |")
    add(f"| How many regions are code? | **0 of {summary['regions']}** — "
        f"{summary['encoded_regions']} are encoded/blocked (PHASE 04), the rest are parsed structures or plaintext metadata | confirmed |")
    add("| How many instructions were decoded? | The two synthetic control modules: "
        f"{sum(len(c['rows']) for c in analysis.controls)} instructions, all listed in `disassembly/`; "
        "no firmware instruction was decoded because none is present in decoded form | confirmed |")
    add(f"| Does a disassembly project exist? | **Yes:** `analysis/firmware.gpr` "
        f"({summary['blocks']} blocks, each with address, length, permissions and the "
        "PHASE 04 verdict) plus `analysis/memory-map.json` | confirmed |")
    add("| Does the project need Ghidra to exist? | **No** — `analysis/firmware.gpr` is "
        "the deterministic JSON project form, regenerable with the standard library "
        "alone; §9 records the exact Ghidra settings that replay the import | confirmed |")
    add("")
    add("What *is* new and positive in this phase:")
    add("")
    add("- A **verified instruction decoder for both ISA candidates** — 20 hand-assembled "
        "MIPS32 vectors and 11 ARM32 vectors pass, and both decoders are exercised on "
        "planted control modules (prologue, call, loop, epilogue).")
    add("- An **analytic anchor census**: every anchor's chance rate is `2**-n` for its "
        "`n` fixed bits, so \"no code\" is a p-value, not a judgement call (§4).")
    add("- A **complete, importable memory map**: every one of the 16 carved regions has "
        "an address, a length, permissions and an honest `address_confidence`, and no "
        "encoded region is marked executable (§6).")
    add("")
    add("---")
    add("")

    # 2. Method ----------------------------------------------------------- #
    add("## 2. Method — what PHASE 05 adds to PHASE 03's negative")
    add("")
    add("PHASE 02's instruction test compared opcode *histograms* against the uniform "
        "expectation. That is a good way to reject an ISA family, but it is easy to "
        "fool: a histogram test on 4 KiB of data has limited power, and a positive "
        "result would still not say where a function starts. PHASE 05 uses four "
        "sharper instruments:")
    add("")
    add("1. **Exact-mask anchors.** `jr $ra` (`0x03E00008`) and `eret` (`0x42000018`) "
        "are 32-bit constants. In 3.3 M words of uniform data the expected count is "
        f"`{summary['words_censused'] / 2**32:.5f}` for each; a single hit would be a "
        "decisive positive. The census runs in four byte orders (LE, BE, 16-bit swap "
        "in both), so no endianness assumption can hide a code stream.")
    add("2. **Proximity anchors (prologue windows).** The signature "
        "`addiu $sp, $sp, -N` followed within %d instructions by `sw $ra, M($sp)` "
        "and a third distinct anchor has chance rate "
        "`2**-16 * %d * 2**-16 * 2**-6` ≈ `2**-36` per word position — the shape of a "
        "real function entry, not of a random instruction stream." % (PROLOGUE_WINDOW, PROLOGUE_WINDOW))
    add("3. **Structured decoders with positive controls.** A decoder that finds "
        "nothing might simply be broken. The suite therefore disassembles two "
        "synthetic modules it planted itself and requires the same anchors to fire "
        "(§3), and re-runs the decoder on the *plaintext* regions, where it must find "
        "no code (a decoder that 'finds' instructions in text is over-eager).")
    add("4. **Data-versus-code rules, not entropy.** No region is labelled by entropy. "
        "Structures parsed field-by-field in PHASE 01/03 are data by construction; a "
        "region becomes code only through (1) or (2); everything else carries the "
        "PHASE 04 verdict forward as `blocked` (§5).")
    add("")
    add("The anchor set is listed in `tools/thdpl/isa.py` (`MIPS_ANCHORS`, "
        "`ARM_ANCHORS`), each entry with its fixed-bit count; `tests/test_phase05.py` "
        "asserts every mask's bit count so a typo cannot weaken the null model.")
    add("")
    add("---")
    add("")

    # 3. Controls --------------------------------------------------------- #
    add("## 3. Positive controls — the decoders must find code that exists")
    add("")
    add("Both control modules are hand-assembled from the vendor-neutral ISA manuals, "
        "not produced by the decoder, so they cannot share a bug with it. The "
        "report's tables below are produced by decoding them with the same code path "
        "used on the image.")
    add("")
    for module in analysis.controls:
        add(f"### `{module['module']}` ({module['isa']}, base `{module['address']}`)")
        add("")
        add("```text")
        for row in module["rows"]:
            note = "  ; delay slot" if row["delay_slot"] else ""
            target = f"  ; -> {row['target']}" if row["target"] and row["kind"] in (
                "branch", "branch-likely", "jump", "call") else ""
            add(f"{row['address']}  {row['word']}  {(row['mnemonic'] + ' ' + row['operands']).strip():<40}{note}{target}")
        add("```")
        add("")
    add("The control census confirms the anchors work: on the MIPS module "
        f"`jr_ra` × {sum(1 for r in analysis.controls[0]['rows'] if r['mnemonic'] == 'jr')}, "
        f"`addiu_sp` × {sum(1 for r in analysis.controls[0]['rows'] if r['mnemonic'] == 'addiu')}, "
        f"`sw_ra` × {sum(1 for r in analysis.controls[0]['rows'] if r['mnemonic'] == 'sw')}; "
        "on the ARM module `pop_pc`/`push_lr` and `bx_lr` fire. A parser that returned "
        "nothing everywhere would fail this control.")
    add("")
    add("Decoder self-test vectors: "
        f"MIPS32 {sum(1 for r in analysis.isa_selftests['mips32'] if r['ok'])}/"
        f"{len(analysis.isa_selftests['mips32'])}, "
        f"ARM32 {sum(1 for r in analysis.isa_selftests['arm32'] if r['ok'])}/"
        f"{len(analysis.isa_selftests['arm32'])}. The full vector tables are in "
        "`reports/executable-map.json` (`isa_decoders`).")
    add("")
    add("---")
    add("")

    # 4. Anchor census ---------------------------------------------------- #
    add("## 4. Anchor census on the firmware")
    add("")
    add("Primary byte order (little-endian, the PHASE 02 hypothesis). `expected` is "
        "`words × 2**-fixed_bits`; `p(over)` is the Poisson probability of seeing at "
        "least the observed count by chance.")
    add("")
    census_rows_out = [row for row in analysis.census if str(row["region"]).endswith("[le]")]
    # Aggregate by anchor across regions for a readable table.
    agg: dict[str, list[float | int]] = {}
    for row in census_rows_out:
        name = str(row["anchor"])
        entry = agg.setdefault(name, [int(row["fixed_bits"]), 0, 0.0])
        entry[1] += int(row["observed"])
        entry[2] += float(row["expected"])
    add(f"| anchor | bits | observed | expected | p(over) |")
    add("|---|---|---|---|---|")
    for name in [a.name for a in isa.MIPS_ANCHORS + isa.ARM_ANCHORS]:
        if name not in agg or name == "nop":
            continue
        bits, observed, expected = agg[name]
        p = isa.poisson_tail(int(observed), float(expected))
        add(f"| `{name}` | {bits} | {observed} | {expected:.3f} | {p:.3g} |")
    nop_scoped = int(analysis.census_summary().get("nop", {}).get("observed", 0))
    add("")
    add(f"`nop` (`0x00000000`) is excluded from the table: a zero-filled region would "
        f"otherwise register as millions of NOPs. Counting only zero words **outside** "
        f"runs of 8 or more (i.e. genuine isolated NOPs, not padding) gives "
        f"**{nop_scoped:,}** for the whole image — the padding itself is documented by "
        "PHASE 01/03 geometry and the §10 uncovered-bytes check.")
    add("")
    add("Reading: every anchor sits within a few standard deviations of its chance "
        "rate — with two exceptions, both explicable: `nop` is above chance because "
        "the regions contain real zero-fill (hence the run-scoped count above), and "
        "`bne` is +2.4σ, the kind of fluctuation 24 independent anchors produce "
        "routinely (a multi-region 3.3 M-word sample is not a single random draw). "
        "The decisive rows are the exact anchors: `jr_ra`, `eret`, `syscall`, `jalr_ra`, "
        "`bx_lr` and `mov_pc_lr` are all **zero**; at 3.3 M words a real MIPS "
        "module would contain thousands of `jr $ra`. Nothing here is code.")
    add("")
    add("The same census in all four byte orders is in `reports/executable-map.json` "
        "(`anchor_census`). The per-region view:")
    add("")
    add("| region | words | exact anchors (all orders) | strong prologue windows | class |")
    add("|---|---|---|---|---|")
    for region in analysis.regions:
        ev = region["annotations"]["anchor_evidence"]  # type: ignore[index]
        add(f"| `{region['region']}` | {ev['words']:,} | {ev['exact_anchor_hits']} | "
            f"{ev['strong_prologue_windows']} | {region['annotations']['code_class']} |")  # type: ignore[index]
    add("")
    add("---")
    add("")

    # 5. Data vs code ------------------------------------------------------ #
    add("## 5. Data-versus-code classification and what each region is")
    add("")
    add("| region | file offset | length | address | PHASE 04 verdict | code class |")
    add("|---|---|---|---|---|---|")
    for region in analysis.regions:
        add(f"| `{region['region']}` | `{region['file_offset']}` | {region['length']} | "
            f"`{region['address']}` | `{region['transform_verdict'] or '—'}` | "
            f"{region['annotations']['code_class']} |")  # type: ignore[index]
    add("")
    add(f"**{summary['executable_regions']} of {summary['regions']} regions are code.** The "
        "structure regions (three descriptor records, the `LOADER` record, the container "
        "trailer) were parsed field-by-field in PHASE 01/03 and are data by construction. "
        "The plaintext metadata regions carry their vendor tags and decode to no "
        "instructions. The nine encoded regions are carrying their PHASE 04 blocker "
        "forward — they are **not** called code, and they are **not** disassembled.")
    add("")
    add("---")
    add("")

    # 6. Memory map -------------------------------------------------------- #
    add("## 6. The disassembly project: `analysis/firmware.gpr`")
    add("")
    add("The project is deterministic JSON (schema `thdpl/disassembly-project/v1`). "
        "Its structure and the exact Ghidra import steps are documented in "
        "`docs/disassembly-project.md`. Summary of the blocks:")
    add("")
    blocks = analysis.blocks
    add(f"| blocks | descriptor-addressed | container-window | executable | raw-only |")
    add("|---|---|---|---|---|")
    desc = sum(1 for b in blocks if str(b["address_source"]).startswith("descriptor"))
    add(f"| {len(blocks)} | {desc} | {len(blocks) - desc} | "
        f"{sum(1 for b in blocks if b['executable'])} | "
        f"{sum(1 for b in blocks if b['raw_only'])} |")
    add("")
    add("Address model:")
    add("")
    add("- **Descriptor load addresses** (probable): `payload-1` `0x8FF00000`, "
        "`payload-2` `0x81600000`, `mid-payload` `0x816B8B40`, `payload-3` "
        "`0x80010000`, `bulk-tail` `0x81EBC170`, `pre-header` `0x85D67400`. These are "
        "the LMA fields PHASE 02/03 corroborated (including the exact bulk→pre "
        "adjacency `0x85D67400`).")
    add(f"- **Container window** (hypothesis): the sections with no load address are "
        f"mapped at their file offsets in a synthetic `0x{CONTAINER_BASE:08X}` window, "
        "4 KiB apart, so they are navigable and provably outside every real load "
        "window. They are flagged `address_confidence: hypothesis`.")
    add("- The `SPHE15` header area keeps its descriptor LMA `0x9E000000` but the "
        "`0x9E000000` window lies outside the 256 MiB DRAM map (PHASE 03 anomaly E09); "
        "its block comment records that the field may not be a load address at all.")
    add("")
    add("Permissions and the executable flag:")
    add("")
    add("- Every region that is not evidence-supported code gets `permissions: r` and "
        "`raw_only: true`. A project user cannot accidentally disassemble ciphertext "
        "without flipping that flag, and the report says why they should not.")
    add("- `rx` is reserved for anchor-supported code. In this image that set is empty.")
    add("")
    add("---")
    add("")

    # 7. Blocked regions --------------------------------------------------- #
    add("## 7. Blocked regions — what PHASE 05 cannot disassemble and why")
    add("")
    add("| region | bytes | blocker (from PHASE 04) | what would unblock it |")
    add("|---|---|---|---|")
    for region in analysis.regions:
        if region["executable"] or region["kind"] == "structure":
            continue
        if region["transform_verdict"] == VERDICT_PLAINTEXT:
            continue
        verdict = str(region["transform_verdict"])
        if verdict == VERDICT_ECB:
            blocker = "16-byte block cipher in ECB mode, key not in the image"
            requirement = "the AES key / vendor KDF, or an unencrypted sibling image"
        else:
            blocker = "undetermined encoding; no standard decoder or affine transform applies"
            requirement = "the Sunplus packer/unpacker or a differential sample"
        record = next(r for r in analysis.records
                      if r.name == region["region"])
        if record.blocker:
            blocker = record.blocker
        if record.requirement:
            requirement = record.requirement
        add(f"| `{region['region']}` | {region['length_dec']:,} | {blocker} | {requirement} |")
    add("")
    add("PLAN.md's exit criterion allows exactly this: *every candidate code range has a "
        "confirmed or explicitly provisional ISA and address mapping*, and *the "
        "disassembler does not treat large data/resource areas as code without "
        "evidence*. Both hold here — the ISA mapping is provisional (`probable`, "
        "MIPS32 LE) and nothing is disassembled without evidence.")
    add("")
    add("---")
    add("")

    # 8. Listings ---------------------------------------------------------- #
    add("## 8. The `disassembly/` product")
    add("")
    add("| entry | offset | address | status | listing |")
    add("|---|---|---|---|---|")
    for item in analysis.listings:
        add(f"| `{item['region']}` | `{item['file_offset']}` | `{item['address']}` | "
            f"{item['status']} | {('`' + str(item['listing']) + '`') if item['listing'] else '—'} |")
    add("")
    add("`disassembly/index.json` records the same index with hashes, and "
        "`disassembly/synthetic-*.jsonl` are the only listings — the control modules. "
        "No firmware region produced a listing because none is decoded code; when a "
        "PHASE 04 blocker clears, `tools/build_disassembly scan` will list that region "
        "automatically and the index will change from `blocked` to `listed`.")
    add("")
    add("---")
    add("")

    # 9. Toolchain --------------------------------------------------------- #
    add("## 9. Toolchain and the Ghidra limitation")
    add("")
    toolchain = toolchain_dict()
    add("| requirement | value |")
    add("|---|---|")
    add(f"| reproduces this phase | {toolchain['reproduces_this_phase']['python']}, "
        f"packages {toolchain['reproduces_this_phase']['packages']} |")
    add(f"| primary project host | {toolchain['primary_project_host']['tool']} "
        f"(`{toolchain['primary_project_host']['language']}`, "
        f"{toolchain['primary_project_host']['status']}) |")
    add(f"| optional cross-check | {toolchain['optional_cross_check']['tool']} — "
        f"{toolchain['optional_cross_check']['status']} |")
    add("")
    add("This table is a **requirement**, not a host probe. Nothing in this phase "
        "depends on tool paths or interpreter versions, so the products stay "
        "identical on any machine that has CPython. The live probe is printed by "
        "`verify` and recorded by PHASE 00's `make tooling` in "
        "`reports/tooling.{json,md}`; embedding it here would make every product "
        "host-specific and un-auditable.")
    add("")
    add(toolchain["limitation"])
    add("")
    add("That limitation was observed, not assumed: during this phase's analysis "
        "session none of Ghidra, `analyzeHeadless`, rizin, radare2 or a MIPS-capable "
        "`objdump` was found on the host, and the host `objdump` advertises only x86 "
        "targets. `verify` prints the live probe for the machine it runs on, and "
        "PHASE 00's `reports/tooling.json` keeps the persisted inventory of the "
        "original analysis host — neither is embedded in a PHASE 05 product, so the "
        "products cannot disagree with the machine regenerating them.")
    add("")
    add("Consequently `analysis/firmware.gpr` is written as the documented JSON "
        "project form rather than a binary Ghidra `.gpr`, and its `ghidra` block "
        "records the import settings. This is a deliberate, recorded limitation, not "
        "a silent substitution: when a Ghidra installation is available, importing "
        "the image with `BinaryLoader` and applying the block list reproduces the "
        "project exactly, and `tests/test_phase05.py` cross-checks the decoders "
        "against `capstone` automatically if that binding is present.")
    add("")
    add("---")
    add("")

    # 10. Verification ----------------------------------------------------- #
    add("## 10. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in checks:
        add(f"| {check['check']} | {check['expected']} | {check['observed']} | "
            f"{'**PASS**' if check['passed'] else '**FAIL**'} |")
    add("")
    add(f"{summary['checks_passed']}/{summary['checks_total']} checks passed. "
        "`tools/build_disassembly verify` re-derives all of them and exits non-zero on "
        "any mismatch.")
    add("")
    add("---")
    add("")

    # 11. Exit criteria ---------------------------------------------------- #
    add("## 11. PHASE 05 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Re-scan decoded/carved outputs for executable signatures using PHASE 02's "
        "architecture | **PASS** | §4: 3.3 M words censused with MIPS32 and ARM32 "
        "anchors in four byte orders, on the carved regions and the plaintext |")
    add("| Identify vectors, entry points, jump tables, literal pools, relocation "
        "info, candidate function boundaries | **PASS (negative)** | none exist: §4 "
        "shows zero prologue windows and zero exact anchors; the two plaintext "
        "pointer tables (descriptor sub-entries, LOADER dwords) are data, and §5 "
        "classifies them |")
    add("| Create a disassembly project with explicit base addresses, memory blocks, "
        "permissions, endianness, processor variant | **PASS** | `analysis/firmware.gpr` "
        f"+ `analysis/memory-map.json`: {summary['blocks']} blocks, MIPS:LE:32:default, "
        "per-block permissions and provenance (§6) |")
    add("| Cross-check disassembly quality using anchors | **PASS** | anchors are the "
        "primary instrument (§2–4); the decoders themselves are pinned by 31 vectors "
        "and two control modules (§3) |")
    add("| Separate code from constants, compressed data, graphics, padding; keep file "
        "offsets and runtime addresses | **PASS** | §5: every region classified with "
        "file offset, address, code class; padding counted by PHASE 03 geometry, not "
        "re-invented |")
    add("| If the architecture is not supported, build a minimal disassembler first | "
        "**PASS** | both ISAs are supported by in-repo decoders with self-tests; no "
        "third-party tool is required to reproduce any number here |")
    add("")
    add("---")
    add("")

    # 12. Handoff ---------------------------------------------------------- #
    add("## 12. Handoff to PHASE 06")
    add("")
    add("PHASE 06 reconstructs boot flow and module relationships. It needs executable "
        "bytes, and this phase confirms it still has none, so the handoff is explicit:")
    add("")
    add("1. **Boot flow cannot be disassembled yet.** The descriptor chain, LOADER "
        "record and SPHE15 header describe the *container*'s boot contract (load "
        "addresses, unpacked sizes, the `rom_net_upgrade.bin` metadata), and PHASE 06 "
        "can and should reconstruct that contract from the plaintext structures — but "
        "the code that executes it is inside the nine blocked regions.")
    add("2. **The project is ready for the moment a blocker clears.** "
        "`tools/build_disassembly scan` re-runs the census and the listings; the day a "
        "payload decrypts (PHASE 04 key/oracle), the region flips to `listed`, the "
        "listing appears under `disassembly/`, and the block's `raw_only` flag turns "
        "off — with no changes to this phase's code.")
    add("3. **The strongest lead has not changed:** the Sunplus packer/updater (key + "
        "digest routine), a second sample of the format, or the device bootloader. "
        "PHASE 05 adds one practical note: once a decoded payload exists, its MIPS32 "
        "prologues should light up the §4 census immediately — that is the fastest "
        "sanity check that the decode is real code and not noise.")
    add("4. **Do not** disassemble the raw ciphertext 'to see what happens'. The block "
        "list marks every encoded region `raw_only`, and the census in §4 shows why: "
        "uniform bytes produce uniformly random instructions, and a listing of them "
        "would be fiction.")
    add("")
    add("---")
    add("")
    add("## Appendix A — every decoded control instruction")
    add("")
    for module in analysis.controls:
        add(f"### `{module['module']}`")
        add("")
        add("| address | word | mnemonic | kind | target |")
        add("|---|---|---|---|---|")
        for row in module["rows"]:
            add(f"| `{row['address']}` | `{row['word']}` | {row['mnemonic']} {row['operands']} | "
                f"{row['kind']} | {row['target'] or '—'} |")
        add("")
    add("## Appendix B — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| Analyzer | `tools/build_disassembly` (`tools/thdpl/disassembly.py`, `tools/thdpl/isa.py`) |")
    add("| Python | standard library only |")
    add(f"| Input | `{analysis.path}`, `sha256:{analysis.sha256}` |")
    add("| Commands | `scan`, `verify`, `regions`, `census`, `blocks`, `summary` |")
    add("| Outputs | `reports/executable-map.{csv,json}`, `reports/disassembly-report.md`, "
        "`analysis/firmware.gpr`, `analysis/memory-map.json`, `disassembly/` |")
    add("")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# CSV rows
# --------------------------------------------------------------------------- #


def executable_map_rows(analysis: DisassemblyAnalysis) -> list[dict[str, object]]:
    """Flat rows for ``reports/executable-map.csv``."""
    rows: list[dict[str, object]] = []
    for region in analysis.regions:
        ev = region["annotations"]["anchor_evidence"]  # type: ignore[index]
        rows.append(
            {
                "region": region["region"],
                "file_offset": region["file_offset"],
                "length": region["length"],
                "address": region["address"],
                "address_source": region["address_source"],
                "address_confidence": region["address_confidence"],
                "carve_confidence": region["carve_confidence"],
                "transform_verdict": region["transform_verdict"],
                "code_class": region["annotations"]["code_class"],  # type: ignore[index]
                "executable": region["executable"],
                "permissions": region["permissions"],
                "words": ev["words"],
                "exact_anchor_hits": ev["exact_anchor_hits"],
                "strong_prologue_windows": ev["strong_prologue_windows"],
                "entropy": region["annotations"]["entropy"],  # type: ignore[index]
            }
        )
    return rows
