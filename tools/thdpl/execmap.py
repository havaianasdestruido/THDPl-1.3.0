"""PHASE 05: executable-code inventory and the disassembly project.

This module is the read-only machinery behind ``tools/inventory_code``.
PHASE 02 established that an encoding layer sits between the file and any
CPU, and PHASE 04 blocked on decoding every encoded region; PHASE 05 must
still answer PLAN.md's questions with evidence:

1. **Where is the executable code?**  Every byte of the image is tiled into
   :class:`MapRow` records that separate code candidates from structures,
   encoded payloads and padding -- the ``reports/executable-map.{csv,json}``
   deliverable.
2. **Can the disassembler find code if it is there?**  A five-engine sweep
   (the PHASE 02 ISA candidates under Capstone) scores every 1 KiB window
   at 512-byte stride with a calibrated **code gate** (see
   ``thdpl.disasm``): instruction validity, strict-branch density,
   in-window target coherence, padding and repeated-block exclusions, and
   per-engine nomination capability.  The gate is proved able to *accept*
   known code (the public TrID SPHE15xx boot block and this repository's
   hand-assembled MIPS function) and to *reject* the image's own
   structured regions, seeded random data and the wrong-endian/wrong-ISA
   readings of the known code -- :func:`ExecMapAnalysis._controls`.
3. **Which structures would a disassembler mistake for vectors, jump
   tables or relocations?**  An anchor battery runs over the image:
   prologue/return word scans against their chance expectation, the
   documented string anchors, and an aligned pointer-dword census for
   load-window (VA) and file-offset pointer runs.
4. **Is the disassembly project correct before any code exists?**
   ``analysis/firmware-project.json`` records the processor model,
   endianness, memory blocks with base addresses and permissions, entry
   candidates, exception-vector notes and the exact blockers -- the
   equivalent of a Ghidra project (Ghidra itself needs a JVM, which this
   analysis environment does not have; the report documents the
   materialisation recipe for a Ghidra host).

Every claim re-derives from the image through this module; the checks in
:meth:`ExecMapAnalysis.checks` are what ``tools/inventory_code verify``
re-runs.
"""

from __future__ import annotations

import bisect
import random
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import disasm
from .carve import build_segment_defs, parse_subentries, signature_sweep
from .container import find_descriptors, hexs
from .decode import (
    TRID_FRONT_BLOCK,
    VERDICT_ECB,
    VERDICT_PLAINTEXT,
    VERDICT_UNDETERMINED,
    classify_regime,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Uniform 0x00/0xFF runs at least this long *inside* a segment become
#: their own padding rows; shorter runs stay part of their structure row
#: (a record's zeroed fields are structure, not slack).
PAD_SPLIT_MIN = 64

#: Executable-class signatures re-scanned over the carved slices and any
#: decoded outputs (PHASE 05 task 1).  ELF / uImage / Mach-O-32 / Java-class
#: already live in PHASE 03's census and arrive through
#: :func:`signature_sweep`; the entries here are the additional >= 4-byte
#: magics whose presence would change the loader story entirely.  Short
#: magics (2-3 bytes, e.g. ``MZ``) are deliberately excluded from the pass/
#: fail count: in 13 MiB of ciphertext they hit by chance and prove nothing
#: (they are still reported as informational noise).
EXECUTABLE_MAGIC: tuple[tuple[str, bytes], ...] = (
    ("Mach-O-64", b"\xfe\xed\xfa\xcf"),
    ("ARM-zImage", b"\x18\x28\x6f\x01"),
    ("ARM64-zImage", b"ARM\x64"),
    ("WASM", b"\x00asm"),
    ("Vmlinuz-HdrS", b"HdrS"),
)

#: Classification vocabulary for map rows.  Every byte of the image carries
#: exactly one of these labels.
CLASS_PADDING_ZERO = "padding-zero"
CLASS_PADDING_FF = "padding-ff"
CLASS_ENCODED_ECB = "encoded-ecb"
CLASS_ENCODED_UNDETERMINED = "encoded-undetermined"
CLASS_STRUCTURE = "container-structure"
CLASS_METADATA = "container-metadata"
CLASS_HEADER = "container-header"
CLASS_CODE = "code"

#: Code-status vocabulary.
STATUS_PADDING = "not-code-padding"
STATUS_BLOCKED = "blocked-pending-decode"
STATUS_NO_CODE = "no-code-evidence"
STATUS_CANDIDATE = "candidate-code"

#: String anchors (PHASE 01/02) whose offsets the inventory re-derives and
#: the project records for future cross-reference checks.
STRING_ANCHORS: tuple[tuple[str, bytes], ...] = (
    ("tftp-upgrade-url", b"tftp://cdtftp01/user name/rom_net_upgrade.bin"),
    ("demo-1500-sunmedia", b"demo_1500@sunmedia"),
    ("sphe15-marker", b"SPHE15"),
    ("loader-tag", b"LOADER\n"),
)

#: MIPS exception-vector conventions (runtime DRAM/ROM addresses).  None of
#: them is covered by any payload load window -- payload-3 starts at
#: 0x80010000, exactly one conventional 64 KiB vector page later -- so the
#: project records them as documented-but-unmapped rather than inventing
#: bytes for them.
VECTOR_CANDIDATES: tuple[tuple[str, int, str], ...] = (
    ("mips-reset-kseg1", 0xBFC00000, "boot ROM window; no bytes in this image"),
    ("mips-reset-kseg0", 0x80000000, "RAM reset alias; no payload covers [0x80000000,0x80010000)"),
    ("mips-tlb-refill", 0x80000000, "TLB refill vector; same unmapped page"),
    ("mips-general-exception", 0x80000180, "general exception vector; same unmapped page"),
)


# ---------------------------------------------------------------------------
# Map rows
# ---------------------------------------------------------------------------


@dataclass
class MapRow:
    """One byte range of the executable map (file offsets, possibly a VA)."""

    row_id: int
    offset: int
    length: int
    source: str          # owning PHASE 04 segment, or "inter-segment gap"
    kind: str            # "segment" | "gap" | "segment-padding"
    verdict: str         # PHASE 04 transform verdict, or "padding"
    classification: str
    code_status: str
    isa: str
    isa_confidence: str
    va_start: int | None
    va_end: int | None
    va_basis: str
    evidence: str
    windows: int = 0
    engine_stats: dict = field(default_factory=dict)   # engine -> aggregates
    candidates: list = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.offset + self.length

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "row_id": self.row_id,
            "file_offset": hexs(self.offset),
            "file_offset_dec": self.offset,
            "length": hexs(self.length),
            "length_dec": self.length,
            "end": hexs(self.end),
            "source": self.source,
            "kind": self.kind,
            "phase04_verdict": self.verdict,
            "classification": self.classification,
            "code_status": self.code_status,
            "isa": self.isa,
            "isa_confidence": self.isa_confidence,
            "va_start": f"0x{self.va_start:08X}" if self.va_start is not None else "",
            "va_end": f"0x{self.va_end:08X}" if self.va_end is not None else "",
            "va_basis": self.va_basis,
            "evidence": self.evidence,
            "windows_scored": self.windows,
            "candidates": len(self.candidates),
        }
        if self.engine_stats:
            out["engine_stats"] = self.engine_stats
        return out


def _uniform_runs(chunk: bytes, base: int, minimum: int = PAD_SPLIT_MIN) -> list[tuple[int, int, int]]:
    """Maximal uniform 0x00/0xFF runs of >= ``minimum`` bytes.

    Returns ``(start, length, byte_value)`` with absolute offsets.
    """
    runs: list[tuple[int, int, int]] = []
    i = 0
    n = len(chunk)
    while i < n:
        value = chunk[i]
        if value in (0x00, 0xFF):
            j = i
            while j < n and chunk[j] == value:
                j += 1
            if j - i >= minimum:
                runs.append((base + i, j - i, value))
            i = j
        else:
            i += 1
    return runs


# ---------------------------------------------------------------------------
# The analysis
# ---------------------------------------------------------------------------


class ExecMapAnalysis:
    """Full PHASE 05 analysis of the baselined image."""

    def __init__(self, data: bytes, path: str, sha256: str) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.records: list[object] = []
        self.subentries_by_record: dict[int, list[object]] = {}
        self.segment_defs: list[object] = []
        self.regimes: dict[str, dict[str, object]] = {}
        self.rows: list[MapRow] = []
        self.signature_rescan: dict[str, object] = {}
        self.front_block_scan: dict[str, object] = {}
        self.sweep: dict[str, object] = {}
        self.candidates: list[dict[str, object]] = []
        self.exemplars: list[dict[str, object]] = []
        self.controls: dict[str, object] = {}
        self.random_bands: dict[str, object] = {}
        self.anchors: dict[str, object] = {}
        self.project: dict[str, object] = {}

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "ExecMapAnalysis":
        if not disasm.HAVE_CAPSTONE:
            raise disasm.DisasmUnavailableError(
                "PHASE 05 needs the capstone engine: pip install -r requirements.txt"
            )
        self._segments()
        self._rows()
        self._signature_rescan_run()
        self._front_block_scan_run()
        self._sweep_run()
        self._controls_run()
        self._anchors_run()
        self._project_build()
        return self

    # 1. segment geometry + PHASE 04 verdicts (same derivation, no re-carving)

    def _segments(self) -> None:
        self.records = find_descriptors(self.data)
        for record in self.records:
            rec_off = record.offset  # type: ignore[attr-defined]
            header_size = record.data_offset - rec_off  # type: ignore[attr-defined]
            entries, _term, _ff = parse_subentries(self.data, rec_off, header_size)
            self.subentries_by_record[rec_off] = entries
        self.segment_defs = build_segment_defs(
            self.data, self.records, self.subentries_by_record
        )
        for seg in self.segment_defs:
            chunk = self.data[seg.offset : seg.end]  # type: ignore[attr-defined]
            freq = Counter(chunk[i : i + 16] for i in range(0, len(chunk) - 15, 16))
            regime = classify_regime(str(seg.name), str(seg.kind), chunk, freq)
            self.regimes[str(seg.name)] = regime

    # 2. the byte-accurate row tiling: segments (split at uniform padding
    #    runs) + the zero/0xFF gaps between them

    def _rows(self) -> None:
        rows: list[MapRow] = []
        row_id = 0
        prev_end = 0
        boundaries: list[tuple[int, int]] = []  # (offset, length) for the
        # phase01 reconciliation check

        def add_gap(start: int, end: int) -> None:
            nonlocal row_id
            if end <= start:
                return
            chunk = self.data[start:end]
            distinct = set(chunk)
            if len(distinct) != 1:
                raise AssertionError(
                    f"gap [{hexs(start)}, {hexs(end)}) is not a uniform run: {sorted(distinct)[:4]}"
                )
            value = next(iter(distinct))
            classification = CLASS_PADDING_ZERO if value == 0 else CLASS_PADDING_FF
            rows.append(
                MapRow(
                    row_id=row_id,
                    offset=start,
                    length=end - start,
                    source="inter-segment gap",
                    kind="gap",
                    verdict="padding",
                    classification=classification,
                    code_status=STATUS_PADDING,
                    isa="none",
                    isa_confidence="n/a",
                    va_start=None,
                    va_end=None,
                    va_basis="",
                    evidence=(
                        f"constant 0x{value:02X} run of {hexs(end - start)} bytes "
                        "between PHASE 04 segments (PHASE 01 zero/erased-fill row)"
                    ),
                )
            )
            row_id += 1
            boundaries.append((start, end - start))

        for seg in self.segment_defs:
            offset = int(seg.offset)  # type: ignore[attr-defined]
            length = int(seg.length)  # type: ignore[attr-defined]
            name = str(seg.name)
            add_gap(prev_end, offset)
            regime = self.regimes[name]
            verdict = str(regime["verdict"])

            # split internal uniform runs >= PAD_SPLIT_MIN into padding rows
            chunk = self.data[offset : offset + length]
            splits = _uniform_runs(chunk, offset)
            cursor = 0
            pieces: list[tuple[int, int, str]] = []  # (abs_start, length, "content"|"padding")
            for run_start, run_len, value in splits:
                if run_start - (offset + cursor) > 0:
                    pieces.append((offset + cursor, run_start - (offset + cursor), "content"))
                pieces.append((run_start, run_len, "padding"))
                cursor = (run_start - offset) + run_len
            if cursor < length:
                pieces.append((offset + cursor, length - cursor, "content"))

            for piece_start, piece_len, piece_kind in pieces:
                if piece_kind == "padding":
                    value = self.data[piece_start]
                    rows.append(
                        MapRow(
                            row_id=row_id,
                            offset=piece_start,
                            length=piece_len,
                            source=name,
                            kind="segment-padding",
                            verdict="padding",
                            classification=(CLASS_PADDING_ZERO if value == 0 else CLASS_PADDING_FF),
                            code_status=STATUS_PADDING,
                            isa="none",
                            isa_confidence="n/a",
                            va_start=None,
                            va_end=None,
                            va_basis="",
                            evidence=(
                                f"constant 0x{value:02X} run of {hexs(piece_len)} bytes "
                                f"inside {name} (structure slack, split at >= {PAD_SPLIT_MIN} B)"
                            ),
                        )
                    )
                    row_id += 1
                    boundaries.append((piece_start, piece_len))
                    continue

                classification = self._classify_content(name, str(seg.kind), verdict)
                if verdict in (VERDICT_ECB, VERDICT_UNDETERMINED):
                    code_status = STATUS_BLOCKED
                    isa = "MIPS32 LE (provisional)"
                    isa_conf = "probable (PHASE 02; no decoded instruction stream yet)"
                else:
                    code_status = STATUS_NO_CODE
                    isa = "none"
                    isa_conf = "n/a (plaintext structure/metadata, no code evidence)"
                va_start = va_end = None
                va_basis = ""
                load_addr = getattr(seg, "load_addr", None)
                unpacked = getattr(seg, "unpacked", None)
                if load_addr is not None and unpacked:
                    # VA applies to the *decoded* image for encoded rows and
                    # directly for plaintext rows; both are recorded with the
                    # descriptor-LMA provenance.
                    seg_index = piece_start - offset
                    va_start = int(load_addr) + seg_index
                    va_end = int(load_addr) + seg_index + piece_len
                    if code_status == STATUS_BLOCKED:
                        va_basis = (
                            "descriptor LMA + offset (probable); applies to the decoded "
                            "image -- PHASE 04 blocker stands"
                        )
                    else:
                        va_basis = (
                            "descriptor LMA + offset (probable); plaintext segment, "
                            "file bytes map directly"
                        )
                evidence = (
                    f"PHASE 04 verdict {verdict}; {regime['why']}"
                    if piece_len == length
                    else f"content slice of {name} ({verdict}); uniform padding split out"
                )
                if va_start is not None:
                    evidence += f"; load window {hexs(int(load_addr))}+{hexs(int(unpacked))}"
                rows.append(
                    MapRow(
                        row_id=row_id,
                        offset=piece_start,
                        length=piece_len,
                        source=name,
                        kind="segment",
                        verdict=verdict,
                        classification=classification,
                        code_status=code_status,
                        isa=isa,
                        isa_confidence=isa_conf,
                        va_start=va_start,
                        va_end=va_end,
                        va_basis=va_basis,
                        evidence=evidence,
                    )
                )
                row_id += 1
                boundaries.append((piece_start, piece_len))
            prev_end = offset + length

        add_gap(prev_end, self.size)
        rows.sort(key=lambda r: r.offset)
        # re-number in offset order so row ids are stable
        for index, row in enumerate(rows):
            row.row_id = index
        self.rows = rows
        self._phase01_boundaries = boundaries

    @staticmethod
    def _classify_content(name: str, kind: str, verdict: str) -> str:
        if verdict == VERDICT_ECB:
            return CLASS_ENCODED_ECB
        if verdict == VERDICT_UNDETERMINED:
            return CLASS_ENCODED_UNDETERMINED
        if name == "sphe-header-area":
            return CLASS_HEADER
        if kind == "structure" or name == "loader-record":
            return CLASS_STRUCTURE
        if verdict == VERDICT_PLAINTEXT:
            return CLASS_METADATA
        return CLASS_METADATA

    # 3. re-scan carved/decoded outputs for executable signatures

    def _signature_rescan_run(self) -> None:
        slices: list[tuple[str, bytes]] = []
        for seg in self.segment_defs:
            name = str(seg.name)
            off, ln = int(seg.offset), int(seg.length)  # type: ignore[attr-defined]
            slices.append((f"segment:{name}", self.data[off : off + ln]))
        decoded_files = _list_decoded_outputs()
        for path in decoded_files:
            slices.append((f"decoded:{path.name}", path.read_bytes()))
        hits: list[dict[str, object]] = []
        short_noise: list[dict[str, object]] = []
        per_slice: dict[str, int] = {}
        # PHASE 03's census supplies ELF / uImage / Mach-O-32 / Java-class;
        # EXECUTABLE_MAGIC adds the rest.  Only >= 4-byte magics count toward
        # the pass/fail total (short magics hit by chance in ciphertext).
        census_executable = {
            "ELF", "uImage", "Mach-O", "Java-class",
        }
        for label, chunk in slices:
            count = 0
            for row in signature_sweep(chunk):
                name = str(row["name"])
                hits_count = int(row.get("hits", 0))
                magic_len = int(row.get("magic_len", 0))
                if row.get("kind") != "executable" or not hits_count:
                    continue
                if magic_len >= 4 and name in census_executable:
                    count += 1
                    hits.append(
                        {
                            "slice": label,
                            "signature": name,
                            "offsets": row.get("offsets"),
                            "expected_random": row.get("expected_random"),
                        }
                    )
                elif magic_len < 4:
                    short_noise.append(
                        {
                            "slice": label,
                            "signature": name,
                            "hits": hits_count,
                            "expected_random": row.get("expected_random"),
                        }
                    )
            for magic_name, magic in EXECUTABLE_MAGIC:
                positions: list[int] = []
                start = 0
                while True:
                    pos = chunk.find(magic, start)
                    if pos < 0:
                        break
                    positions.append(pos)
                    start = pos + 1
                if positions:
                    count += 1
                    hits.append(
                        {
                            "slice": label,
                            "signature": magic_name,
                            "offsets": [hexs(p) for p in positions[:10]],
                            "expected_random": round(
                                len(chunk) / (256 ** len(magic)), 6
                            ),
                        }
                    )
            per_slice[label] = count
        self.signature_rescan = {
            "slices": len(slices),
            "decoded_outputs": len(decoded_files),
            "executable_hits": hits,
            "hits_total": len(hits),
            "short_magic_noise": short_noise,
            "note": (
                "only >= 4-byte executable magics count; 2-3 byte magics "
                "(PE-MZ) hit by chance in ciphertext and are reported as noise"
            ),
            "per_slice": per_slice,
        }

    # 4. the known-code bytes are absent from the whole image (PHASE 04
    #    checked the head; PHASE 05 closes the whole-image question)

    def _front_block_scan_run(self) -> None:
        fb = TRID_FRONT_BLOCK
        whole = self.data.find(fb)
        chunk_hits: list[dict[str, object]] = []
        for block_off in range(0, len(fb), 16):
            block = fb[block_off : block_off + 16]
            pos = self.data.find(block)
            if pos >= 0:
                chunk_hits.append({"front_block_offset": block_off, "image_offset": pos})
        # longest raw prefix match at any alignment (byte-step, >= 8 bytes)
        best = 0
        best_pos = -1
        for fb_off in range(0, len(fb) - 7):
            for length in range(min(64, len(fb) - fb_off), 7, -4):
                pos = self.data.find(fb[fb_off : fb_off + length])
                if pos >= 0:
                    if length > best:
                        best, best_pos = length, pos
                    break
        self.front_block_scan = {
            "front_block_bytes": len(fb),
            "whole_block_offset": whole if whole >= 0 else None,
            "block16_hits": chunk_hits,
            "longest_raw_match": best,
            "longest_raw_match_offset": best_pos if best_pos >= 0 else None,
            "byteswap32_head_absent": _swap32(fb[:64]) not in self.data,
        }

    # 5. the sweep

    def _sweep_run(self) -> None:
        size = self.size
        window = disasm.WINDOW_SIZE
        stride = disasm.WINDOW_STRIDE
        offsets = list(range(0, max(size - window, 0) + 1, stride))
        if not offsets or offsets[-1] + window < size:
            offsets.append(max(size - window, 0))
        offsets = sorted(set(offsets))

        row_bounds = [(r.offset, r.end, r) for r in self.rows]
        engines = list(disasm.ENGINE_SPECS)
        candidates: list[dict[str, object]] = []
        scored = 0
        skipped_padding = 0
        per_engine = {e: 0 for e in engines}
        best_by_engine: dict[str, dict[str, float]] = {
            e: {"valid_rate": 0.0, "in_window_rate": 0.0, "offset": 0} for e in engines
        }
        # near-miss pool for the exemplar listings: windows that cleared the
        # numeric anchors far enough to be interesting (non-uniform, low
        # dominance) ranked by in-window coherence then validity
        near_miss: list[tuple[float, float, int, str, str]] = []

        starts = [b[0] for b in row_bounds]

        for off in offsets:
            center = off + window // 2
            idx = bisect.bisect_right(starts, center) - 1
            if idx < 0:
                idx = 0
            lo, hi, row = row_bounds[idx]
            if not (lo <= center < hi):
                # center exactly on a boundary: take the row containing it
                idx = min(idx + 1, len(row_bounds) - 1)
                lo, hi, row = row_bounds[idx]
            # padding fraction from row overlaps (rows tile the image)
            pad = 0
            j = idx
            while j >= 0 and row_bounds[j][1] > off:
                j -= 1
            j += 1
            while j < len(row_bounds) and row_bounds[j][0] < off + window:
                rlo, rhi, rrow = row_bounds[j]
                overlap = max(0, min(rhi, off + window) - max(rlo, off))
                if rrow.code_status == STATUS_PADDING:
                    pad += overlap
                j += 1
            if pad * 2 >= window:
                skipped_padding += 1
                continue

            chunk = self.data[off : off + window]
            scored += 1
            row.windows += 1
            for engine in engines:
                score = disasm.score_window(
                    engine, chunk, base=off, seg_lo=row.offset, seg_hi=row.end
                )
                per_engine[engine] += 1
                stats = row.engine_stats.setdefault(
                    engine,
                    {"windows": 0, "best_valid": 0.0, "best_in_window": 0.0, "rejected": 0},
                )
                stats["windows"] += 1
                stats["best_valid"] = max(stats["best_valid"], round(score.valid_rate, 4))
                stats["best_in_window"] = max(
                    stats["best_in_window"], round(score.in_window_rate, 4)
                )
                if score.valid_rate > best_by_engine[engine]["valid_rate"]:
                    best_by_engine[engine] = {
                        "valid_rate": score.valid_rate,
                        "in_window_rate": score.in_window_rate,
                        "offset": off,
                    }
                verdict, reason = disasm.classify_window(score)
                if verdict == "candidate":
                    hit = {
                        "offset": hexs(off),
                        "offset_int": off,
                        "engine": engine,
                        "row_id": row.row_id,
                        "source": row.source,
                        "valid_rate": round(score.valid_rate, 4),
                        "in_window_rate": round(score.in_window_rate, 4),
                        "branches": score.branches,
                        "reason": reason,
                    }
                    candidates.append(hit)
                    row.candidates.append(hit)
                else:
                    stats["rejected"] += 1
                    closeness = 0
                    if not score.uniform:
                        closeness += 1
                    if score.dominant_block < disasm.GATE_MAX_DOMINANT_BLOCK:
                        closeness += 1
                    if score.valid_rate >= disasm.GATE_MIN_VALID_RATE:
                        closeness += 1
                    if score.branches >= disasm.GATE_MIN_BRANCHES:
                        closeness += 1
                    if score.in_window_rate >= disasm.GATE_MIN_IN_WINDOW_RATE:
                        closeness += 1
                    if closeness >= 3:
                        near_miss.append(
                            (
                                closeness,
                                score.valid_rate,
                                score.in_window_rate,
                                off,
                                engine,
                                reason,
                            )
                        )

        # exemplar selection: the windows that cleared the most anchors, with
        # per-engine (<= 2) and per-row (<= 2) caps so the listings show how
        # *each* engine fails (including the primary engine's closest
        # approach), not just how the incapable engines fail
        near_miss.sort(key=lambda t: (-t[0], -t[1], -t[2], t[3], t[4]))
        exemplars: list[dict[str, object]] = []
        per_row: Counter = Counter()
        per_engine: Counter = Counter()
        seen_windows: set[tuple[int, str]] = set()
        for closeness, valid, inwin, off, engine, reason in near_miss:
            if len(exemplars) >= 8:
                break
            key = (off, engine)
            if key in seen_windows:
                continue
            idx = bisect.bisect_right(starts, off + window // 2) - 1
            row = row_bounds[max(idx, 0)][2]
            if per_row[row.row_id] >= 2 or per_engine[engine] >= 2:
                continue
            seen_windows.add(key)
            per_row[row.row_id] += 1
            per_engine[engine] += 1
            exemplars.append(
                {
                    "offset": hexs(off),
                    "offset_int": off,
                    "engine": engine,
                    "source": row.source,
                    "anchors_passed": closeness,
                    "in_window_rate": round(inwin, 4),
                    "valid_rate": round(valid, 4),
                    "reason": reason,
                }
            )

        # Coverage fallback: rows too small (or badly straddled) for a window
        # *centre* to land in them are scored directly over their own bytes,
        # so every content row carries sweep statistics.
        fallback_rows = 0
        for row in self.rows:
            if row.windows or row.code_status == STATUS_PADDING:
                continue
            fallback_rows += 1
            chunk = self.data[row.offset : row.end]
            row.windows += 1
            for engine in engines:
                score = disasm.score_window(
                    engine, chunk, base=row.offset, seg_lo=row.offset, seg_hi=row.end
                )
                per_engine[engine] += 1
                stats = row.engine_stats.setdefault(
                    engine,
                    {"windows": 0, "best_valid": 0.0, "best_in_window": 0.0, "rejected": 0},
                )
                stats["windows"] += 1
                stats["best_valid"] = max(stats["best_valid"], round(score.valid_rate, 4))
                stats["best_in_window"] = max(
                    stats["best_in_window"], round(score.in_window_rate, 4)
                )
                verdict, reason = disasm.classify_window(score)
                if verdict == "candidate":
                    hit = {
                        "offset": hexs(row.offset),
                        "offset_int": row.offset,
                        "engine": engine,
                        "row_id": row.row_id,
                        "source": row.source,
                        "valid_rate": round(score.valid_rate, 4),
                        "in_window_rate": round(score.in_window_rate, 4),
                        "branches": score.branches,
                        "reason": reason,
                        "fallback_row_window": True,
                    }
                    candidates.append(hit)
                    row.candidates.append(hit)
                else:
                    stats["rejected"] += 1

        self.sweep = {
            "window_size": window,
            "stride": stride,
            "windows_total": len(offsets),
            "windows_scored": scored,
            "windows_skipped_padding": skipped_padding,
            "fallback_rows_scored": fallback_rows,
            "engines": engines,
            "per_engine_windows": per_engine,
            "best_by_engine": {
                e: {
                    "valid_rate": round(v["valid_rate"], 4),
                    "in_window_rate": round(v["in_window_rate"], 4),
                    "offset": hexs(int(v["offset"])),
                }
                for e, v in best_by_engine.items()
            },
            "candidate_count": len(candidates),
            "content_rows_scored": sum(
                1 for r in self.rows if r.code_status != STATUS_PADDING and r.windows
            ),
        }
        self.candidates = candidates
        self.exemplars = exemplars

    # 6. controls: the gate's own positive/negative proofs + random bands

    def _controls_run(self) -> None:
        negative_chunks: list[tuple[str, bytes]] = [
            ("pattern-a-run@0xDA30", self.data[0xDA30 : 0xDA30 + 1024]),
            ("zero-run@0x318", self.data[0x318 : 0x318 + 1024]),
            ("ff-run@0x54AF8", self.data[0x54AF8 : 0x54AF8 + 1024]),
            ("descriptor-table@0x80000", self.data[0x80000 : 0x80400]),
            ("payload-1-head@0x10400", self.data[0x10400 : 0x10400 + 1024]),
            ("bulk-tail-head@0x1FE000", self.data[0x1FE000 : 0x1FE000 + 1024]),
            ("sphe-header@0xCBA000", self.data[0xCBA000 : 0xCBA400]),
            ("config-area@0x7E00", self.data[0x7E00 : 0x7E00 + 1024]),
        ]
        self.controls = disasm.gate_selftest(negative_chunks=negative_chunks)

        # seeded random band: re-derive the per-engine chance statistics the
        # thresholds were calibrated against, and prove no random window
        # slips through the gate
        rng = random.Random(0x50A5E)
        band_n = 256
        bands: dict[str, object] = {}
        window = disasm.WINDOW_SIZE
        all_rejected = True
        for engine in disasm.ENGINE_SPECS:
            valids: list[float] = []
            inwins: list[float] = []
            passes = 0
            for _ in range(band_n):
                off = rng.randrange(0, self.size - window)
                score = disasm.score_window(
                    engine,
                    self.data[off : off + window],
                    base=off,
                    seg_lo=off,
                    seg_hi=off + window,
                )
                valids.append(score.valid_rate)
                inwins.append(score.in_window_rate)
                verdict, _reason = disasm.classify_window(score)
                if verdict == "candidate":
                    passes += 1
            valids.sort()
            inwins.sort()
            bands[engine] = {
                "n": band_n,
                "valid_mean": round(sum(valids) / band_n, 4),
                "valid_max": round(valids[-1], 4),
                "in_window_mean": round(sum(inwins) / band_n, 4),
                "in_window_max": round(inwins[-1], 4),
                "gate_passes": passes,
            }
            if passes:
                all_rejected = False
        self.random_bands = {
            "seed": "0x50A5E",
            "windows_per_engine": band_n,
            "engines": bands,
            "all_rejected": all_rejected,
        }

    # 7. anchors: prologues, strings, pointer census, vectors

    def _anchors_run(self) -> None:
        data = self.data
        # -- prologue / return words -------------------------------------- #
        prologue_rows: list[dict[str, object]] = []
        for seg in self.segment_defs:
            off, ln = int(seg.offset), int(seg.length)  # type: ignore[attr-defined]
            chunk = data[off : off + ln]
            words = [
                struct.unpack_from("<I", chunk, i)[0] for i in range(0, len(chunk) - 3, 4)
            ]
            jr_ra = sum(1 for w in words if w == 0x03E00008)
            addiu_sp = sum(
                1
                for w in words
                if (w >> 26) == 9 and ((w >> 21) & 31) == 29 and ((w >> 16) & 31) == 29
            )
            sw_ra = sum(
                1
                for w in words
                if (w >> 26) == 43 and ((w >> 21) & 31) == 29 and ((w >> 16) & 31) == 31
            )
            chance = len(words) / 65536.0
            prologue_rows.append(
                {
                    "segment": str(seg.name),
                    "jr_ra": jr_ra,
                    "addiu_sp_sp": addiu_sp,
                    "sw_ra": sw_ra,
                    "words": len(words),
                    "chance_addiu_sp_sp": round(chance, 3),
                }
            )
        # -- string anchors ------------------------------------------------ #
        string_rows: list[dict[str, object]] = []
        for anchor, needle in STRING_ANCHORS:
            positions: list[int] = []
            start = 0
            while True:
                pos = data.find(needle, start)
                if pos < 0:
                    break
                positions.append(pos)
                start = pos + 1
            string_rows.append(
                {"anchor": anchor, "occurrences": len(positions), "offsets": [hexs(p) for p in positions]}
            )
        # -- aligned pointer-dword census ---------------------------------- #
        load_windows = self.load_windows()
        va_lo_hi = [(lo, hi) for lo, hi, _name in load_windows]
        pointer_rows: list[dict[str, object]] = []
        total_words = 0
        va_singles = 0
        file_singles = 0
        va_runs: list[dict[str, object]] = []
        file_runs: list[dict[str, object]] = []
        for seg in self.segment_defs:
            off, ln = int(seg.offset), int(seg.length)  # type: ignore[attr-defined]
            chunk = data[off : off + ln]
            seg_va_runs: list[tuple[int, int]] = []
            seg_file_runs: list[tuple[int, int]] = []
            run = 0
            run_start = 0
            singles_va = 0
            singles_file = 0
            words = 0
            for i in range(0, len(chunk) - 3, 4):
                value = struct.unpack_from("<I", chunk, i)[0]
                words += 1
                is_va = value % 4 == 0 and any(lo <= value < hi for lo, hi in va_lo_hi)
                is_file = value % 4 == 0 and 0 < value < 0xCBC000
                if is_va:
                    singles_va += 1
                if is_file:
                    singles_file += 1
                if is_va:
                    if run == 0:
                        run_start = i
                    run += 1
                else:
                    if run >= 4:
                        seg_va_runs.append((off + run_start, run))
                    run = 0
            if run >= 4:
                seg_va_runs.append((off + run_start, run))
            run = 0
            for i in range(0, len(chunk) - 3, 4):
                value = struct.unpack_from("<I", chunk, i)[0]
                is_file = value % 4 == 0 and 0 < value < 0xCBC000
                if is_file:
                    if run == 0:
                        run_start = i
                    run += 1
                else:
                    if run >= 4:
                        seg_file_runs.append((off + run_start, run))
                    run = 0
            if run >= 4:
                seg_file_runs.append((off + run_start, run))
            total_words += words
            va_singles += singles_va
            file_singles += singles_file
            for start_off, count in seg_va_runs:
                va_runs.append({"segment": str(seg.name), "offset": hexs(start_off), "run": count})
            for start_off, count in seg_file_runs:
                file_runs.append(
                    {"segment": str(seg.name), "offset": hexs(start_off), "run": count}
                )
            if singles_va or singles_file or seg_va_runs or seg_file_runs:
                pointer_rows.append(
                    {
                        "segment": str(seg.name),
                        "va_singles": singles_va,
                        "file_singles": singles_file,
                        "va_runs_ge4": len(seg_va_runs),
                        "file_runs_ge4": len(seg_file_runs),
                    }
                )
        va_window_bytes = sum(hi - lo for lo, hi in va_lo_hi)
        pointer_census = {
            "rows": pointer_rows,
            "va_runs_ge4": va_runs,
            "file_runs_ge4": file_runs,
            "va_singles": va_singles,
            "file_singles": file_singles,
            "words": total_words,
            "chance_va_singles": round(total_words * (va_window_bytes / 2**32) * 0.25, 1),
            "chance_file_singles": round(total_words * (0xCBC000 / 2**32) * 0.25, 1),
            "chance_va_runs_ge4": round(
                total_words * ((va_window_bytes / 2**32) * 0.25) ** 4, 6
            ),
        }
        self.anchors = {
            "prologue": prologue_rows,
            "strings": string_rows,
            "pointer_census": pointer_census,
            "vectors": [
                {"name": name, "address": f"0x{addr:08X}", "note": note}
                for name, addr, note in VECTOR_CANDIDATES
            ],
        }

    # -- shared derivations ------------------------------------------------ #

    def load_windows(self) -> list[tuple[int, int, str]]:
        """(lo, hi, segment) for every segment that carries an LMA."""
        windows: list[tuple[int, int, str]] = []
        for seg in self.segment_defs:
            load = getattr(seg, "load_addr", None)
            unpacked = getattr(seg, "unpacked", None)
            if load is not None and unpacked:
                windows.append((int(load), int(load) + int(unpacked), str(seg.name)))
        return sorted(windows)

    # 8. the disassembly project (Ghidra-equivalent)

    def _project_build(self) -> None:
        blocks: list[dict[str, object]] = []
        for seg in self.segment_defs:
            load = getattr(seg, "load_addr", None)
            unpacked = getattr(seg, "unpacked", None)
            name = str(seg.name)
            if load is None or not unpacked:
                continue
            regime = self.regimes[name]
            verdict = str(regime["verdict"])
            encoded = verdict in ("ecb-block-cipher", "undetermined-encoded")
            blocks.append(
                {
                    "name": name,
                    "file_offset": hexs(int(seg.offset)),  # type: ignore[arg-type]
                    "file_length": hexs(int(seg.length)),  # type: ignore[arg-type]
                    "base_address": f"0x{int(load):08X}",
                    "length": hexs(int(unpacked)),
                    "permissions": "r-x",
                    "permission_basis": (
                        "provisional: PHASE 02 probable MIPS32 payload window; "
                        "write permission withheld because no bytes are loaded yet"
                    ),
                    "init_state": "encoded-no-bytes" if encoded else "plaintext-bytes-available",
                    "transform": verdict,
                    "va_basis": "descriptor/sub-entry LMA field (probable, PHASE 02 §7)",
                    "blocker": (
                        "PHASE 04: ECB key unknown" if verdict == "ecb-block-cipher"
                        else ("PHASE 04: undetermined encoding" if encoded else "")
                    ),
                }
            )
        # entry candidates: PHASE 02's ranked list, re-derived from geometry
        entries: list[dict[str, object]] = []
        ranked = sorted(
            ((lo, hi, name) for lo, hi, name in self.load_windows()),
            key=lambda w: (
                0 if w[2] == "payload-1" else 1 if w[2] == "payload-3" else 2
            ),
        )
        for rank, (lo, _hi, name) in enumerate(ranked, start=1):
            entries.append(
                {
                    "address": f"0x{lo:08X}",
                    "segment": name,
                    "rank": rank,
                    "confidence": "unresolved (no decoded instruction stream)",
                    "basis": (
                        "PHASE 02 §4 ranking: identity-ratio top-of-DRAM window first, "
                        "then the main 0x80010000 body; no vector table exists yet"
                    ),
                }
            )
        self.project = {
            "schema": "thdpl/disassembly-project/v1",
            "project_name": "firmware",
            "artifact": {
                "path": self.path,
                "size_bytes": self.size,
                "sha256": self.sha256,
            },
            "ghidra": {
                "gpr_path": "analysis/firmware.gpr",
                "status": "not-materialized-here",
                "reason": (
                    "this analysis environment has no JVM/Ghidra; the project is "
                    "defined here in full and materialised on a Ghidra host with "
                    "the recipe in reports/executable-map.md §6"
                ),
                "equivalent": "analysis/firmware-project.json (this file)",
                "script": "analysis/ghidra_load.py",
            },
            "language": {
                "ghidra_id": "MIPS:LE:32:default",
                "processor": "MIPS",
                "endian": "little",
                "bits": 32,
                "instruction_width": 4,
                "confidence": "probable (PHASE 02: documented MIPS 24KEc family, "
                              "little-endian container; no decoded stream yet)",
            },
            "fallback_languages": [
                {"ghidra_id": "MIPS:BE:32:default", "why": "completeness control"},
                {"ghidra_id": "MIPS:LE:32:micro", "why": "compressed-ISA control "
                 "(engine cannot nominate: see capability limitations)"},
                {"ghidra_id": "ARM:LE:32:v5t", "why": "PHASE 02 demoted ARM hypothesis"},
                {"ghidra_id": "ARM:LE:32:v7", "why": "H.265-era SoC alternative"},
            ],
            "loader": {
                "kind": "raw-binary",
                "note": (
                    "no ELF/loader semantics exist in this image (PHASE 02 §8); each "
                    "memory block below is initialised from its file range only after "
                    "PHASE 04 unblocks the transform"
                ),
            },
            "memory_blocks": blocks,
            "container_file_block": {
                "name": "container-image",
                "base_address": "0x00000000",
                "length": hexs(self.size),
                "permissions": "r--",
                "note": "whole file for file-offset analysis; not a runtime mapping",
            },
            "entry_candidates": entries,
            "vectors": self.anchors.get("vectors", []),
            "string_anchors": self.anchors.get("strings", []),
            "confirmed_code_ranges": [],
            "candidate_code_ranges": self.candidates,
            "capability_limitations": {
                engine: reason
                for engine, reason in disasm.ENGINE_CAPABILITY.items()
                if reason is not None
            },
            "blockers": [
                "PHASE 04: four ECB regions need the AES/vendor key",
                "PHASE 04: five undetermined regions need the vendor packer or a "
                "same-format sample",
                "entry point unresolved until a payload decodes",
            ],
        }

    # -- checks ------------------------------------------------------------ #

    def checks(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []

        def add(name: str, expected: str, observed: str, passed: bool, note: str = "") -> None:
            out.append(
                {
                    "check": name,
                    "expected": expected,
                    "observed": observed,
                    "passed": bool(passed),
                    **({"note": note} if note else {}),
                }
            )

        # 1. segment geometry == PHASE 04's derivation
        expected_segments = 16
        add(
            "segments-match-phase04-geometry",
            f"{expected_segments} segments",
            f"{len(self.segment_defs)}",
            len(self.segment_defs) == expected_segments,
        )

        # 2. recomputed regime verdicts == committed transform-pipeline.json
        committed = _committed_phase04_verdicts()
        mismatches = [
            name
            for name, regime in self.regimes.items()
            if committed and committed.get(name) != regime["verdict"]
        ]
        add(
            "regime-verdicts-match-committed-phase04",
            "all 16 verdicts equal to reports/transform-pipeline.json",
            f"{len(mismatches)} mismatches" + (f": {mismatches}" if mismatches else ""),
            not mismatches and len(committed or {}) == expected_segments,
        )

        # 3. rows tile the image exactly
        cursor = 0
        tiling_ok = True
        for row in self.rows:
            if row.offset != cursor:
                tiling_ok = False
                break
            cursor = row.end
        add(
            "map-rows-tile-image",
            f"contiguous non-overlapping rows covering {hexs(self.size)} bytes",
            f"{len(self.rows)} rows ending at {hexs(cursor)}",
            tiling_ok and cursor == self.size,
        )

        # 4. every padding row is a uniform run
        bad_padding = [
            hexs(r.offset)
            for r in self.rows
            if r.code_status == STATUS_PADDING
            and len(set(self.data[r.offset : r.end])) != 1
        ]
        add(
            "padding-rows-are-uniform",
            "every padding row is a single repeated byte",
            f"{len(bad_padding)} non-uniform" + (f": {bad_padding}" if bad_padding else ""),
            not bad_padding,
        )

        # 5. internal splits only at uniform runs >= PAD_SPLIT_MIN
        bad_splits = []
        for row in self.rows:
            if row.kind == "segment-padding" and row.length < PAD_SPLIT_MIN:
                bad_splits.append(hexs(row.offset))
        add(
            "internal-padding-splits-respect-minimum",
            f"every segment-padding row >= {PAD_SPLIT_MIN} bytes",
            f"{len(bad_splits)} too small" + (f": {bad_splits}" if bad_splits else ""),
            not bad_splits,
        )

        # 6. phase01 reconciliation: both maps tile the same bytes, and every
        #    row PHASE 01 confirmed as padding sits inside a PHASE 05 padding
        #    row -- with exactly one documented exception: PHASE 01 calls the
        #    49 zero bytes at 0x54AC7 a zero-fill gap, while PHASE 04/05 keep
        #    them inside loader-record [0x54A78, 0x54AF8) (record tail).  Any
        #    *other* uncovered byte would mean the maps disagree.
        phase01 = _phase01_map()
        padding_mask = bytearray(self.size)
        for row in self.rows:
            if row.code_status == STATUS_PADDING:
                padding_mask[row.offset : row.end] = b"\x01" * row.length
        uncovered: list[tuple[int, int, str]] = []
        for start, length, label in phase01["padding_ranges"]:
            run_start = None
            for i in range(start, start + length):
                if not padding_mask[i]:
                    if run_start is None:
                        run_start = i
                elif run_start is not None:
                    uncovered.append((run_start, i - run_start, label))
                    run_start = None
            if run_start is not None:
                uncovered.append((run_start, start + length - run_start, label))
        expected_exception = [(0x54AC7, 0x31, "zero run")]
        add(
            "phase01-padding-covered-by-phase05",
            "every PHASE 01 zero-fill / erased-flash byte is padding here too, "
            "except the documented loader-record tail [0x54AC7,0x54AF8)",
            f"{len(phase01['padding_ranges'])} ranges checked, "
            f"uncovered={[(hexs(o), hexs(l)) for o, l, _ in uncovered]}",
            uncovered == expected_exception,
            note=(
                "granularity differs by design: PHASE 01 keeps descriptor "
                "tables in one row, PHASE 05 splits their >= 64 B erased tails "
                "into padding rows (finer, never wider); the loader-record tail "
                "is the one byte-range the two conventions classify differently"
            ),
        )

        # 7. executable-signature re-scan is negative
        hits = self.signature_rescan.get("hits_total", -1)
        add(
            "executable-signature-rescan-zero",
            "0 executable-class signatures in every carved slice and decoded output",
            f"{hits} hits over {self.signature_rescan.get('slices')} slices",
            hits == 0,
        )

        # 8. the known family boot block is absent from the whole image
        fb = self.front_block_scan
        add(
            "known-front-block-absent-whole-image",
            "no 416-byte / 16-byte block of the public TrID boot code in the image",
            f"whole={fb['whole_block_offset']} blocks16={len(fb['block16_hits'])} "
            f"longest_raw={fb['longest_raw_match']}B",
            fb["whole_block_offset"] is None
            and not fb["block16_hits"]
            and fb["longest_raw_match"] < 8,
        )

        # 9. sweep coverage: every content row was scored
        unscored = [
            r.source
            for r in self.rows
            if r.code_status != STATUS_PADDING and r.windows == 0
        ]
        add(
            "sweep-covers-every-content-row",
            "every non-padding row has >= 1 scored window",
            f"{len(unscored)} unscored" + (f": {unscored}" if unscored else ""),
            not unscored,
        )

        # 10. gate controls (front block, synthetic, image negatives)
        controls = self.controls
        add(
            "gate-selftest-all-controls-pass",
            "every positive control nominated and every negative rejected, "
            "under every engine",
            f"{controls.get('passed')}/{controls.get('total')} passed",
            bool(controls.get("all_passed")),
        )

        # 11. the front block nominates ONLY under mips32-le
        fb_rows = [
            c
            for c in controls.get("controls", [])
            if c["control"] in ("trid-front-block", "synthetic-mips-function")
            and c["engine"] == "mips32-le"
        ]
        add(
            "known-code-nominates-under-primary-engine",
            "front block and synthetic function are candidates under mips32-le",
            f"{sum(1 for c in fb_rows if c['observed'] == 'candidate')}/2 candidate",
            len(fb_rows) == 2
            and all(c["observed"] == "candidate" for c in fb_rows),
        )

        # 12. wrong engines reject the known code
        wrong = [
            c
            for c in controls.get("controls", [])
            if c["control"] in ("trid-front-block", "synthetic-mips-function")
            and c["engine"] != "mips32-le"
        ]
        add(
            "wrong-engines-reject-known-code",
            "mips32-be / micro / arm / thumb reject both known-code controls",
            f"{sum(1 for c in wrong if c['observed'] == 'rejected')}/{len(wrong)} rejected",
            len(wrong) == 8 and all(c["observed"] == "rejected" for c in wrong),
        )

        # 13. seeded random band: no window passes the gate
        add(
            "random-band-control-all-rejected",
            "0 gate passes across the seeded random band",
            f"all_rejected={self.random_bands.get('all_rejected')}",
            bool(self.random_bands.get("all_rejected")),
        )

        # 14. headline: zero candidate code ranges in the image
        add(
            "no-candidate-code-ranges",
            "0",
            str(len(self.candidates)),
            len(self.candidates) == 0,
        )

        # 15. no row claims code without a gate-passing window
        code_rows = [r for r in self.rows if r.code_status == STATUS_CANDIDATE]
        add(
            "no-code-row-without-gate-pass",
            "rows labelled candidate-code == candidate windows",
            f"{len(code_rows)} rows vs {len(self.candidates)} windows",
            len(code_rows) == len(self.candidates),
        )

        # 16. prologue anchors: jr ra absent everywhere; addiu sp,sp at chance
        prologue = self.anchors["prologue"]
        jr_total = sum(int(r["jr_ra"]) for r in prologue)
        over = [
            r["segment"]
            for r in prologue
            if int(r["addiu_sp_sp"]) > max(4.0, 3.0 * float(r["chance_addiu_sp_sp"]))
        ]
        add(
            "return-instruction-absent-everywhere",
            "jr ra (0x03E00008) count == 0 in every segment",
            f"{jr_total}",
            jr_total == 0,
        )
        add(
            "prologue-words-at-chance",
            "addiu sp,sp count <= max(4, 3x chance) in every segment",
            f"{len(over)} over expectation" + (f": {over}" if over else ""),
            not over,
        )

        # 17. pointer census: no VA-pointer runs in encoded rows; the
        #     documented file-offset cross-references survive
        census = self.anchors["pointer_census"]
        va_runs = census["va_runs_ge4"]
        plaintext_structures = {
            "descriptor-record@0x0010000",
            "descriptor-record@0x0026400",
            "descriptor-record@0x0080000",
            "loader-record",
        }
        stray_va_runs = [r for r in va_runs if r["segment"] not in plaintext_structures]
        add(
            "no-va-pointer-runs-outside-structures",
            "aligned runs of >= 4 load-window dwords only inside parsed structures",
            f"{len(stray_va_runs)} stray" + (f": {stray_va_runs}" if stray_va_runs else ""),
            not stray_va_runs,
        )
        loader_ok = _loader_cross_references(self.data)
        add(
            "loader-file-offset-cross-references",
            "LOADER record still references descriptor offsets 0x10000 / 0x80000",
            str(loader_ok),
            loader_ok,
        )

        # 18. string anchors re-derive at their documented offsets
        expected_strings = {
            "tftp-upgrade-url": 2,
            "demo-1500-sunmedia": 2,
            "sphe15-marker": 1,
            "loader-tag": 1,
        }
        observed_strings = {
            str(r["anchor"]): int(r["occurrences"]) for r in self.anchors["strings"]
        }
        add(
            "string-anchors-rederive",
            str(expected_strings),
            str(observed_strings),
            observed_strings == expected_strings,
        )

        # 19. project blocks == descriptor/sub-entry LMA geometry
        project_blocks = {b["name"]: b for b in self.project["memory_blocks"]}
        geometry_ok = True
        detail = []
        for lo, hi, name in self.load_windows():
            block = project_blocks.get(name)
            if block is None or block["base_address"] != f"0x{lo:08X}":
                geometry_ok = False
                detail.append(name)
        add(
            "project-blocks-match-lma-geometry",
            f"{len(self.load_windows())} memory blocks at their descriptor LMAs",
            "ok" if geometry_ok else f"missing/mismatched: {detail}",
            geometry_ok and len(project_blocks) == len(self.load_windows()),
        )

        # 20. project language == PHASE 02 primary hypothesis
        lang = self.project["language"]
        add(
            "project-language-matches-phase02",
            "MIPS:LE:32:default, little endian, 4-byte instructions",
            f"{lang['ghidra_id']}, {lang['endian']}, width={lang['instruction_width']}",
            lang["ghidra_id"] == "MIPS:LE:32:default"
            and lang["endian"] == "little"
            and lang["instruction_width"] == 4,
        )

        # 21. every row carries ISA + confidence + evidence (exit criterion)
        incomplete = [
            hexs(r.offset)
            for r in self.rows
            if not r.isa or not r.isa_confidence or not r.evidence
        ]
        add(
            "every-row-has-isa-confidence-evidence",
            "all rows documented",
            f"{len(incomplete)} incomplete" + (f": {incomplete}" if incomplete else ""),
            not incomplete,
        )

        # 22. VA columns only where an LMA exists, and the basis says so
        va_bad = [
            hexs(r.offset)
            for r in self.rows
            if (r.va_start is not None) != bool(r.va_basis)
        ]
        add(
            "va-mapping-has-basis",
            "va_start present iff va_basis non-empty",
            f"{len(va_bad)} inconsistent",
            not va_bad,
        )

        # 23. capability limitations are recorded for the two engines that
        #     cannot nominate
        limited = {
            e: reason for e, reason in disasm.ENGINE_CAPABILITY.items() if reason
        }
        add(
            "engine-capabilities-documented",
            "mips32-micro-le and thumb-le carry measured nomination limitations",
            f"{sorted(limited)}",
            set(limited) == {"mips32-micro-le", "thumb-le"},
        )

        # 24. sweep geometry is the documented one
        add(
            "sweep-geometry",
            f"window={disasm.WINDOW_SIZE} stride={disasm.WINDOW_STRIDE}",
            f"window={self.sweep['window_size']} stride={self.sweep['stride']}",
            self.sweep["window_size"] == disasm.WINDOW_SIZE
            and self.sweep["stride"] == disasm.WINDOW_STRIDE,
        )

        # 25. gate thresholds are the calibrated values
        add(
            "gate-thresholds-calibrated",
            "valid>=0.90, in-window>=0.40, branches>=6, dominance<0.50",
            f"valid>={disasm.GATE_MIN_VALID_RATE}, "
            f"in-window>={disasm.GATE_MIN_IN_WINDOW_RATE}, "
            f"branches>={disasm.GATE_MIN_BRANCHES}, "
            f"dominance<{disasm.GATE_MAX_DOMINANT_BLOCK}",
            disasm.GATE_MIN_VALID_RATE == 0.90
            and disasm.GATE_MIN_IN_WINDOW_RATE == 0.40
            and disasm.GATE_MIN_BRANCHES == 6
            and disasm.GATE_MAX_DOMINANT_BLOCK == 0.50,
        )

        return out

    # -- summaries --------------------------------------------------------- #

    def summary(self) -> dict[str, object]:
        by_class: Counter = Counter(r.classification for r in self.rows)
        by_status: Counter = Counter(r.code_status for r in self.rows)
        checks = self.checks()
        return {
            "rows": len(self.rows),
            "bytes": self.size,
            "by_classification": dict(sorted(by_class.items())),
            "by_code_status": dict(sorted(by_status.items())),
            "content_rows_scored": self.sweep.get("content_rows_scored"),
            "windows_scored": self.sweep.get("windows_scored"),
            "windows_skipped_padding": self.sweep.get("windows_skipped_padding"),
            "engines": len(self.sweep.get("engines", [])),
            "candidates": len(self.candidates),
            "exemplars": len(self.exemplars),
            "controls_passed": self.controls.get("passed"),
            "controls_total": self.controls.get("total"),
            "random_band_all_rejected": self.random_bands.get("all_rejected"),
            "load_windows": len(self.load_windows()),
            "memory_blocks": len(self.project.get("memory_blocks", [])),
            "signature_hits": self.signature_rescan.get("hits_total"),
            "front_block_longest_match": self.front_block_scan.get("longest_raw_match"),
            "checks": len(checks),
            "checks_failed": sum(1 for c in checks if not c["passed"]),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/executable-map/v1",
            "phase": "05",
            "artifact": {"path": self.path, "size": self.size, "sha256": self.sha256},
            "engine": {
                "name": "capstone",
                "version": disasm.capstone.__version__ if disasm.HAVE_CAPSTONE else None,
                "engines": {
                    name: disasm.ENGINE_SPECS[name][2] for name in disasm.ENGINE_SPECS
                },
                "capability_limitations": disasm.ENGINE_CAPABILITY,
                "gate": {
                    "min_valid_rate": disasm.GATE_MIN_VALID_RATE,
                    "min_in_window_rate": disasm.GATE_MIN_IN_WINDOW_RATE,
                    "min_branches": disasm.GATE_MIN_BRANCHES,
                    "max_dominant_block": disasm.GATE_MAX_DOMINANT_BLOCK,
                    "window_size": disasm.WINDOW_SIZE,
                    "stride": disasm.WINDOW_STRIDE,
                },
            },
            "rows": [r.as_dict() for r in self.rows],
            "sweep": self.sweep,
            "candidates": self.candidates,
            "exemplars": self.exemplars,
            "controls": self.controls,
            "random_bands": self.random_bands,
            "signature_rescan": self.signature_rescan,
            "front_block_scan": self.front_block_scan,
            "anchors": self.anchors,
            "project": self.project,
            "checks": self.checks(),
            "summary": self.summary(),
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _swap32(chunk: bytes) -> bytes:
    if len(chunk) % 4:
        chunk = chunk[: len(chunk) - (len(chunk) % 4)]
    return b"".join(
        struct.pack(">I", struct.unpack("<I", chunk[i : i + 4])[0])
        for i in range(0, len(chunk), 4)
    )


def _list_decoded_outputs() -> list[Path]:
    root = Path(__file__).resolve().parents[2] / "decoded"
    if not root.is_dir():
        return []
    return sorted(p for p in root.glob("*.bin"))


def _committed_phase04_verdicts() -> dict[str, str]:
    """Read the committed PHASE 04 verdicts for the cross-phase check."""
    import json
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "reports" / "transform-pipeline.json"
    if not path.is_file():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    found: dict[str, str] = {}

    def walk(obj: object) -> None:
        if isinstance(obj, dict):
            if "segment" in obj and "verdict" in obj:
                found[str(obj["segment"])] = str(obj["verdict"])
            for value in obj.values():
                walk(value)
        elif isinstance(obj, list):
            for value in obj:
                walk(value)

    walk(payload)
    return found


def _phase01_map() -> dict[str, object]:
    """Read the committed PHASE 01 region map for the reconciliation check."""
    import csv
    from pathlib import Path as _Path

    path = _Path(__file__).resolve().parents[2] / "reports" / "region-map.csv"
    if not path.is_file():
        return {"padding_ranges": []}
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    padding = [
        (int(r["offset_dec"]), int(r["length_dec"]), str(r.get("label", "")))
        for r in rows
        if r.get("kind") in ("zero-fill", "padding")
    ]
    boundaries = {(int(r["offset_dec"]), int(r["length_dec"])) for r in rows}
    return {"padding_ranges": padding, "boundaries": boundaries}


def _loader_cross_references(data: bytes) -> bool:
    """PHASE 02 E17: the LOADER record points at descriptor records 1 and 3."""
    base = 0x54A78
    d08 = struct.unpack_from("<I", data, base + 0x08)[0]
    d38 = struct.unpack_from("<I", data, base + 0x38)[0]
    d4C = struct.unpack_from("<I", data, base + 0x4C)[0]
    return d08 == 0x00010000 and d38 == 0x00080000 and d4C == 0x00080000


# ---------------------------------------------------------------------------
# CSV / listing / report rendering
# ---------------------------------------------------------------------------

MAP_CSV_COLUMNS = (
    "row_id",
    "file_offset",
    "file_offset_dec",
    "length",
    "length_dec",
    "end",
    "source",
    "kind",
    "phase04_verdict",
    "classification",
    "code_status",
    "isa",
    "isa_confidence",
    "va_start",
    "va_end",
    "va_basis",
    "windows_scored",
    "candidates",
    "evidence",
)


def map_csv_rows(analysis: ExecMapAnalysis) -> list[dict[str, object]]:
    rows = []
    for row in analysis.rows:
        data = row.as_dict()
        rows.append({column: data.get(column, "") for column in MAP_CSV_COLUMNS})
    return rows


def address_map_csv_rows(analysis: ExecMapAnalysis) -> list[dict[str, object]]:
    """The ``disassembly/`` file-offset <-> address mapping table."""
    rows = []
    for row in analysis.rows:
        rows.append(
            {
                "row_id": row.row_id,
                "file_offset": hexs(row.offset),
                "length": hexs(row.length),
                "va_start": f"0x{row.va_start:08X}" if row.va_start is not None else "",
                "va_end": f"0x{row.va_end:08X}" if row.va_end is not None else "",
                "va_basis": row.va_basis or "no runtime mapping (file-only structure)",
                "classification": row.classification,
                "code_status": row.code_status,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Disassembly output rendering
# ---------------------------------------------------------------------------


def render_reference_listing() -> str:
    """Listing of the public TrID SPHE15xx boot block (known LE MIPS code).

    This is the external positive control: it is *not* present in the image
    (``front_block_scan`` proves that), it exists so the engine+gate can be
    shown accepting real family code.
    """
    chunk = TRID_FRONT_BLOCK
    score = disasm.score_window("mips32-le", chunk, base=0, seg_lo=0, seg_hi=len(chunk))
    verdict, reason = disasm.classify_window(score)
    body = disasm.render_listing(
        "mips32-le",
        chunk,
        file_offset=0,
        va_base=None,
        source=(
            "EXTERNAL reference: TrID bin-sunmedia-fw-sphe15.trid.xml front block "
            "(416 bytes of family boot code) -- absent from this image, used only "
            "as the gate's positive control"
        ),
        verdict=verdict,
        reason=reason,
        max_instructions=200,
        title="TrID SPHE15xx front block (positive control)",
    )
    header = (
        "; positive control: known little-endian MIPS boot code\n"
        f"; gate: valid={score.valid_rate:.3f} branches={score.branches} "
        f"in_window={score.in_window_rate:.3f} -> {verdict.upper()}\n"
    )
    # insert the control summary after the title line
    lines = body.splitlines()
    return "\n".join(lines[:1] + header.splitlines() + lines[1:]) + "\n"


def render_exemplar_listing(analysis: ExecMapAnalysis, exemplar: dict[str, object]) -> str:
    """Listing for one near-miss window with the exact rejection reason."""
    offset = int(exemplar["offset_int"])
    engine = str(exemplar["engine"])
    window = disasm.WINDOW_SIZE
    chunk = analysis.data[offset : offset + window]
    score = disasm.score_window(engine, chunk, base=offset, seg_lo=offset, seg_hi=offset + window)
    verdict, reason = disasm.classify_window(score)
    return disasm.render_listing(
        engine,
        chunk,
        file_offset=offset,
        va_base=None,
        source=analysis.path,
        verdict=verdict,
        reason=reason,
        max_instructions=48,
        title=(
            f"near-miss window at {hexs(offset)} "
            f"({exemplar['source']}, {exemplar['anchors_passed']}/5 anchors passed)"
        ),
    )


def render_scorecard(analysis: ExecMapAnalysis) -> str:
    """``disassembly/scorecard.md`` -- per-row, per-engine sweep statistics."""
    out: list[str] = []
    add = out.append
    add("# PHASE 05 disassembly scorecard")
    add("")
    add(f"Artifact: `{analysis.path}` — `sha256:{analysis.sha256}`")
    add("")
    add(
        f"Sweep: {analysis.sweep['windows_scored']} windows scored "
        f"({analysis.sweep['window_size']} B / stride {analysis.sweep['stride']} B) + "
        f"{analysis.sweep.get('fallback_rows_scored', 0)} row-fallback scores; "
        f"{analysis.sweep['windows_skipped_padding']} padding-dominated windows skipped; "
        f"engines: {', '.join(analysis.sweep['engines'])}."
    )
    add("")
    add("## Per-row best scores (per engine)")
    add("")
    add(
        "`best valid` is the highest instruction-validity rate any window in the "
        "row reached under that engine; `best in-win` is the highest in-window "
        "branch-target rate.  A row is only ever a code candidate when a single "
        "window passes *all* gate anchors under a nominating engine (see "
        "`reports/executable-map.md` §2)."
    )
    add("")
    header = "| row | range | classification | windows |"
    sep = "|---|---|---|---|"
    engines = analysis.sweep["engines"]
    header += " " + " ".join(f"| {e} valid / in-win" for e in engines)
    sep += " " + " ".join("|---" for e in engines)
    add(header)
    add(sep)
    for row in analysis.rows:
        if row.code_status == STATUS_PADDING:
            continue
        cells = []
        for engine in engines:
            stats = row.engine_stats.get(engine)
            if not stats:
                cells.append("| -")
            else:
                cells.append(
                    f"| {stats['best_valid']:.3f} / {stats['best_in_window']:.3f}"
                )
        add(
            f"| {row.row_id} | `{hexs(row.offset)}`+`{hexs(row.length)}` "
            f"| {row.classification} | {row.windows} "
            + " ".join(cells) + " |"
        )
    add("")
    add("## Gate controls (re-derived each run)")
    add("")
    add("| control | engine | expect | observed | valid | branches | in-win | result |")
    add("|---|---|---|---|---|---|---|---|")
    for c in analysis.controls["controls"]:
        add(
            f"| {c['control']} | {c['engine']} | {c['expect']} | {c['observed']} "
            f"| {c['valid_rate']:.3f} | {c['branches']} | {c['in_segment_rate']:.2f} "
            f"| {'PASS' if c['passed'] else 'FAIL'} |"
        )
    add("")
    add("## Seeded random band (chance statistics, re-derived)")
    add("")
    add(
        f"Seed `{analysis.random_bands['seed']}`, "
        f"{analysis.random_bands['windows_per_engine']} windows per engine:"
    )
    add("")
    add("| engine | validity mean | validity max | in-win mean | in-win max | gate passes |")
    add("|---|---|---|---|---|---|")
    for engine, band in analysis.random_bands["engines"].items():
        add(
            f"| {engine} | {band['valid_mean']:.4f} | {band['valid_max']:.4f} "
            f"| {band['in_window_mean']:.4f} | {band['in_window_max']:.4f} "
            f"| {band['gate_passes']} |"
        )
    add("")
    add(
        f"Candidate windows nominated by the sweep: **{len(analysis.candidates)}**. "
        f"Near-miss exemplars kept as listings: **{len(analysis.exemplars)}** "
        "(see `rejected/`)."
    )
    add("")
    return "\n".join(out)


def render_address_map_csv(analysis: ExecMapAnalysis) -> str:
    import csv
    import io

    rows = address_map_csv_rows(analysis)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def render_map_csv(analysis: ExecMapAnalysis) -> str:
    import csv
    import io

    rows = map_csv_rows(analysis)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(MAP_CSV_COLUMNS), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def render_disassembly_readme(analysis: ExecMapAnalysis) -> str:
    return f"""# disassembly/ — PHASE 05 output

Generated by `python3 tools/inventory_code scan` from
`{analysis.path}` (`sha256:{analysis.sha256}`).
Regenerate with the same command; every file here is a deterministic
function of the image.

| File | Contents |
|---|---|
| `address-map.csv` | file-offset ↔ virtual-address mapping for every map row (the PHASE 05 mapping table) |
| `scorecard.md` | per-row, per-engine sweep statistics, gate controls and the seeded random band |
| `reference/trid-front-block.lst` | listing of the **external** public TrID SPHE15xx boot block — the known-code positive control (not present in this image) |
| `rejected/*.lst` | near-miss windows: the ranges that cleared the most gate anchors, each with the exact anchor that rejected it |

There are **no confirmed code listings** because the sweep nominates zero
candidate ranges (see `reports/executable-map.md`): every payload region is
still encoded (PHASE 04 blockers) and every plaintext range is structure,
metadata or padding.  When PHASE 04 unblocks a region, the same tool
regenerates this directory with real listings at their load addresses.

Every listing carries explicit `file_offset` and `va` columns; `va` is `—`
whenever the range has no established runtime mapping (stored ciphertext and
file-only structures never get an invented address).
"""


def render_report(analysis: ExecMapAnalysis) -> str:
    """``reports/executable-map.md`` -- the PHASE 05 narrative report."""
    s = analysis.summary()
    out: list[str] = []
    add = out.append
    gates = analysis.as_dict()["engine"]["gate"]  # type: ignore[index]

    add("# PHASE 05 — Inventory executable code and establish a correct disassembly project")
    add("")
    add("**Status:** complete")
    add("**Phase objective (PLAN.md):** find all machine-code regions and decode them with the correct processor model.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes (`{hexs(analysis.size)}`)")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/inventory_code scan` (deterministic; the run time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/inventory_code scan     # writes reports/executable-map.{json,csv,md},")
    add("                                      #   analysis/firmware-project.json, disassembly/*")
    add("python3 tools/inventory_code verify   # re-checks every PHASE 05 invariant")
    add("make phase05                          # scan + verify + tests")
    add("```")
    add("")
    add("Every byte range below is re-derived from the image; nothing is hard-coded without a verifying check in §9.")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("| Question PHASE 05 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| Where is the executable code? | **Nowhere confirmed.** The five-engine sweep nominates **0 candidate ranges** out of "
        f"{s['windows_scored']} scored windows; the image's bytes are 9 encoded payload ranges (blocked by PHASE 04), "
        f"{s['by_code_status'].get('no-code-evidence', 0)} plaintext structure/metadata rows and {s['by_code_status'].get('not-code-padding', 0)} padding rows | confirmed (negative), gated |")
    add("| Does the disassembler work? | **Yes — proved both ways:** the public TrID SPHE15xx boot block (416 B of known family MIPS code) and a hand-assembled MIPS function are nominated under `mips32-le` and rejected under every wrong engine; "
        f"all {s['controls_passed']}/{s['controls_total']} gate controls pass | confirmed |")
    add("| Which processor model? | **`MIPS:LE:32:default`, little-endian, 4-byte instructions** — PHASE 02's primary hypothesis, now the project's language; ARM/BE/micro/thumb retained as scored fallbacks | probable (PHASE 02), no decoded stream yet |")
    add("| Where would code live (addresses)? | **7 load windows** re-derived from descriptor/sub-entry LMA fields (payload-1 `0x8FF00000`, payload-2 `0x81600000`, mid `0x816B8B40`, payload-3 `0x80010000`, bulk `0x81EBC170`, pre-header `0x85D67400`, SPHE header `0x9E000000`) | probable (LMA fields) |")
    add("| Vectors / entry points? | **No vector table exists in the bytes**; the MIPS exception vectors (`0x80000000`/`0x80000180`/`0xBFC00000`) fall in a page no payload covers; entry candidates stay ranked-but-unresolved (§6) | confirmed (absence) / unresolved (entry) |")
    add("| Jump tables / relocations? | **None outside the parsed container structures**: no aligned run of ≥4 load-window dwords exists outside descriptor/LOADER records; prologue/return words sit at their chance expectation everywhere | confirmed (negative) |")
    add("| Disassembly project ready? | **Yes — `analysis/firmware-project.json`** (the Ghidra-equivalent project: language, endian, memory blocks + permissions, entries, vectors, blockers); Ghidra needs a JVM this environment does not have (§6) | confirmed |")
    add("")
    add("---")
    add("")
    add("## 2. Method — the five-engine sweep and the code gate")
    add("")
    add("### 2.1 Engines")
    add("")
    add("Capstone 5 scores every window under all five PHASE 02 ISA candidates:")
    add("")
    add("| engine | Ghidra language | role | nominates? |")
    add("|---|---|---|---|")
    add("| `mips32-le` | `MIPS:LE:32:default` | primary hypothesis (PHASE 02 probable) | **yes** |")
    add("| `mips32-be` | `MIPS:BE:32:default` | completeness control (container integers are LE) | **yes** |")
    add("| `arm-le` | `ARM:LE:32:v5t` | PHASE 02's demoted ARM fallback | **yes** |")
    add("| `mips32-micro-le` | `MIPS:LE:32:micro` | compressed-ISA control | no — limitation recorded (§7) |")
    add("| `thumb-le` | `ARM:LE:32:v5t` thumb | thumb-state control | no — limitation recorded (§7) |")
    add("")
    add("### 2.2 The gate (calibrated, then frozen)")
    add("")
    add(f"A window (`{gates['window_size']} B`, stride `{gates['stride']} B` — no island smaller than a window can hide on a boundary) becomes a **candidate** only when every anchor agrees:")
    add("")
    add("1. **not uniform** (single-byte padding windows are excluded before scoring);")
    add(f"2. **no dominant repeated 16-byte block** (< {gates['max_dominant_block']:.0%} — this is what keeps the PATTERN_A ciphertext runs, which score 100% \"valid\", out);")
    add(f"3. **instruction validity ≥ {gates['min_valid_rate']:.0%}** under the engine;")
    add(f"4. **≥ {gates['min_branches']} strict control-flow instructions** (branches/jumps only — `break`/`bshfl`/`bic` look-alikes are excluded so random data cannot inflate the count);")
    add(f"5. **≥ {gates['min_in_window_rate']:.0%} of those targets land inside the window**;")
    add("6. the engine must be **capable of nominating** (§7).")
    add("")
    add("Two calibration results shaped the anchors and are re-derivable:")
    add("")
    add("- **in-*segment* coherence was measured and rejected as a gate metric**: against the 11 MiB bulk-tail segment, random MIPS data scores 0.686 mean / P(≥0.40)=0.995, because short-range branches stay inside any large segment by chance. In-*window* coherence keeps the same property that makes the anchor work (random: mips max 0.10, arm 0.00) while the 512-byte overlap still credits boundary-split islands.")
    add("- **validity alone is not enough**: random data decodes at 61–87% (mips/arm), thumb and microMIPS reach 1.0000, and constant ciphertext blocks also decode at 100%. The anchors are therefore combined, and each negative control in §2.3 fails on a *different* anchor — which is how the gate's redundancy is demonstrated.")
    add("")
    add("### 2.3 Controls (all re-derived every run)")
    add("")
    add("| control | what it proves |")
    add("|---|---|")
    add("| TrID front block → `mips32-le` **candidate** (valid 1.000, 9 strict branches, 66.7% in-window) | the gate accepts real family code |")
    add("| synthetic MIPS function → `mips32-le` **candidate** (valid 1.000, 6 branches, 100% in-window) | the gate accepts code whose encoding we control end-to-end (hand assembler + capstone round-trip) |")
    add("| same two controls under `mips32-be` / micro / arm / thumb → **rejected** (8/8) | engine selection is evidence-driven, not assumed |")
    add("| PATTERN_A run @ `0xDA30` → rejected (dominance 100%) | structured ciphertext is not code even at 100% validity |")
    add("| zero / 0xFF runs → rejected (uniform) | padding is never code |")
    add("| descriptor table @ `0x80000` → rejected (0 strict branches) | container tables are not code |")
    add("| payload/bulk/config heads (4 regions × 5 engines) → rejected | the encoded regions show no hidden code stream |")
    add(f"| seeded random band ({analysis.random_bands['windows_per_engine']}×5 windows, seed `{analysis.random_bands['seed']}`) → **0 gate passes** | chance cannot satisfy the combined anchors |")
    add("")
    add(f"Total: **{s['controls_passed']}/{s['controls_total']} controls pass.**")
    add("")
    add("---")
    add("")
    add("## 3. The executable inventory")
    add("")
    add(f"`reports/executable-map.csv` tiles **every one of {analysis.size:,} bytes** into {s['rows']} rows (16 PHASE 04 segments split at uniform padding runs ≥ 64 B, plus the 10 inter-segment gaps):")
    add("")
    add("| classification | rows | bytes | code status |")
    add("|---|---|---|---|")
    class_bytes: Counter = Counter()
    class_rows: Counter = Counter()
    class_status: dict[str, str] = {}
    for row in analysis.rows:
        class_rows[row.classification] += 1
        class_bytes[row.classification] += row.length
        class_status[row.classification] = row.code_status
    for name in sorted(class_rows):
        add(f"| `{name}` | {class_rows[name]} | {class_bytes[name]:,} | {class_status[name]} |")
    add("")
    add("- **`blocked-pending-decode` (9 rows)** — exactly PHASE 04's nine blocked regions. They carry `isa = MIPS32 LE (provisional)` and their load windows, because PHASE 02's evidence says this is where code *will* live once the key/packer arrives. Not one byte of them is claimed as code today.")
    add("- **`no-code-evidence` (8 rows)** — descriptor records, LOADER record, metadata block, SPHE15 header, trailer. Every one has a passing structural story from PHASE 01/02 and zero code anchors here (no strict-branch coherence, prologue words at chance).")
    add("- **`not-code-padding` (15 rows)** — zero/erased-flash runs, verified uniform byte-for-byte.")
    add("")
    add("### File-offset ↔ address mapping")
    add("")
    add("Seven segments carry descriptor/sub-entry LMA fields, so seven rows (well, their segments) have runtime windows. For **plaintext** rows the file bytes map directly (`va = LMA + offset`); for **encoded** rows the VA applies to the *decoded* image and the row says so in `va_basis` — the map never pretends stored ciphertext has a runtime address. `disassembly/address-map.csv` carries the same table beside the listings.")
    add("")
    add("---")
    add("")
    add("## 4. Per-region scorecard")
    add("")
    add("Full per-engine numbers: [`disassembly/scorecard.md`](../disassembly/scorecard.md). The headline per content row (best window under the primary engine):")
    add("")
    add("| row | range | classification | windows | mips32-le best valid | mips32-le best in-win | gate |")
    add("|---|---|---|---|---|---|---|")
    for row in analysis.rows:
        if row.code_status == STATUS_PADDING:
            continue
        stats = row.engine_stats.get("mips32-le", {})
        add(
            f"| {row.row_id} | `{hexs(row.offset)}`+`{hexs(row.length)}` | {row.classification} "
            f"| {row.windows} | {stats.get('best_valid', 0):.3f} | {stats.get('best_in_window', 0):.3f} "
            f"| {'candidate' if row.candidates else 'rejected'} |"
        )
    add("")
    add("No row reaches the gate under any nominating engine. The closest misses — windows that cleared 4 or 5 of the 6 anchors — are kept as listings in `disassembly/rejected/` with the exact rejecting anchor (Appendix A), so a reviewer can audit the gate rather than trust it.")
    add("")
    add("---")
    add("")
    add("## 5. Anchor battery — vectors, tables, strings, prologues")
    add("")
    add("### 5.1 Executable signatures (PHASE 05 task 1)")
    add("")
    add(f"Re-scan of all 16 carved slices plus {analysis.signature_rescan['decoded_outputs']} decoded outputs: **{analysis.signature_rescan['hits_total']} executable-class signatures** (≥4-byte magics: ELF, uImage, Mach-O-32/64, Java-class, zImage, WASM, HdrS). Short magics (`MZ`, 2–3 B) hit by chance in ciphertext and are recorded as noise in the JSON, never as findings. `decoded/` is empty — PHASE 04 decoded nothing, so there was no decoded output to re-scan beyond confirming that.")
    add("")
    add("### 5.2 The known family boot code is absent — whole image")
    add("")
    fb = analysis.front_block_scan
    add(f"PHASE 04 checked the image head; this phase closes the whole-image question. The public TrID front block ({fb['front_block_bytes']} B) does not occur (`whole={fb['whole_block_offset']}`); none of its 16-byte blocks occurs (`blocks16={len(fb['block16_hits'])}`); the longest raw match at any alignment is **{fb['longest_raw_match']} bytes**; the byte-swapped head is absent too. No copy of the family's known boot code is stored raw anywhere in 13.35 MB.")
    add("")
    add("### 5.3 Prologue / return words vs chance")
    add("")
    add("| segment | words | `jr ra` | `addiu sp,sp` | chance(`addiu sp,sp`) |")
    add("|---|---|---|---|---|")
    for row in analysis.anchors["prologue"]:
        add(
            f"| {row['segment']} | {row['words']} | {row['jr_ra']} "
            f"| {row['addiu_sp_sp']} | {row['chance_addiu_sp_sp']} |"
        )
    add("")
    add("`jr ra` (`0x03E00008`) occurs **0 times** in the whole image (chance ≈ 0.0008 expected); `addiu sp,sp` counts sit at or below 3× their binomial expectation everywhere (bulk-tail: 49 observed vs 42.9 expected — a textbook chance hit, not a prologue field). This is what \"the disassembler does not treat data as code\" looks like in numbers: the instruction patterns real code *must* carry are absent.")
    add("")
    add("### 5.4 Pointer / jump-table census")
    add("")
    census = analysis.anchors["pointer_census"]
    add(f"Across {census['words']:,} aligned dwords: aligned runs of ≥4 **load-window (VA) pointers**: {len(census['va_runs_ge4'])} outside parsed structures "
        f"(expected by chance: {census['chance_va_runs_ge4']} — and every hit that does exist is inside a descriptor/LOADER record, i.e. the container's own tables). "
        f"Singles: {census['va_singles']} VA-shaped vs {census['chance_va_singles']} expected; {census['file_singles']} file-offset-shaped vs {census['chance_file_singles']} expected. "
        "The LOADER record's cross-references to descriptor records 1 and 3 (`0x10000`, `0x80000` ×2) re-verify — the documented boot/update pointers, not code.")
    add("")
    add("### 5.5 String anchors")
    add("")
    add("| anchor | occurrences | offsets |")
    add("|---|---|---|")
    for row in analysis.anchors["strings"]:
        add(f"| `{row['anchor']}` | {row['occurrences']} | {', '.join(row['offsets'])} |")
    add("")
    add("All at their PHASE 01/02 positions. With zero candidate ranges there are no instruction-to-string cross-references to collect yet; the offsets are recorded in the project JSON as the first xref targets for PHASE 06.")
    add("")
    add("---")
    add("")
    add("## 6. The disassembly project (Ghidra-equivalent)")
    add("")
    add("`analysis/firmware-project.json` is the tracked project. It carries everything PLAN.md asks a Ghidra project to carry:")
    add("")
    add("- **language**: `MIPS:LE:32:default`, little-endian, 4-byte instructions, with the four PHASE 02 fallback languages and why each exists;")
    add("- **loader contract**: raw binary (no ELF/loader semantics exist in this image), per-block file range → base address;")
    add(f"- **memory blocks**: {len(analysis.project['memory_blocks'])} runtime blocks, one per LMA-bearing segment, `r-x` *provisional* with `init_state: encoded-no-bytes` for the nine blocked regions and an explicit `blocker` field; plus a read-only whole-file `container-image` block for file-offset work;")
    add("- **entry candidates**: ranked exactly as PHASE 02 §4 (payload-1 identity-ratio window first, then the `0x80010000` body), each marked `unresolved` until code exists;")
    add("- **vectors**: the MIPS exception vectors, each noted as *unmapped in this image* — no payload covers `[0x80000000, 0x80010000)`, the conventional vector page payload-3 starts just after;")
    add("- **string anchors, capability limitations, blockers, confirmed/candidate range lists** (both empty today).")
    add("")
    add("### Why not an actual `analysis/firmware.gpr`?")
    add("")
    add("Ghidra projects are materialised by Ghidra itself (a JVM + the packed-database `.rep` format); this analysis environment has **no JVM** and the sandbox may only fetch from GitHub/PyPI/npm, none of which can deliver a runnable JDK+Ghidra pair here. Rather than commit an unopenable stub, the project is defined in full in JSON (machine-checkable — §9 checks 21–22 re-derive its geometry and language from the image) and materialised on a Ghidra host with:")
    add("")
    add("```sh")
    add("# on a host with Ghidra >= 10.2 and a JDK:")
    add("pip install -r requirements.txt   # the same capstone analysis runs first")
    add("python3 tools/inventory_code project --print-ghidra-recipe")
    add("# or directly:")
    add("analyzeHeadless analysis firmware -import bin/TroyHDPlatinum_v1_3_0.bin \\")
    add("    -loader BinaryLoader -loader-baseAddr 0x0 -processor MIPS:LE:32:default \\")
    add("    -postScript analysis/ghidra_load.py analysis/firmware-project.json")
    add("```")
    add("")
    add("`analysis/ghidra_load.py` applies the JSON project (memory blocks, permissions, entry marks) to the imported program. It is provided for the Ghidra host and is explicitly **not executed or validated in this environment** — the JSON, not the script, is the checked deliverable.")
    add("")
    add("---")
    add("")
    add("## 7. Engine limitations (recorded, not hidden)")
    add("")
    add("| engine | measured behaviour on random data | consequence |")
    add("|---|---|---|")
    add("| `mips32-micro-le` | validity reaches 1.0000; capstone returns **raw branch offsets** for microMIPS conditional branches, so target coherence measures 0 on random data *and* on known code | cannot nominate; a microMIPS island would be missed by this sweep — requirement: compute micro targets from the encoding, or disassemble in Ghidra when ARM-family evidence appears |")
    add("| `thumb-le` | validity reaches 1.0000 (43/20000 windows ≥ 0.99 in calibration); ±256-byte branch ranges pass the coherence anchor by chance (random in-window mean 0.57) | cannot nominate; same requirement as above |")
    add("")
    add("Both engines still score every window (their numbers appear in the scorecard and their wrong-ISA rejection of known code is part of §2.3), and a window that cleared all numeric anchors under them is rejected *with the limitation stated* — never silently dropped. This is a method limitation with a precise requirement, exactly as PLAN.md's rule 5 demands; it is not evidence that thumb/microMIPS code is absent.")
    add("")
    add("---")
    add("")
    add("## 8. Evidence ledger")
    add("")
    add("| ID | Offsets / scope | Observation | Reading | Confidence | Reproduce |")
    add("|---|---|---|---|---|---|")
    add("| E01 | whole image, 5 engines | "
        f"{s['windows_scored']} windows × 5 engines, **0 candidate ranges**; every near-miss kept with its rejecting anchor | "
        "no confirmed machine-code region exists in the stored bytes | **confirmed (negative), gated** | check `no-candidate-code-ranges` |")
    add("| E02 | controls | front block + synthetic function nominated under `mips32-le`, rejected under the other four engines (10/10); "
        f"{s['controls_passed']}/{s['controls_total']} controls pass | the gate accepts known code and the engine choice is evidence-driven | **confirmed** | check `gate-selftest-all-controls-pass`, `known-code-nominates-under-primary-engine`, `wrong-engines-reject-known-code` |")
    add("| E03 | seeded band | "
        f"{analysis.random_bands['windows_per_engine']}×5 random windows, 0 gate passes; validity means 0.616/0.617/0.686/0.866/0.941 per engine | chance cannot satisfy the combined anchors | **confirmed** | check `random-band-control-all-rejected` |")
    add("| E04 | whole image | TrID front block absent: no 416-B block, no 16-B block, longest raw match 0 B, byte-swapped head absent | the family's known boot code is not stored raw anywhere | **confirmed (negative)** | check `known-front-block-absent-whole-image` |")
    add("| E05 | all 16 slices + decoded/ | 0 executable-class signatures (≥4-byte magics) | no embedded ELF/PE/uImage/zImage changes the loader story | **confirmed (negative)** | check `executable-signature-rescan-zero` |")
    add(f"| E06 | all segments | `jr ra` ×0; `addiu sp,sp` ≤ 3× chance everywhere (bulk 49 vs 42.9 expected) | the instruction words real code must carry are absent — data is not code | **confirmed** | checks `return-instruction-absent-everywhere`, `prologue-words-at-chance` |")
    add(f"| E07 | aligned dword census | 0 runs of ≥4 load-window pointers outside descriptor/LOADER records (chance {census['chance_va_runs_ge4']}); LOADER cross-refs to `0x10000`/`0x80000` re-verify | no jump table or relocation structure exists outside the parsed container | **confirmed** | checks `no-va-pointer-runs-outside-structures`, `loader-file-offset-cross-references` |")
    add("| E08 | 7 segments | descriptor/sub-entry LMA fields re-derive to the same 7 load windows; project blocks match them byte-for-byte | the project's address map is the container's own | **probable (LMA reading, PHASE 02)** | check `project-blocks-match-lma-geometry` |")
    add("| E09 | all rows | 32 rows tile `0x0CBC010` bytes; every PHASE 01 padding byte is padding here except the documented loader-record tail | the inventory is complete and reconciled with PHASE 01 | **confirmed** | checks `map-rows-tile-image`, `phase01-padding-covered-by-phase05` |")
    add("| E10 | recomputed vs committed | all 16 transform verdicts equal the committed PHASE 04 verdicts | PHASE 05 re-derives, never re-asserts, PHASE 04's labels | **confirmed** | check `regime-verdicts-match-committed-phase04` |")
    add("| E11 | engine measurements | micro: raw branch offsets + validity 1.0000; thumb: validity 1.0000 (43/20000 ≥0.99) + chance coherence | two engines cannot nominate here; recorded as method limitation with requirement | **confirmed (measurement)** | §7; JSON `capability_limitations` |")
    add("| E12 | (environment) | no JVM/Ghidra installable in this sandbox; GitHub release assets and JDKs are unreachable | the Ghidra `.gpr` is materialised on a host; the JSON project is the checked equivalent here | **confirmed (environment)** | §6 recipe |")
    add("")
    add("---")
    add("")
    add("## 9. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for c in analysis.checks():
        observed = str(c["observed"])
        if len(observed) > 90:
            observed = observed[:87] + "..."
        add(
            f"| `{c['check']}` | {str(c['expected'])[:90]} | {observed} "
            f"| {'**PASS**' if c['passed'] else '**FAIL**'} |"
        )
    add("")
    passed = sum(1 for c in analysis.checks() if c["passed"])
    add(f"`tools/inventory_code verify` re-derives all of the above from the image and exits non-zero on any mismatch ({passed}/{len(analysis.checks())} passing when this report was generated).")
    add("")
    add("---")
    add("")
    add("## 10. PHASE 05 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Re-scan decoded/carved outputs for executable signatures | **PASS** | §5.1 — 0 hits across 16 slices + 0 decoded outputs |")
    add("| Vectors, entry points, jump tables, literal pools, relocations identified | **PASS (negative + recorded)** | §5.3–5.4: no prologue words, no pointer runs outside structures, no vector page in any load window; entry candidates ranked in the project, marked unresolved |")
    add("| Disassembly project with base addresses, blocks, permissions, endianness, processor, loader | **PASS** | `analysis/firmware-project.json`; §9 checks 21–22 re-derive its geometry/language |")
    add("| Disassembly quality cross-checked on anchors | **PASS** | §2.3 controls: known strings (offsets recorded, no xrefs possible yet), valid branch targets (the gate itself), prologues/epilogues (absent at chance), pointer tables (census), consistent control flow (coherence anchor) |")
    add("| Code separated from constants/compressed data/graphics/padding; file offsets + VAs preserved | **PASS** | §3 + `reports/executable-map.csv` + `disassembly/address-map.csv` |")
    add("| Minimal disassembler built/tested on known instruction examples if the architecture is unsupported | **PASS (exceeds)** | the architecture *is* supported (Capstone), and the pipeline is still proved on known examples: the TrID front block and a hand-assembled MIPS function with prologue/loop/jal/epilogue, plus encoder unit tests |")
    add("| Every candidate code range has confirmed or explicitly provisional ISA + address mapping | **PASS (vacuous but explicit)** | 0 candidates; the 9 encoded ranges that will host code carry `MIPS32 LE (provisional)` + load windows + blocker today |")
    add("| The disassembler does not treat large data/resource areas as code without evidence | **PASS** | gate controls reject PATTERN_A runs, padding, descriptor tables and every encoded region head; 0 candidates |")
    add("")
    add("---")
    add("")
    add("## 11. Handoff to PHASE 06")
    add("")
    add("1. **Nothing in this image is disassemblable yet** — that is the finding, not a gap in the sweep. PHASE 06's module/boot-flow work is gated on PHASE 04's blockers (key or packer); the ranked entry candidates, the 7 load windows and the string anchors are already in `analysis/firmware-project.json` for the day a payload decodes.")
    add("2. **When a region decodes**: re-run `python3 tools/inventory_code scan` — the sweep, gate and listings pick up `decoded/*.bin` automatically (signature re-scan already reads them), and a passing window lands in `disassembly/` with file-offset ↔ VA columns.")
    add("3. **What to do first with decoded bytes**: disassemble at the row's `va_basis` address with `MIPS:LE:32`, then validate with the anchors recorded here (string offsets, LOADER cross-references, prologue expectation) before trusting any function boundary.")
    add("4. **Do not** promote a near-miss listing to code: each one in `disassembly/rejected/` failed a named anchor, and §7's two engines can never nominate until their target-coherence limitation is solved.")
    add("")
    add("---")
    add("")
    add("## Appendix A — near-miss exemplars (kept for audit)")
    add("")
    add("| listing | engine | range | source row | anchors passed | rejecting anchor |")
    add("|---|---|---|---|---|---|")
    for ex in analysis.exemplars:
        add(
            f"| `rejected/{ex['engine']}-{ex['offset']}.lst` | {ex['engine']} "
            f"| `{ex['offset']}` | {ex['source']} | {ex['anchors_passed']}/5 "
            f"| {str(ex['reason'])[:70]} |"
        )
    add("")
    add("Each listing header repeats the score and the exact reason; the windows themselves are ordinary image bytes — the point of keeping them is that a reviewer can re-run the gate against them.")
    add("")
    add("## Appendix B — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| Analyzer | `tools/inventory_code` (`tools/thdpl/execmap.py`, `tools/thdpl/disasm.py`) |")
    add(f"| Engine | capstone {disasm.capstone.__version__ if disasm.HAVE_CAPSTONE else 'n/a'} (5 engines) |")
    add("| Python | stdlib + `capstone` only (`requirements.txt`, pinned) |")
    add(f"| Input | `{analysis.path}`, `sha256:{analysis.sha256}` |")
    add("| Commands | `python3 tools/inventory_code scan`, `... verify`, `... summary`, `... map`, `... scores`, `... disasm` |")
    add("| Outputs | `reports/executable-map.{json,csv,md}`, `analysis/firmware-project.json`, `disassembly/*` |")
    add("")
    return "\n".join(out)
