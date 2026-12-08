"""Byte-accurate region map for PHASE 01 (PLAN.md).

The region map partitions the whole firmware image into contiguous,
non-overlapping regions so that *every* file offset belongs to a
documented range -- even when the range is labelled ``unknown`` or
``opaque-payload``. Construction is driven by measured boundaries
(header offsets, FF/zero runs, metadata anchors, trailer start,
repeated-block runs), never by hard-coded offsets: if the image
changes, the boundaries move with it and the coverage validator
fails loudly instead of silently mislabelling bytes.

Region types (controlled vocabulary)
------------------------------------
``block-header``
    Inner block header + section table + footer (``[header, FF)``).
``sphe-header``
    Outer ``SPHE15`` header (256 bytes).
``opaque-payload``
    High-entropy payload bytes. Content type (compressed /
    encrypted / code / data) is *unresolved* in PHASE 01.
``erased-padding-ff``
    Maximal ``0xFF`` run (erased-flash / padding interpretation is
    ``probable``; the bytes themselves are ``confirmed``).
``zero-padding``
    Maximal ``0x00`` run (padding interpretation ``probable``).
``metadata-block``
    77-byte upgrade-metadata block (two identical copies).
``repeated-block-run``
    Contiguous run of one repeated 16-byte block inside a payload.
``trailer``
    Final 16 bytes (``00*8 + "!BCV" + CRC32-BE``).
``unknown``
    Fallback for any byte not otherwise classified. A correct map
    for this image contains no ``unknown`` regions; the type exists
    so the validator can prove completeness rather than assume it.
"""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass

from .container import (
    CONFIRMED,
    PROBABLE,
    UNRESOLVED,
    TRAILER_SIZE,
)
from .scan import Run

# Region type vocabulary (see module docstring).
TYPE_BLOCK_HEADER = "block-header"
TYPE_SPHE_HEADER = "sphe-header"
TYPE_OPAQUE_PAYLOAD = "opaque-payload"
TYPE_FF_PADDING = "erased-padding-ff"
TYPE_ZERO_PADDING = "zero-padding"
TYPE_METADATA = "metadata-block"
TYPE_REPEATED = "repeated-block-run"
TYPE_TRAILER = "trailer"
TYPE_UNKNOWN = "unknown"

REGION_TYPES: tuple[str, ...] = (
    TYPE_BLOCK_HEADER,
    TYPE_SPHE_HEADER,
    TYPE_OPAQUE_PAYLOAD,
    TYPE_FF_PADDING,
    TYPE_ZERO_PADDING,
    TYPE_METADATA,
    TYPE_REPEATED,
    TYPE_TRAILER,
    TYPE_UNKNOWN,
)


@dataclass(frozen=True)
class Region:
    """One contiguous, documented byte range ``[start, end)``."""

    region_id: str
    start: int
    end: int
    region_type: str
    confidence: str
    notes: str
    sha256: str = ""

    @property
    def length(self) -> int:
        return self.end - self.start

    def as_dict(self) -> dict[str, object]:
        return {
            "id": self.region_id,
            "start": self.start,
            "start_hex": f"0x{self.start:X}",
            "end": self.end,
            "end_hex": f"0x{self.end:X}",
            "length": self.length,
            "length_hex": f"0x{self.length:X}",
            "type": self.region_type,
            "confidence": self.confidence,
            "notes": self.notes,
            "sha256": self.sha256,
        }


def _sha256(data: bytes, start: int, end: int) -> str:
    return hashlib.sha256(data[start:end]).hexdigest()


def build_regions(
    data: bytes,
    *,
    sphe_offset: int,
    header_offsets: list[int],
    payload_starts: dict[int, int],
    ff_runs: list[Run],
    zero_runs: list[Run],
    metadata_spans: list[tuple[int, int]],
    repeated_runs: list[tuple[int, int, str, int]],
) -> list[Region]:
    """Partition ``data`` into regions from measured boundaries.

    Args:
        data: whole image bytes (read-only).
        sphe_offset: offset of the ``SPHE15`` magic.
        header_offsets: sorted inner-header offsets (measured).
        payload_starts: ``{header_offset: payload_start}`` (measured
            from each header's +0x10 LE field, verified against FF ends).
        ff_runs / zero_runs: maximal runs (measured, >= 256 bytes) plus
            header-derived ``0xFF`` padding runs (shorter, from +0x14).
        metadata_spans: ``[(start, end), ...]`` metadata blocks (measured).
        repeated_runs: ``[(start, end, block_hex, repeats), ...]``.

    Returns regions sorted by start, covering ``[0, len(data))``
    exactly. Raises ``ValueError`` if the inputs are inconsistent
    (e.g. a payload start that does not follow its header).
    """
    size = len(data)
    trailer_start = size - TRAILER_SIZE

    # --- Collect labelled spans, then split payloads at inner boundaries. ---
    spans: list[tuple[int, int, str, str, str]] = []  # start, end, type, confidence, notes

    # Inner headers: [header, FF-start) is header+table+footer; the FF
    # padding that follows (ending at payload_start) is a separate
    # region from ff_runs. The header end is derived as the start of
    # the FF run that ends at payload_start, falling back to
    # payload_start itself when no such run exists.
    ff_by_end = {run.end: run for run in ff_runs}
    for header in header_offsets:
        payload_start = payload_starts[header]
        if not (header < payload_start <= size):
            raise ValueError(f"header at {header:#x} has invalid payload start {payload_start:#x}")
        following_ff = ff_by_end.get(payload_start)
        header_end = following_ff.start if following_ff is not None else payload_start
        if not (header < header_end <= payload_start):
            raise ValueError(f"header at {header:#x} has invalid header end {header_end:#x}")
        spans.append(
            (
                header,
                header_end,
                TYPE_BLOCK_HEADER,
                PROBABLE,
                f"inner block header + section table (fixed 0x20 + 0x1C-stride entries); "
                f"field semantics unresolved, chain/payload-start tested (see container tests)",
            )
        )

    # SPHE header: 256 bytes [sphe, metadata_b) where metadata_b is the
    # second metadata span start, or [sphe, trailer) if metadata missing.
    metadata_b_start = metadata_spans[1][0] if len(metadata_spans) >= 2 else trailer_start
    spans.append(
        (
            sphe_offset,
            metadata_b_start,
            TYPE_SPHE_HEADER,
            PROBABLE,
            "SPHE15 outer header (magic + length field + opaque table + zero padding + u32 at +0xFC); "
            "length-field LE reading tested exact, other fields unresolved",
        )
    )

    for start, end in metadata_spans:
        spans.append(
            (
                start,
                end,
                TYPE_METADATA,
                CONFIRMED,
                "upgrade-metadata block (K + tftp URL + demo_1500 + demo_1500@sunmedia, NUL-terminated); "
                "two copies byte-identical, role unresolved",
            )
        )

    for run in ff_runs:
        spans.append(
            (
                run.start,
                run.end,
                TYPE_FF_PADDING,
                CONFIRMED,
                "maximal 0xFF run; erased/padding interpretation probable (bytes confirmed)",
            )
        )
    for run in zero_runs:
        spans.append(
            (
                run.start,
                run.end,
                TYPE_ZERO_PADDING,
                CONFIRMED,
                "maximal 0x00 run; padding interpretation probable (bytes confirmed)",
            )
        )

    for start, end, block_hex, repeats in repeated_runs:
        spans.append(
            (
                start,
                end,
                TYPE_REPEATED,
                CONFIRMED,
                f"contiguous run of {repeats} repeats of 16-byte block {block_hex}; role unresolved",
            )
        )

    spans.append(
        (
            trailer_start,
            size,
            TYPE_TRAILER,
            CONFIRMED,
            "16-byte trailer: 8 zero bytes + '!BCV' + CRC32-BE over [0, trailer); CRC verified",
        )
    )

    # --- Resolve overlaps: labelled spans win; payload fills the rest. ---
    # Sort labelled spans by start; payload is everything not covered.
    labelled = sorted(spans, key=lambda item: (item[0], item[1]))
    # Validate labelled spans do not overlap each other.
    for previous, current in zip(labelled, labelled[1:]):
        if current[0] < previous[1]:
            raise ValueError(
                f"labelled spans overlap: [{previous[0]:#x},{previous[1]:#x}) "
                f"and [{current[0]:#x},{current[1]:#x})"
            )

    regions: list[Region] = []
    cursor = 0
    for start, end, region_type, confidence, notes in labelled:
        if start > cursor:
            regions.append(
                Region(
                    region_id="",
                    start=cursor,
                    end=start,
                    region_type=TYPE_OPAQUE_PAYLOAD,
                    confidence=UNRESOLVED,
                    notes="high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run)",
                    sha256=_sha256(data, cursor, start),
                )
            )
        regions.append(
            Region(
                region_id="",
                start=start,
                end=end,
                region_type=region_type,
                confidence=confidence,
                notes=notes,
                sha256=_sha256(data, start, end),
            )
        )
        cursor = end
    if cursor < size:
        regions.append(
            Region(
                region_id="",
                start=cursor,
                end=size,
                region_type=TYPE_OPAQUE_PAYLOAD,
                confidence=UNRESOLVED,
                notes="high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run)",
                sha256=_sha256(data, cursor, size),
            )
        )

    # Assign stable IDs in file order.
    regions = [
        Region(
            region_id=f"R{index:02d}",
            start=region.start,
            end=region.end,
            region_type=region.region_type,
            confidence=region.confidence,
            notes=region.notes,
            sha256=region.sha256,
        )
        for index, region in enumerate(regions)
    ]
    return regions


def validate_coverage(regions: list[Region], size: int) -> dict[str, object]:
    """Validate that ``regions`` partition ``[0, size)`` exactly.

    Returns a JSON-ready report with ``valid`` True only when the
    regions are sorted, contiguous, non-overlapping and cover every
    byte. Gaps and overlaps are listed explicitly (empty when valid).
    """
    ordered = sorted(regions, key=lambda region: region.start)
    gaps: list[dict[str, object]] = []
    overlaps: list[dict[str, object]] = []
    cursor = 0
    for region in ordered:
        if region.start > cursor:
            gaps.append({"start_hex": f"0x{cursor:X}", "end_hex": f"0x{region.start:X}", "length": region.start - cursor})
        elif region.start < cursor:
            overlaps.append({"start_hex": f"0x{region.start:X}", "end_hex": f"0x{region.end:X}", "previous_end_hex": f"0x{cursor:X}"})
        cursor = max(cursor, region.end)
    if cursor < size:
        gaps.append({"start_hex": f"0x{cursor:X}", "end_hex": f"0x{size:X}", "length": size - cursor})
    elif cursor > size:
        overlaps.append({"start_hex": f"0x{size:X}", "end_hex": f"0x{cursor:X}", "previous_end_hex": f"0x{cursor:X}"})
    total = sum(region.length for region in ordered)
    return {
        "valid": not gaps and not overlaps and total == size and bool(ordered),
        "size": size,
        "size_hex": f"0x{size:X}",
        "region_count": len(ordered),
        "bytes_covered": total,
        "gaps": gaps,
        "overlaps": overlaps,
    }


def render_csv(regions: list[Region]) -> str:
    """Render the region map as CSV (one row per region, file order)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["id", "start_hex", "end_hex", "length", "type", "confidence", "notes", "sha256"])
    for region in sorted(regions, key=lambda item: item.start):
        writer.writerow(
            [
                region.region_id,
                f"0x{region.start:X}",
                f"0x{region.end:X}",
                region.length,
                region.region_type,
                region.confidence,
                region.notes,
                region.sha256,
            ]
        )
    return buffer.getvalue()


def render_visual_map(regions: list[Region], size: int, width: int = 100) -> str:
    """Render a proportional ASCII visual map of the whole file.

    Each character represents ``size / width`` bytes (rounded up).
    Letters: ``H`` block-header, ``S`` SPHE header, ``P`` opaque
    payload, ``F`` 0xFF padding, ``Z`` zero padding, ``M`` metadata,
    ``R`` repeated-block run, ``T`` trailer, ``?`` unknown. The map
    is proportional by bytes, so the 12 MB payload dominates and the
    16-byte trailer is invisible at this scale -- the trailer is
    therefore also listed explicitly below the bar.
    """
    letters = {
        TYPE_BLOCK_HEADER: "H",
        TYPE_SPHE_HEADER: "S",
        TYPE_OPAQUE_PAYLOAD: "P",
        TYPE_FF_PADDING: "F",
        TYPE_ZERO_PADDING: "Z",
        TYPE_METADATA: "M",
        TYPE_REPEATED: "R",
        TYPE_TRAILER: "T",
        TYPE_UNKNOWN: "?",
    }
    if size <= 0 or width < 1:
        return "(empty image)"
    chars: list[str] = []
    for column in range(width):
        byte_offset = (column * size) // width
        letter = "?"
        for region in regions:
            if region.start <= byte_offset < region.end:
                letter = letters.get(region.region_type, "?")
                break
        chars.append(letter)
    bar = "".join(chars)
    lines = [
        f"visual region map (proportional by bytes, {width} chars, 1 char ~= {size / width:,.0f} bytes):",
        f"  {bar}",
        "  H=block-header S=SPHE-header P=opaque-payload F=0xFF-padding Z=zero-padding",
        "  M=metadata R=repeated-run T=trailer ?=unknown",
        "  (trailer is 16 bytes and invisible at this scale; see region table)",
    ]
    return "\n".join(lines)


def render_markdown_table(regions: list[Region]) -> str:
    """Render the region map as a Markdown table."""
    lines = [
        "| ID | Start | End | Length | Type | Confidence |",
        "|---|---|---|---|---|---|",
    ]
    for region in sorted(regions, key=lambda item: item.start):
        lines.append(
            f"| {region.region_id} | `0x{region.start:X}` | `0x{region.end:X}` | "
            f"{region.length:,} (`0x{region.length:X}`) | `{region.region_type}` | {region.confidence} |"
        )
    return "\n".join(lines)
