"""Read-only structural scan for the Troy HD Platinum v1.3.0 image.

This module records byte-level observations only. It deliberately does not
extract, transform, or assign executable semantics to any region.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zlib
from pathlib import Path
from typing import Any

SCHEMA = "thdpl/region-map/v1"
MIN_FILL_RUN = 64

# Exact byte strings observed/required by PHASE 01. Overlap is intentional:
# for example, ``demo_1500`` also occurs at the start of the longer identity.
MARKERS: tuple[tuple[str, bytes], ...] = (
    ("sphe15", b"SPHE15"),
    ("upgrade_uri", b"tftp://cdtftp01/user name/rom_net_upgrade.bin"),
    ("upgrade_filename", b"rom_net_upgrade.bin"),
    ("demo_token", b"demo_1500"),
    ("sunmedia_identity", b"demo_1500@sunmedia"),
    ("footer_ascii", b"!BCVS"),
)


def _all_offsets(data: bytes, needle: bytes) -> list[int]:
    offsets: list[int] = []
    start = 0
    while True:
        found = data.find(needle, start)
        if found < 0:
            return offsets
        offsets.append(found)
        start = found + 1


def _fill_runs(data: bytes, minimum: int = MIN_FILL_RUN) -> list[dict[str, Any]]:
    pattern = re.compile(rb"\x00{" + str(minimum).encode() + rb",}|\xff{" + str(minimum).encode() + rb",}")
    runs = []
    for match in pattern.finditer(data):
        value = match.group(0)[0]
        runs.append({
            "start": match.start(),
            "end": match.end(),
            "length": match.end() - match.start(),
            "byte": f"0x{value:02x}",
            "interpretation": "zero-filled run" if value == 0 else "0xff-filled run",
            "confidence": "confirmed bytes; padding/reserved semantics unresolved",
        })
    return runs


def _nul_strings(data: bytes, start: int, max_bytes: int = 256) -> list[dict[str, Any]]:
    """Read consecutive NUL-terminated ASCII-like fields without guessing layout."""
    fields: list[dict[str, Any]] = []
    pos = start
    limit = min(len(data), start + max_bytes)
    while pos < limit:
        end = data.find(b"\x00", pos, limit)
        if end < 0:
            break
        raw = data[pos:end]
        if not raw or any(byte < 0x20 or byte > 0x7e for byte in raw):
            break
        fields.append({
            "start": pos,
            "end": end + 1,
            "length": end + 1 - pos,
            "text": raw.decode("ascii"),
            "terminator": "NUL",
        })
        pos = end + 1
        if pos >= len(data) or data[pos] == 0xff:
            break
    return fields


def _candidate_header(data: bytes, header_offset: int) -> dict[str, Any]:
    header_end = min(len(data), header_offset + 0x100)
    tests: dict[str, Any] = {}
    field_offset = header_offset + 0x0c
    field = data[field_offset:field_offset + 4]
    if len(field) == 4:
        interpretations = {}
        for endian in ("little", "big"):
            value = int.from_bytes(field, endian)
            candidate_start = 0x80000
            candidate_end = candidate_start + value
            interpretations[endian] = {
                "value": value,
                "value_hex": f"0x{value:08x}",
                "candidate_base": candidate_start,
                "candidate_end": candidate_end,
                "candidate_end_hex": f"0x{candidate_end:x}",
                "within_file_bounds": 0 <= candidate_start <= candidate_end <= len(data),
                "ends_at_header_marker": candidate_end == header_offset,
                "end_alignment": {
                    str(alignment): candidate_end % alignment == 0
                    for alignment in (16, 512, 4096, 65536)
                },
            }
        tests["word_at_header_plus_0x0c"] = {
            "file_offset": field_offset,
            "raw_hex": field.hex(" "),
            "interpretations_using_candidate_base_0x80000": interpretations,
            "conclusion": (
                "little-endian value exactly spans 0x80000 to the SPHE15 marker; "
                "this is a strong boundary relationship but does not establish field semantics"
            ),
        }
    candidate_timestamp = None
    timestamp_bytes = data[header_offset + 0x10:header_offset + 0x18]
    if len(timestamp_bytes) == 8:
        year = int.from_bytes(timestamp_bytes[:2], "little")
        month, day, hour, minute, second, trailing = timestamp_bytes[2:]
        date_time_fields_valid = (
            1 <= year <= 9999 and 1 <= month <= 12 and 0 <= hour <= 23
            and 0 <= minute <= 59 and 0 <= second <= 59
        )
        # Validate calendar day without treating the field as a timestamp.
        import calendar
        date_time_fields_valid = (
            date_time_fields_valid and 1 <= day <= calendar.monthrange(year, month)[1]
        )
        candidate_timestamp = {
            "file_offset": header_offset + 0x10,
            "raw_hex": timestamp_bytes.hex(" "),
            "candidate_encoding": "uint16 little-endian year, then month/day/hour/minute/second bytes, trailing byte",
            "candidate_fields": {
                "year": year, "month": month, "day": day, "hour": hour,
                "minute": minute, "second": second, "trailing_byte": trailing,
            },
            "calendar_fields_valid": date_time_fields_valid,
            "assessment": "plausible packed date/time byte pattern only; timezone, trailing byte, and semantics are unresolved",
        }
    words = []
    for relative in range(0x08, min(0x40, header_end - header_offset), 4):
        raw = data[header_offset + relative:header_offset + relative + 4]
        if len(raw) != 4:
            continue
        words.append({
            "relative_offset": relative,
            "file_offset": header_offset + relative,
            "raw_hex": raw.hex(" "),
            "uint32_le": int.from_bytes(raw, "little"),
            "uint32_be": int.from_bytes(raw, "big"),
        })
    flags_bytes = data[header_offset + 0x06:header_offset + 0x08]
    checksum_bytes = data[header_offset + 0x08:header_offset + 0x0c]
    return {
        "start": header_offset,
        "end": header_end,
        "length": header_end - header_offset,
        "boundary_basis": "SPHE15 at start; secondary metadata begins at +0x100",
        "semantics": "header-like observed window; field meanings unresolved",
        "leading_field_candidates": {
            "plus_0x06": {
                "raw_hex": flags_bytes.hex(" "),
                "uint16_le": int.from_bytes(flags_bytes, "little") if len(flags_bytes) == 2 else None,
                "uint16_be": int.from_bytes(flags_bytes, "big") if len(flags_bytes) == 2 else None,
                "assessment": "possible flags/version/reserved field; no type assigned",
            },
            "plus_0x08": {
                "raw_hex": checksum_bytes.hex(" "),
                "uint32_le": int.from_bytes(checksum_bytes, "little") if len(checksum_bytes) == 4 else None,
                "uint32_be": int.from_bytes(checksum_bytes, "big") if len(checksum_bytes) == 4 else None,
                "assessment": "candidate checksum or identifier bytes; not validated as a checksum",
            },
        },
        "candidate_timestamp": candidate_timestamp,
        "word_scan": words,
        "candidate_field_tests": tests,
    }


def _metadata_comparison(data: bytes) -> dict[str, Any]:
    starts = [0x7f01c, 0xcba100]
    parsed = [_nul_strings(data, start) for start in starts]
    # Include the leading single-byte K field at the earlier offset. The second
    # record uses the same relative field placement.
    raw_records = []
    for start, fields in zip(starts, parsed):
        end = fields[-1]["end"] if fields else start
        raw_records.append({
            "start": start,
            "end": end,
            "length": end - start,
            "fields": fields,
            "raw_hex": data[start:end].hex(),
        })
    first, second = raw_records
    same_size = first["length"] == second["length"]
    byte_identical = same_size and first["raw_hex"] == second["raw_hex"]
    field_comparison = []
    field_count = max(len(first["fields"]), len(second["fields"]))
    for index in range(field_count):
        a = first["fields"][index] if index < len(first["fields"]) else None
        b = second["fields"][index] if index < len(second["fields"]) else None
        field_comparison.append({
            "index": index,
            "first_offset": a["start"] if a else None,
            "second_offset": b["start"] if b else None,
            "relative_offsets_match": bool(a and b and a["start"] - starts[0] == b["start"] - starts[1]),
            "first_text": a["text"] if a else None,
            "second_text": b["text"] if b else None,
            "same_text": bool(a and b and a["text"] == b["text"]),
        })
    return {
        "records": raw_records,
        "fields": field_comparison,
        "same_length": same_size,
        "byte_identical": byte_identical,
        "interpretation": "the sampled NUL-terminated fields are compared byte-for-byte; duplication does not establish purpose",
    }


def _visual_map(spans: list[tuple[int, int, str]], file_size: int, bucket_size: int = 0x10000) -> dict[str, Any]:
    """Coarse whole-file glyph map; exact extents remain in the region table."""
    priorities = (
        ("candidate-header-window", "H"),
        ("metadata-record:", "M"),
        ("candidate-trailer-window", "T"),
        ("fill-run:0xff", "F"),
        ("fill-run:0x00", "0"),
        ("marker:", "*"),
    )
    buckets = []
    for start in range(0, file_size, bucket_size):
        end = min(file_size, start + bucket_size)
        labels = sorted({label for left, right, label in spans if left < end and right > start})
        symbol = "?"
        for prefix, glyph in priorities:
            if any(label == prefix or label.startswith(prefix) for label in labels):
                symbol = glyph
                break
        buckets.append({"start": start, "end": end, "symbol": symbol, "labels": labels})
    return {
        "bucket_size": bucket_size,
        "legend": {
            "H": "header-like observed window", "M": "repeated metadata fields",
            "T": "final 16-byte trailer window", "F": "0xff fill run",
            "0": "zero-filled run", "*": "marker only", "?": "no observed label",
        },
        "buckets": buckets,
        "note": "Coarse view only: a bucket is marked by the highest-priority observed span that overlaps it; consult the exact half-open intervals in region-map.csv/json.",
    }


def _alignment_report(offsets: list[int], file_size: int) -> dict[str, Any]:
    entries = []
    for offset in sorted(set(offsets)):
        entries.append({
            "offset": offset,
            "offset_hex": f"0x{offset:x}",
            "residues": {str(a): offset % a for a in (16, 512, 4096, 65536)},
            "distance_to_previous_boundary": {
                str(a): offset % a for a in (16, 512, 4096, 65536)
            },
            "distance_to_next_boundary": {
                str(a): (a - offset % a) % a for a in (16, 512, 4096, 65536)
            },
        })
    return {
        "tested_alignments": [16, 512, 4096, 65536],
        "file_size": file_size,
        "file_size_residues": {str(a): file_size % a for a in (16, 512, 4096, 65536)},
        "observed_offsets": entries,
        "method": "arithmetic boundary/residue analysis; not a claim that every aligned block is a section",
    }


def build_scan(data: bytes, *, input_path: str, input_sha256: str) -> dict[str, Any]:
    """Build complete observed findings and a gap-free region partition."""
    size = len(data)
    marker_hits: list[dict[str, Any]] = []
    for name, needle in MARKERS:
        for offset in _all_offsets(data, needle):
            marker_hits.append({
                "name": name,
                "offset": offset,
                "offset_hex": f"0x{offset:x}",
                "length": len(needle),
                "end": offset + len(needle),
                "bytes_hex": needle.hex(" "),
                "ascii": needle.decode("ascii"),
            })
    marker_hits.sort(key=lambda hit: (hit["offset"], hit["name"]))

    runs = _fill_runs(data)
    sphe_hits = [item["offset"] for item in marker_hits if item["name"] == "sphe15"]
    header_offset = sphe_hits[-1] if sphe_hits else None
    header = _candidate_header(data, header_offset) if header_offset is not None else None
    metadata = _metadata_comparison(data)

    footer_start = max(0, size - 16)
    footer = {
        "start": footer_start,
        "end": size,
        "length": size - footer_start,
        "raw_hex": data[footer_start:].hex(" "),
        "zero_prefix_length": len(data[footer_start:]) - len(data[footer_start:].lstrip(b"\x00")),
        "ascii_marker_offsets": _all_offsets(data[footer_start:], b"!BCVS"),
        "trailing_8_bytes": data[-8:].hex(" ") if size >= 8 else data.hex(" "),
        "trailing_8_as_u64_le": int.from_bytes(data[-8:], "little") if size >= 8 else None,
        "trailing_8_as_u64_be": int.from_bytes(data[-8:], "big") if size >= 8 else None,
        "interpretation": "observed trailer bytes; checksum/footer purpose unresolved",
    }

    checksum_ranges = [
        ("whole_file", 0, size),
        ("whole_file_excluding_last_4", 0, max(0, size - 4)),
        ("whole_file_excluding_last_8", 0, max(0, size - 8)),
    ]
    if header_offset is not None and 0x80000 <= header_offset <= size:
        checksum_ranges.append(("candidate_0x80000_to_header", 0x80000, header_offset))
        checksum_ranges.append(("header_to_trailer", header_offset, footer_start))
    checksum_results = []
    for name, start, end in checksum_ranges:
        sample = data[start:end]
        checksum_results.append({
            "range_name": name,
            "start": start,
            "end": end,
            "length": end - start,
            "crc32": f"0x{zlib.crc32(sample) & 0xffffffff:08x}",
            "adler32": f"0x{zlib.adler32(sample) & 0xffffffff:08x}",
        })
    observed_checksum_words = {}
    if header is not None:
        observed = data[header["start"] + 8:header["start"] + 12]
        if len(observed) == 4:
            observed_checksum_words["header_plus_0x08"] = {
                "raw_hex": observed.hex(" "),
                "uint32_le": f"0x{int.from_bytes(observed, 'little'):08x}",
                "uint32_be": f"0x{int.from_bytes(observed, 'big'):08x}",
            }
    if size >= 4:
        observed = data[-4:]
        observed_checksum_words["final_4_bytes"] = {
            "raw_hex": observed.hex(" "),
            "uint32_le": f"0x{int.from_bytes(observed, 'little'):08x}",
            "uint32_be": f"0x{int.from_bytes(observed, 'big'):08x}",
        }
    for candidate in observed_checksum_words.values():
        candidate_values = {candidate["uint32_le"], candidate["uint32_be"]}
        candidate["matches_tested_crc32"] = any(item["crc32"] in candidate_values for item in checksum_results)
        candidate["matches_tested_adler32"] = any(item["adler32"] in candidate_values for item in checksum_results)
    checksum_analysis = {
        "algorithms_tested": ["CRC-32 (zlib standard parameters)", "Adler-32"],
        "ranges_tested": checksum_results,
        "observed_words": observed_checksum_words,
        "assessment": "Only the listed candidate ranges/algorithms/endian interpretations were tested; a non-match does not rule out custom checksums or another protected field layout.",
    }

    # Evidence spans annotate the partition; labels never replace the raw facts.
    spans: list[tuple[int, int, str]] = []
    for run in runs:
        spans.append((run["start"], run["end"], f"fill-run:{run['byte']}"))
    for hit in marker_hits:
        spans.append((hit["offset"], hit["end"], f"marker:{hit['name']}"))
    if header is not None:
        spans.append((header["start"], header["end"], "candidate-header-window"))
    for record, label in zip(metadata["records"], ("metadata-record:0", "metadata-record:1")):
        if record["length"] > 0:
            spans.append((record["start"], record["end"], label))
    if footer["length"]:
        spans.append((footer["start"], footer["end"], "candidate-trailer-window"))

    visual_map = _visual_map(spans, size)
    boundaries = {0, size}
    for start, end, _ in spans:
        boundaries.add(max(0, min(size, start)))
        boundaries.add(max(0, min(size, end)))
    ordered = sorted(boundaries)
    regions: list[dict[str, Any]] = []
    for start, end in zip(ordered, ordered[1:]):
        if end <= start:
            continue
        labels = sorted({label for a, b, label in spans if a <= start and end <= b})
        regions.append({
            "start": start,
            "end": end,
            "length": end - start,
            "start_hex": f"0x{start:x}",
            "end_hex_exclusive": f"0x{end:x}",
            "classification": "observed evidence span(s)" if labels else "unknown / not classified",
            "labels": labels,
        })

    alignment_offsets = [0, size]
    alignment_offsets.extend(hit["offset"] for hit in marker_hits)
    alignment_offsets.extend(hit["end"] for hit in marker_hits)
    alignment_offsets.extend(value for run in runs for value in (run["start"], run["end"]))
    if header:
        alignment_offsets.extend((header["start"], header["end"]))
    for record in metadata["records"]:
        alignment_offsets.extend((record["start"], record["end"]))
    alignment_offsets.extend((footer_start, size))

    header_tests = header["candidate_field_tests"].get("word_at_header_plus_0x0c") if header else None
    candidate_relationship = None
    if header_tests:
        le = header_tests["interpretations_using_candidate_base_0x80000"]["little"]
        be = header_tests["interpretations_using_candidate_base_0x80000"]["big"]
        candidate_relationship = {
            "candidate_start": 0x80000,
            "candidate_start_hex": "0x80000",
            "header_offset": header["start"],
            "header_offset_hex": f"0x{header['start']:x}",
            "little_endian_length": le["value"],
            "little_endian_length_hex": le["value_hex"],
            "little_endian_end": le["candidate_end"],
            "little_endian_reaches_header": le["ends_at_header_marker"],
            "little_endian_in_bounds": le["within_file_bounds"],
            "big_endian_length": be["value"],
            "big_endian_length_hex": be["value_hex"],
            "big_endian_end": be["candidate_end"],
            "big_endian_reaches_header": be["ends_at_header_marker"],
            "big_endian_in_bounds": be["within_file_bounds"],
            "header_to_file_end": size - header["start"],
            "header_to_trailer_start": footer_start - header["start"],
            "file_end_after_candidate_end": size - le["candidate_end"],
            "assessment": "LE arithmetic aligns exactly with the marker; region purpose and length-field semantics remain hypotheses pending independent structural/checksum validation",
        }

    return {
        "schema": SCHEMA,
        "phase": "01",
        "input": {
            "path": input_path,
            "size_bytes": size,
            "size_hex": f"0x{size:x}",
            "sha256": input_sha256,
            "read_only_policy": "input is opened for reading only; no transformation or write is performed",
        },
        "scan_parameters": {
            "fill_run_minimum_bytes": MIN_FILL_RUN,
            "fill_run_bytes": ["0x00", "0xff"],
            "marker_match": "exact byte-string search; overlapping matches retained",
            "region_convention": "half-open [start, end); regions form a gap-free, non-overlapping partition of the full input",
        },
        "markers": marker_hits,
        "fill_runs": runs,
        "header": header,
        "candidate_payload_relationship": candidate_relationship,
        "metadata_comparison": metadata,
        "trailer": footer,
        "checksum_analysis": checksum_analysis,
        "alignment_analysis": _alignment_report(alignment_offsets, size),
        "visual_map": visual_map,
        "regions": regions,
        "coverage": {
            "covered_bytes": sum(region["length"] for region in regions),
            "file_bytes": size,
            "gap_free": sum(region["length"] for region in regions) == size
            and (not regions or (regions[0]["start"] == 0 and regions[-1]["end"] == size)),
            "unknown_bytes": sum(region["length"] for region in regions if not region["labels"]),
        },
    }


def render_csv(scan: dict[str, Any]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["start", "end_exclusive", "length", "classification", "labels"])
    for region in scan["regions"]:
        writer.writerow([
            f"0x{region['start']:x}",
            f"0x{region['end']:x}",
            region["length"],
            region["classification"],
            ";".join(region["labels"]),
        ])
    return output.getvalue()


def render_markdown(scan: dict[str, Any]) -> str:
    inp = scan["input"]
    markers = scan["markers"]
    runs = scan["fill_runs"]
    meta = scan["metadata_comparison"]
    relationship = scan["candidate_payload_relationship"]
    header = scan["header"]
    trailer = scan["trailer"]
    checksum = scan["checksum_analysis"]
    visual = scan["visual_map"]
    lines = [
        "# PHASE 01 — Container and byte-region analysis",
        "",
        f"**Input:** `{inp['path']}`<br>",
        f"**Size:** {inp['size_bytes']:,} bytes (`{inp['size_hex']}`)<br>",
        f"**SHA-256:** `{inp['sha256']}`<br>",
        "**Method:** read-only Python byte scanner; no extraction or decoding performed.",
        "",
        "## Findings",
        "",
        "| Marker | File offsets |",
        "|---|---|",
    ]
    for name in sorted({hit["name"] for hit in markers}):
        offsets = [f"`{hit['offset_hex']}`" for hit in markers if hit["name"] == name]
        lines.append(f"| `{name}` | {', '.join(offsets) if offsets else 'not found'} |")
    lines += [
        "",
        f"Exact marker matches: **{len(markers)}** (overlapping marker strings are intentionally counted separately).",
        f"Long fill runs (minimum {scan['scan_parameters']['fill_run_minimum_bytes']} bytes): **{len(runs)}**. Every run is listed in the JSON report; these are byte observations, not proof of unused padding.",
        "",
        "## Header-like bytes and candidate length test",
        "",
    ]
    if header is None:
        lines.append("No `SPHE15` anchor was found; header field interpretation was not attempted.")
    else:
        lines += [
            f"The `SPHE15` marker is at `{header['start']:#x}`. The observed window to the secondary metadata at +0x100 is `{header['start']:#x}–{header['end']:#x}` (end exclusive). This is called header-like based on byte placement only; its complete schema is unresolved.",
            "",
        ]
        if relationship:
            lines += [
                f"At header+0x0c the bytes are `{header['candidate_field_tests']['word_at_header_plus_0x0c']['raw_hex']}`. Interpreted little-endian, the word is `{relationship['little_endian_length_hex']}`; adding it to candidate base `{relationship['candidate_start_hex']}` reaches `{relationship['little_endian_end']:#x}`, exactly the `SPHE15` offset. Big-endian gives `{relationship['big_endian_length_hex']}` and ends at `{relationship['big_endian_end']:#x}`. LE candidate end in file bounds: {relationship['little_endian_in_bounds']}; BE: {relationship['big_endian_in_bounds']}; only LE lands on the observed marker.",
                "",
                "**Assessment:** the LE boundary relationship is confirmed arithmetic and a strong candidate interpretation, not a confirmed payload length. No checksum, format rule, or independent sample validates that semantic meaning. The candidate range is not labeled decoded, executable, or a filesystem.",
                "",
            ]
        timestamp = header["candidate_timestamp"]
        if timestamp:
            fields = timestamp["candidate_fields"]
            candidate_text = (
                f"{fields['year']:04d}-{fields['month']:02d}-{fields['day']:02d} "
                f"{fields['hour']:02d}:{fields['minute']:02d}:{fields['second']:02d}"
            )
            lines.append(
                f"Bytes at header+0x10 also admit a plausible packed date/time reading (`{candidate_text}`; trailing byte `0x{fields['trailing_byte']:02x}`), and the calendar fields are valid. This is only a candidate encoding: no timezone or timestamp semantics are established."
            )
            lines.append("")
        lines.append("The +0x06 field is recorded as two endian interpretations (possible flags/version/reserved bytes); +0x08 is a candidate checksum/identifier but is unvalidated. All aligned 32-bit words from header+0x08 through +0x3c are recorded in `region-map.json` in both endian interpretations; no type is assigned from values alone.")
    lines += [
        "",
        "## Repeated metadata comparison",
        "",
        f"The NUL-terminated fields beginning at `0x7f01c` and `0xcba100` contain {len(meta['fields'])} parsed fields each. Equal byte length: **{meta['same_length']}**; byte-identical record: **{meta['byte_identical']}**.",
        "",
        "| Field | First offset | Second offset | First value | Second value | Same? |",
        "|---:|---:|---:|---|---|---|",
    ]
    for field in meta["fields"]:
        first_offset = f"0x{field['first_offset']:x}" if field["first_offset"] is not None else "—"
        second_offset = f"0x{field['second_offset']:x}" if field["second_offset"] is not None else "—"
        lines.append(
            f"| {field['index']} | {first_offset} | {second_offset} | "
            f"`{field['first_text'] or ''}` | `{field['second_text'] or ''}` | {field['same_text']} |"
        )
    checksum_words = checksum["observed_words"]
    checked_names = ", ".join(
        f"`{name}` (CRC-32 match: {item['matches_tested_crc32']}; Adler-32 match: {item['matches_tested_adler32']})"
        for name, item in checksum_words.items()
    ) or "no stored checksum-like words were available for comparison"

    lines += [
        "",
        "The field bytes and relative offsets are compared, but identical copies do not establish whether they are credentials, update parameters, or unused metadata.",
        "",
        "## Fill runs, alignments, and trailer",
        "",
        f"Fill-run threshold is {scan['scan_parameters']['fill_run_minimum_bytes']} consecutive identical bytes. Full run extents are in the JSON/CSV files. Alignment residues for marker/run boundaries and 16-byte, 512-byte, 4-KiB and 64-KiB candidates are in the JSON report.",
        "",
        f"Final 16 bytes at `{trailer['start']:#x}`: `{trailer['raw_hex']}`. The last eight bytes are considered as both little- and big-endian integers in JSON only; `!BCVS` is an observed ASCII anchor. Footer/check value semantics remain unresolved.",
        "",
    ]
    if relationship:
        lines.append(
            f"The LE candidate length ends at `{relationship['little_endian_end']:#x}`, while the file ends at `{inp['size_bytes']:#x}`; the trailer begins `{relationship['header_to_trailer_start']:#x}` bytes after the `SPHE15` anchor. This locates the footer in relation to the candidate boundary without assigning it to the candidate payload."
        )
    else:
        lines.append("No `SPHE15` anchor was found, so no candidate length-to-trailer relationship was calculated.")
    lines += [
        "",
        f"CRC-32 and Adler-32 were checked over the ranges listed in JSON. Stored-word comparisons: {checked_names}. Only these candidate ranges/algorithms were tested; a non-match does not rule out custom checksums or another field layout.",
        "",
        "## Coarse visual map",
        "",
        "One character represents a 64-KiB file bucket. Priority is header, metadata, trailer, FF fill, zero fill, marker, then unknown; exact extents are in the CSV/JSON map.",
        "",
        "```text",
    ]
    buckets = visual["buckets"]
    for group_start in range(0, len(buckets), 32):
        group = buckets[group_start:group_start + 32]
        if group:
            lines.append(f"{group[0]['start']:#08x} {''.join(item['symbol'] for item in group)} {group[-1]['end']:#08x}")
    lines += [
        "Legend: `H` header-like, `M` metadata, `T` trailer, `F` 0xff fill, `0` zero fill, `*` marker, `?` unknown.",
        "```",
        "",
        "## Complete region map and limits",
        "",
        f"`region-map.csv` and `region-map.json` partition all **{inp['size_bytes']:,}** input bytes using half-open intervals. Covered bytes: {scan['coverage']['covered_bytes']:,}; gap-free partition: **{scan['coverage']['gap_free']}**; bytes without an observed label: {scan['coverage']['unknown_bytes']:,}.",
        "",
        "An unlabeled range means only that this phase did not establish a structural label. The scan does not determine ISA, load address, compression, encryption, checksums, executable status, or actual container semantics; those remain for later phases.",
        "",
        "## Reproduction",
        "",
        "```sh",
        "python3 tools/scan_image.py",
        "# optional: python3 tools/scan_image.py --input /path/to/copy.bin --output-dir /path/to/reports",
        "```",
        "",
        "The scanner requires the expected repository image by default, supports explicit paths, and stops with an error if the input does not exist. Input bytes are never written.",
        "",
    ]
    return "\n".join(lines)


def scan_file(path: Path) -> dict[str, Any]:
    """Read one input file and return the scan document with its digest."""
    data = path.read_bytes()
    return build_scan(data, input_path=path.as_posix(), input_sha256=hashlib.sha256(data).hexdigest())


def json_text(scan: dict[str, Any]) -> str:
    return json.dumps(scan, indent=2, ensure_ascii=True) + "\n"
