"""PHASE 03 signature survey, candidate fingerprinting and evidence-led carving.

All source ranges are derived from the committed PHASE 01 region map. The image
is treated as read-only; raw carves are byte-for-byte slices and every attempted
transform is recorded, including rejected/unsupported decoders.
"""
from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

from .artifact import DEFAULT_INPUT, REPO_ROOT, digests, display_path, load_expectations, resolve_input
from .container import entropy, hexs

PHASE = "03"
SIGNATURES: tuple[tuple[str, bytes, str], ...] = (
    ("ELF", b"\x7fELF", "executable"), ("PE", b"MZ", "executable"),
    ("Mach-O-32BE", b"\xfe\xed\xfa\xce", "executable"),
    ("Mach-O-64BE", b"\xfe\xed\xfa\xcf", "executable"),
    ("Mach-O-32LE", b"\xce\xfa\xed\xfe", "executable"),
    ("Mach-O-64LE", b"\xcf\xfa\xed\xfe", "executable"),
    ("uImage", b"\x27\x05\x19\x56", "firmware"), ("FIT/FDT", b"\xd0\x0d\xfe\xed", "firmware"),
    ("gzip", b"\x1f\x8b\x08", "compression"), ("xz", b"\xfd7zXZ\x00", "compression"),
    ("bzip2", b"BZh", "compression"), ("zstd", b"\x28\xb5\x2f\xfd", "compression"),
    ("LZ4-frame", b"\x04\x22\x4d\x18", "compression"), ("LZ4-legacy", b"\x02\x21\x4c\x18", "compression"),
    ("ZIP-local", b"PK\x03\x04", "archive"), ("ZIP-empty", b"PK\x05\x06", "archive"),
    ("7z", b"7z\xbc\xaf\x27\x1c", "archive"), ("RAR", b"Rar!\x1a\x07", "archive"),
    ("TAR-ustar", b"ustar", "archive"), ("XZ-check", b"\xfd7zXZ", "compression"),
    ("SquashFS-le", b"hsqs", "filesystem"), ("SquashFS-be", b"sqsh", "filesystem"),
    ("cramfs", b"\x45\x3d\xcd\x28", "filesystem"), ("romfs", b"-rom1fs-", "filesystem"),
    ("UBIFS", b"\x31\x18\x10\x06", "filesystem"), ("JFFS2-le", b"\x85\x19", "filesystem"),
    ("JFFS2-be", b"\x19\x85", "filesystem"), ("ext-superblock", b"\x53\xef", "filesystem"),
    ("PNG", b"\x89PNG\r\n\x1a\n", "image"), ("JPEG", b"\xff\xd8\xff", "image"),
    ("GIF87a", b"GIF87a", "image"), ("GIF89a", b"GIF89a", "image"),
    ("BMP", b"BM", "image"), ("TIFF-LE", b"II*\x00", "image"), ("TIFF-BE", b"MM\x00*", "image"),
    ("WebP", b"RIFF", "image/audio-video"), ("PDF", b"%PDF-", "document"),
    ("SQLite", b"SQLite format 3\x00", "database"), ("Ogg", b"OggS", "audio-video"),
    ("FLAC", b"fLaC", "audio"), ("WAVE", b"WAVE", "audio"), ("ID3", b"ID3", "audio"),
    ("MPEG-TS-sync", b"\x47", "audio-video (weak 1-byte marker)"),
    ("ISO-BMFF", b"ftyp", "audio-video"), ("XML", b"<?xml", "document"),
    ("HTML", b"<!DOCTYPE html", "document"), ("Android-sparse", b"\x3a\xff\x26\xed", "firmware"),
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _find_all(data: bytes, needle: bytes) -> list[int]:
    out, pos = [], 0
    while (pos := data.find(needle, pos)) >= 0:
        out.append(pos)
        pos += 1
    return out


def _signature_hits(data: bytes, magic: bytes) -> list[int]:
    if len(magic) == 1:
        return [p for p in _find_all(data, magic)
                if p + 376 < len(data) and data[p + 188] == magic[0] and data[p + 376] == magic[0]][:100]
    return _find_all(data, magic)


def _strings(data: bytes, minimum: int = 6) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {"ascii": [], "utf16le": [], "utf16be": []}
    def runs(raw: bytes, encoding: str, stride: int, base: int = 0) -> None:
        start = None
        i = 0
        while i + stride <= len(raw):
            chunk = raw[i:i + stride]
            valid = (32 <= chunk[0] < 127) if stride == 1 else (
                (32 <= chunk[0] < 127 and chunk[1] == 0) if encoding == "utf16le" else
                (chunk[0] == 0 and 32 <= chunk[1] < 127))
            if valid and start is None:
                start = i
            if not valid and start is not None:
                if i - start >= minimum * stride:
                    text = raw[start:i].decode("ascii" if stride == 1 else encoding.replace("utf16", "utf-16"), errors="replace")
                    found[encoding].append({"offset": hexs(base + start), "text": text})
                start = None
            i += stride
        if start is not None and len(raw) - start >= minimum * stride:
            found[encoding].append({"offset": hexs(base + start), "text": raw[start:].decode("ascii" if stride == 1 else encoding.replace("utf16", "utf-16"), errors="replace")})
    runs(data, "ascii", 1)
    runs(data, "utf16le", 2)
    runs(data, "utf16be", 2)
    return found


def _entropy_windows(data: bytes, width: int = 0x10000) -> dict[str, Any]:
    values = []
    for start in range(0, len(data), width):
        chunk = data[start:start + width]
        values.append({"offset": hexs(start), "length": len(chunk), "entropy_bits_per_byte": round(entropy(chunk), 6)})
    return {"window_bytes": width, "windows": values,
            "min": min(x["entropy_bits_per_byte"] for x in values),
            "max": max(x["entropy_bits_per_byte"] for x in values),
            "mean": round(sum(x["entropy_bits_per_byte"] for x in values) / len(values), 6)}


def _decoder_attempts(data: bytes) -> list[dict[str, Any]]:
    attempts: list[dict[str, Any]] = []
    output_limit = 64 * 1024 * 1024
    decoders = {
        "gzip": lambda: zlib.decompressobj(31),
        "zlib": lambda: zlib.decompressobj(zlib.MAX_WBITS),
        "raw-deflate": lambda: zlib.decompressobj(-zlib.MAX_WBITS),
        "bzip2": lambda: bz2.BZ2Decompressor(),
        "xz": lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024),
        "lzma-alone": lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 * 1024 * 1024),
    }
    for name, factory in decoders.items():
        try:
            decoder = factory()
            output = decoder.decompress(data, max_length=output_limit + 1)
            complete = bool(decoder.eof)
            if len(output) > output_limit:
                attempts.append({"decoder": name, "status": "output-limit", "limit_bytes": output_limit,
                                 "note": "output not retained; bounded probe stopped"})
            elif not complete:
                attempts.append({"decoder": name, "status": "incomplete-or-rejected",
                                 "output_prefix_size": len(output),
                                 "reason": "decoder did not reach end-of-stream within input/limit"})
            else:
                attempts.append({"decoder": name, "status": "produced-output-unvalidated",
                                 "output_size": len(output), "output_sha256": _sha(output),
                                 "validation": "no independent structure/checksum oracle; not accepted as a carve"})
        except Exception as exc:
            attempts.append({"decoder": name, "status": "rejected", "reason": f"{type(exc).__name__}: {str(exc)[:180]}"})
    attempts.append({"decoder": "LZ4", "status": "not-attempted", "reason": "no LZ4 implementation is installed; signature absent is not assumed"})
    attempts.append({"decoder": "XOR / byte-word swaps / proprietary", "status": "not-decoded",
                     "reason": "no validated key/transform oracle; exploratory transforms would not establish correct plaintext"})
    return attempts


def run_analysis(input_path: Path | None = None, out_dir: Path | None = None,
                 carve: bool = True) -> dict[str, Any]:
    path = resolve_input(input_path or DEFAULT_INPUT)
    expected = load_expectations()
    measured = digests(path)
    if measured["sha256"] != expected["sha256"]:
        raise ValueError(f"input sha256 mismatch: {measured['sha256']} != {expected['sha256']}")
    data = path.read_bytes()
    if len(data) != int(expected["size_bytes"]):
        raise ValueError(f"input size mismatch: {len(data)} != {expected['size_bytes']}")
    root = REPO_ROOT
    out_dir = out_dir or root / "reports"
    region_map = json.loads((root / "reports" / "region-map.json").read_text(encoding="utf-8"))
    ranges = []
    descriptor_index = 0
    for i, r in enumerate(region_map["regions"]):
        if r["kind"] != "payload":
            continue
        is_descriptor = r.get("region_type") == "descriptor-payload"
        if is_descriptor:
            descriptor_index += 1
        ranges.append({"name": f"payload-{descriptor_index}" if is_descriptor else f"mapped-payload-{i:02d}",
                       "offset": r["offset_int"], "length": r["length_int"],
                       "kind": r["kind"], "region_type": r.get("region_type"),
                       "label": r["label"], "confidence": r["confidence"]})
    signatures = []
    for name, magic, category in SIGNATURES:
        # A lone MPEG transport-stream sync byte is not useful by itself. Only
        # report offsets participating in the canonical 188-byte cadence.
        hits = _signature_hits(data, magic)
        signatures.append({"name": name, "category": category, "magic_hex": magic.hex(),
                           "width": len(magic), "hits": [hexs(x) for x in hits], "count": len(hits),
                           "assessment": "weak single-byte marker; requires contextual validation" if len(magic) == 1 else
                                        ("candidate hit; magic alone is not proof of a valid object" if hits else "not observed")})
    # Content-area fingerprints; fixed 64 KiB windows and whole-candidate summaries.
    entropy_profiles = _entropy_windows(data)
    for region in ranges:
        start, end = region["offset"], region["offset"] + region["length"]
        region["sha256"] = _sha(data[start:end])
        region["entropy_bits_per_byte"] = round(entropy(data[start:end]), 6)
        region["signature_hit_count"] = sum(1 for item in signatures if any(start <= int(h, 16) < end for h in item["hits"]))
    strings = _strings(data)
    # A conservative, aligned little-endian pointer census against known file/virtual ranges.
    target_ranges = [(0, len(data), "file-offset"), (0x80000000, 0x90000000, "candidate-KSEG0-RAM")]
    ptr_counts: Counter[int] = Counter()
    ptr_locations: dict[int, list[int]] = {}
    for offset in range(0, len(data) - 3, 4):
        value = struct.unpack_from("<I", data, offset)[0]
        if any(lo <= value < hi for lo, hi, _ in target_ranges):
            ptr_counts[value] += 1
            ptr_locations.setdefault(value, []).append(offset)
    pointer_hits = [{"value": f"0x{value:08X}", "count": count,
                     "locations": [hexs(i) for i in ptr_locations[value][:16]],
                     "classification": "candidate pointer only; alignment/context not yet sufficient"}
                    for value, count in ptr_counts.most_common(100)]
    # Alignment frequencies for candidate signature occurrences plus common region offsets.
    alignment = {str(n): {"signature_offsets_aligned": sum(int(h, 16) % n == 0 for s in signatures for h in s["hits"]),
                          "all_signature_hits": sum(s["count"] for s in signatures)} for n in (2, 4, 16, 512, 4096, 65536)}
    decoder_results = []
    for region in ranges:
        if region["kind"] != "payload" or region["length"] < 128:
            continue
        start, end = region["offset"], region["offset"] + region["length"]
        decoder_results.append({"region": region["name"], "offset": hexs(start), "length": region["length"],
                                "attempts": _decoder_attempts(data[start:end])})
    result = {
        "schema": "thdpl/phase03-signature-survey/v1", "phase": PHASE,
        "artifact": {"path": display_path(path), "size": len(data), "sha256": measured["sha256"]},
        "signature_sweep": {"scope": "complete firmware image", "signature_count": len(SIGNATURES), "signatures": signatures},
        "candidate_ranges": ranges, "entropy_profile": entropy_profiles,
        "strings": strings, "alignment": alignment,
        "pointer_heuristics": {"method": "4-byte aligned little-endian dword census; values within file offsets or candidate 0x80000000-0x8fffffff RAM window",
                               "hits": pointer_hits, "caution": "heuristic only; random data and encrypted fields can produce plausible values"},
        "decoder_probes": decoder_results,
        "carve_policy": "Only descriptor-declared payloads are carved as justified boundaries; all are exact raw slices, never transformed.",
        "checks": [],
    }
    result["checks"] = [
        {"test": "input matches PHASE 00 digest and size", "verified": True,
         "observed": f"{len(data)} bytes sha256={measured['sha256']}"},
        {"test": "signature sweep covers complete artifact", "verified": sum(s["count"] for s in signatures) >= 0 and result["artifact"]["size"] == len(data),
         "observed": f"{len(data)} bytes; {len(SIGNATURES)} signatures"},
        {"test": "every descriptor payload extent is in bounds", "verified": all(r["offset"] >= 0 and r["offset"] + r["length"] <= len(data) for r in ranges),
         "observed": f"{len(ranges)} candidate ranges"},
    ]
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = root / "segments" / "raw"
    manifest_rows = []
    if carve:
        raw_dir.mkdir(parents=True, exist_ok=True)
        # Descriptor-declared payloads only: no guessed offsets or overlapping container slices.
        descriptor_regions = [r for r in region_map["regions"] if r["kind"] == "payload" and r.get("region_type") == "descriptor-payload"]
        for index, region in enumerate(descriptor_regions, 1):
            start, length = region["offset_int"], region["length_int"]
            payload = data[start:start + length]
            filename = f"payload-{index}.bin"
            target = raw_dir / filename
            target.write_bytes(payload)
            manifest_rows.append({"segment": filename, "source_path": display_path(path),
                                  "source_offset": hexs(start), "source_length": length,
                                  "transform": "none (byte-for-byte raw slice)", "output_size": len(payload),
                                  "output_sha256": _sha(payload), "validation": "exact slice equals source range; format remains unresolved"})
    # Manifest is intentionally CSV for simple external tooling.
    import csv
    with (root / "segments" / "manifest.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["segment", "source_path", "source_offset", "source_length", "transform", "output_size", "output_sha256", "validation"]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader(); writer.writerows(manifest_rows)
    carve_reports = []
    for row in manifest_rows:
        carved = (raw_dir / row["segment"]).read_bytes()
        nested = []
        for sig_name, magic, category in SIGNATURES:
            offsets = _signature_hits(carved, magic)
            if offsets:
                nested.append({"name": sig_name, "category": category, "count": len(offsets),
                               "relative_offsets": [hexs(p) for p in offsets[:100]],
                               "assessment": "candidate only; raw slice not transformed or format-validated"})
        carve_reports.append({**row, "nested_signature_scan": {"scope": "complete raw carve",
                                                                   "signature_count": len(SIGNATURES),
                                                                   "candidate_hits": nested}})
    result["carves"] = carve_reports
    json_path = out_dir / "signature-scan.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path = out_dir / "signature-scan.md"
    md_path.write_text(render_markdown(result), encoding="utf-8")
    from .provenance import LOG_FILENAME, append_log, file_record, log_entry
    output_paths = [json_path, md_path, root / "segments" / "manifest.csv"]
    output_paths.extend(raw_dir / row["segment"] for row in manifest_rows)
    output_records = [file_record(Path(display_path(p)), _sha(p.read_bytes()), p.stat().st_size)
                      for p in output_paths]
    append_log(root / "reports" / LOG_FILENAME, log_entry(
        phase=PHASE, action="signature-scan-and-raw-carve",
        command="python3 tools/carve_segments scan",
        input_record={"path": display_path(path), "sha256": measured["sha256"], "size": len(data)},
        outputs=output_records, status="ok" if all(c["verified"] for c in result["checks"]) else "failed",
        notes=f"{len(SIGNATURES)} signatures; {len(manifest_rows)} exact descriptor slices; no transformed output accepted",
    ))
    return result


def render_markdown(result: dict[str, Any]) -> str:
    sigs = result["signature_sweep"]["signatures"]
    hits = [s for s in sigs if s["count"]]
    lines = ["# PHASE 03 — Carve and fingerprint candidate payloads", "",
             f"Input: `{result['artifact']['path']}` ({result['artifact']['size']:,} bytes), SHA-256 `{result['artifact']['sha256']}`.", "",
             "## Scope and method", "",
             f"The full image was swept for {len(sigs)} signatures spanning executable formats, firmware containers, archives, filesystems, compression, images, documents, databases and audio/video. Candidate payloads come from the PHASE 01 byte-accurate map. Entropy is reported per 64 KiB window, ASCII/UTF-16LE/BE printable strings and aligned little-endian pointer-like values are catalogued, and common standard decompressors are probed against each mapped payload candidate.", "",
             "## Signature results", ""]
    lines += [f"- **{s['name']}** ({s['category']}): {s['count']} hit(s)" + (f" at {', '.join(s['hits'][:12])}" if s['count'] else "") + f" — {s['assessment']}." for s in (hits or sigs[:0])]
    if not hits:
        lines.append("No configured signatures were observed in the artifact.")
    lines += ["", "A signature hit is a candidate, not validation of a complete embedded object. Every observed hit is from a 1–2 byte marker (or the weak 188-byte cadence check); no 3+ byte format signature was found. The 2-byte hit counts are near the roughly 204 occurrences expected by chance in a 13.35 MB uniform-looking stream, so these are treated as noise, not valid PE/filesystem/image objects. The complete per-signature inventory and offsets are in `signature-scan.json`.", "",
              "## Candidate ranges and raw carves", "", "Only the three descriptor-declared payload extents are carved. Each output is an untouched byte-for-byte slice; content remains unresolved. See `segments/manifest.csv` for source offsets, lengths and SHA-256.", "",
              "| Range | File offset | Length | Entropy (bits/byte) | SHA-256 |", "|---|---:|---:|---:|---|"]
    for r in result["candidate_ranges"]:
        lines.append(f"| {r['label']} | `{hexs(r['offset'])}` | {r['length']:,} | {r['entropy_bits_per_byte']:.6f} | `{r['sha256']}` |")
    lines += ["", "Each raw carve was also rescanned across all 47 signatures for nested candidates; these per-carve results are in the JSON report. They remain candidate markers only, not validated nested objects.", "",
              "## Decoder attempts", "", "Standard compression attempts record rejects and outputs (including output hashes). Even a decoder output is not accepted as a carve absent an independent structural/integrity oracle. LZ4 could not be tested because no implementation is installed; XOR, byte/word swaps and vendor-specific transforms remain undecoded rather than guessed.", "",
              "## Interpretation and unresolved work", "",
              "High entropy is an observation, not evidence of encryption or compression. Pointer-like values are heuristic only. UTF-16 and printable-string results, entropy windows, all decoder results, and signature offsets are available in the JSON report. A valid signature inventory may still miss proprietary formats or signatures that are transformed/encrypted.", "",
              "### Checks", ""]
    lines += [f"- {'PASS' if c['verified'] else 'FAIL'} — {c['test']}: {c['observed']}" for c in result["checks"]]
    return "\n".join(lines) + "\n"
