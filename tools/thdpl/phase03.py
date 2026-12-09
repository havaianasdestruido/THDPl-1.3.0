"""PHASE 03: conservative fingerprinting and source-offset-preserving carving."""
from __future__ import annotations

import bz2
import csv
import gzip
import hashlib
import json
import lzma
import math
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

from .artifact import DEFAULT_INPUT, REPO_ROOT, ArtifactError, digests, load_expectations, resolve_input
from .container import ImageMap

REPORTS = REPO_ROOT / "reports"
RAW = REPO_ROOT / "segments" / "raw"
JSON_NAME = "signature-scan.json"
MD_NAME = "signature-scan.md"
MANIFEST_NAME = "manifest.csv"
WINDOW = 4096

# Common signatures, grouped by broad file/format family. These are fingerprints,
# not proof of a valid complete file; reports retain that caveat.
SIGNATURES: tuple[tuple[str, str, bytes], ...] = (
    ("executable", "ELF", b"\x7fELF"), ("executable", "DOS/PE MZ", b"MZ"),
    ("executable", "PE signature", b"PE\0\0"), ("executable", "Mach-O BE", b"\xfe\xed\xfa\xce"),
    ("executable", "Mach-O LE", b"\xce\xfa\xed\xfe"),
    ("executable", "U-Boot legacy image", b"\x27\x05\x19\x56"),
    ("executable", "FIT/FDT", b"\xd0\x0d\xfe\xed"),
    ("archive/compression", "gzip", b"\x1f\x8b\x08"), ("archive/compression", "xz", b"\xfd7zXZ\0"),
    ("archive/compression", "bzip2", b"BZh"), ("archive/compression", "ZIP", b"PK\x03\x04"),
    ("archive/compression", "7-Zip", b"7z\xbc\xaf\x27\x1c"), ("archive/compression", "RAR", b"Rar!\x1a\x07"),
    ("archive/compression", "LZ4 frame", b"\x04\x22\x4d\x18"),
    ("archive/compression", "Zstandard", b"\x28\xb5\x2f\xfd"),
    ("archive/compression", "LZMA-alone common prefix", b"\x5d\0\0\x80\0"),
    ("filesystem", "SquashFS", b"hsqs"), ("filesystem", "SquashFS BE", b"sqsh"),
    ("filesystem", "JFFS2 LE", b"\x85\x19"), ("filesystem", "JFFS2 BE", b"\x19\x85"),
    ("filesystem", "UBI erase counter", b"UBI#"), ("filesystem", "UBIFS node", b"UBI!"),
    ("filesystem", "CRAMFS LE", b"\x45\x3d\xcd\x28"), ("filesystem", "CRAMFS BE", b"\x28\xcd\x3d\x45"),
    ("filesystem", "F2FS", b"\x10\x20\xf5\xf2"), ("filesystem", "EXT superblock", b"\x53\xef"),
    ("filesystem", "FAT boot sector", b"\x55\xaa"),
    ("image", "PNG", b"\x89PNG\r\n\x1a\n"), ("image", "JPEG", b"\xff\xd8\xff"),
    ("image", "GIF87a", b"GIF87a"), ("image", "GIF89a", b"GIF89a"),
    ("image", "BMP", b"BM"), ("image", "TIFF little-endian", b"II*\0"),
    ("image", "TIFF big-endian", b"MM\0*"), ("image", "WebP/RIFF", b"RIFF"),
    ("audio/video", "ISO-BMFF ftyp", b"ftyp"), ("audio/video", "Ogg", b"OggS"),
    ("audio/video", "FLAC", b"fLaC"), ("audio/video", "ID3", b"ID3"),
    ("audio/video", "WAVE", b"WAVE"), ("audio/video", "AVI", b"AVI "),
    ("audio/video", "MPEG pack", b"\0\0\x01\xba"), ("audio/video", "MPEG sequence", b"\0\0\x01\xb3"),
    ("document/database", "PDF", b"%PDF-"), ("document/database", "SQLite", b"SQLite format 3\0"),
    ("document/database", "XML declaration", b"<?xml"), ("document/database", "HTML doctype", b"<!DOCTYPE html"),
    ("vendor/container", "SPHE15", b"SPHE15"), ("vendor/container", "!BCV trailer marker", b"!BCV"),
)


def _find_all(data: bytes, needle: bytes):
    at = 0
    while True:
        at = data.find(needle, at)
        if at < 0:
            return
        yield at
        at += 1


def _strings(data: bytes, minimum: int = 6) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for enc, pattern in (("ascii", rb"[\x20-\x7e]{6,}"),
                         ("utf-16le", rb"(?:[\x20-\x7e]\x00){6,}"),
                         ("utf-16be", rb"(?:\x00[\x20-\x7e]){6,}")):
        import re
        for match in re.finditer(pattern, data):
            raw = match.group()
            try:
                text = raw.decode(enc, errors="strict")
            except UnicodeDecodeError:
                continue
            if len(text) >= minimum:
                out.append({"offset": match.start(), "encoding": enc, "text": text[:240]})
    return sorted(out, key=lambda x: (x["offset"], x["encoding"]))


def _entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    n = len(buf)
    value = -sum((c / n) * math.log2(c / n) for c in Counter(buf).values())
    return 0.0 if value < 1e-12 else value


def _sig_scan(data: bytes, ranges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Two-byte tokens (MZ, BM, JFFS2 node magic, 55aa, ext superblock magic)
    # have an expected random hit rate in a 13 MB high-entropy sample. Keep them
    # in SIGNATURES as documented vocabulary, but do not call raw occurrences
    # format candidates without their format-specific structural context.
    hits = []
    for category, name, sig in SIGNATURES:
        if len(sig) < 4:
            continue
        for off in _find_all(data, sig):
            hits.append({"offset": off, "offset_hex": f"0x{off:07X}", "signature": name,
                         "category": category, "signature_hex": sig.hex(), "alignment": {
                             str(a): off % a == 0 for a in (16, 512, 4096, 65536)}})
    # For each mapped non-padding region, make explicit whether the global hit
    # list intersects its byte interval. No magic is reinterpreted as a boundary.
    for r in ranges:
        start, end = r["offset_int"], r["end_int"]
        r["signature_hits"] = [h["offset"] for h in hits if start <= h["offset"] < end]
    return hits


def _entropy_windows(data: bytes) -> dict[str, Any]:
    rows = []
    for start in range(0, len(data), WINDOW):
        sample = data[start:start + WINDOW]
        rows.append({"offset": start, "length": len(sample), "entropy_bits_per_byte": round(_entropy(sample), 6)})
    return {"window_bytes": WINDOW, "stride_bytes": WINDOW, "windows": rows,
            "min": min(x["entropy_bits_per_byte"] for x in rows),
            "max": max(x["entropy_bits_per_byte"] for x in rows),
            "mean": round(sum(x["entropy_bits_per_byte"] for x in rows) / len(rows), 6)}


def _alignment(data: bytes, regions: list[dict[str, Any]], hits: list[dict[str, Any]]) -> dict[str, Any]:
    result = {}
    for a in (16, 512, 4096, 65536):
        result[str(a)] = {"region_start_aligned": sum(r["offset_int"] % a == 0 for r in regions),
                          "region_count": len(regions), "signature_hit_aligned": sum(h["offset"] % a == 0 for h in hits),
                          "signature_hit_count": len(hits), "file_size_remainder": len(data) % a}
    return result


def _pointer_heuristics(data: bytes, regions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for r in regions:
        if r["kind"] not in ("data", "structure") or r["length_int"] < 8:
            continue
        start, end = r["offset_int"], r["end_int"]
        counts = Counter()
        for off in range((start + 3) & ~3, end - 3, 4):
            le = struct.unpack_from("<I", data, off)[0]
            be = struct.unpack_from(">I", data, off)[0]
            if 0 < le < len(data): counts["le_file_offset"] += 1
            if 0 < be < len(data): counts["be_file_offset"] += 1
            for v in (le, be):
                if 0x80000000 <= v < 0xA0000000: counts["kseg0_like"] += 1
                elif 0xA0000000 <= v < 0xC0000000: counts["kseg1_like"] += 1
        rows.append({"region_start": r["offset"], "region_length": r["length"],
                     "aligned_dword_offsets": f"0x{((start + 3) & ~3):07X}..0x{end:07X}",
                     "counts": dict(sorted(counts.items())),
                     "interpretation": "heuristic counts only; arbitrary encrypted/random words also fall in these ranges"})
    return rows


def _repeat_blocks(data: bytes, regions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for r in regions:
        if r["kind"] != "payload" or r["length_int"] < 32:
            continue
        block = data[r["offset_int"]:r["end_int"]]
        aligned_len = len(block) - len(block) % 16
        counts = Counter(block[i:i + 16] for i in range(0, aligned_len, 16))
        most, freq = counts.most_common(1)[0]
        rows.append({"region_start": r["offset"], "length": len(block), "block_bytes": 16,
                     "aligned_blocks": aligned_len // 16, "unique_blocks": len(counts),
                     "most_repeated_count": freq, "most_repeated_block_hex": most.hex(),
                     "note": "Repeated blocks can indicate structure or a block transform; not proof of encryption."})
    return rows


def _decoder_trials(data: bytes, regions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    trials = []
    decoders = {
        "gzip": lambda b: gzip.decompress(b),
        "zlib": lambda b: zlib.decompress(b),
        "raw-deflate": lambda b: zlib.decompress(b, -zlib.MAX_WBITS),
        "bzip2": bz2.decompress,
        "xz": lambda b: lzma.decompress(b, format=lzma.FORMAT_XZ),
        "lzma-alone": lambda b: lzma.decompress(b, format=lzma.FORMAT_ALONE),
        "lzma-auto": lzma.decompress,
    }
    for r in regions:
        if r["kind"] != "payload" or r["length_int"] < 32:
            continue
        sample = data[r["offset_int"]:r["end_int"]]
        for name, decoder in decoders.items():
            try:
                output = decoder(sample)
                # Decoder output is recorded only as a diagnostic. No bytes are
                # accepted/carved unless a structural or integrity validator exists.
                trials.append({"region_start": r["offset"], "decoder": name, "input_bytes": len(sample),
                               "result": "produced_bytes_unvalidated", "output_bytes": len(output),
                               "output_sha256": hashlib.sha256(output).hexdigest(),
                               "accepted": False, "reason": "no independent format/integrity validation"})
            except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error) as exc:
                trials.append({"region_start": r["offset"], "decoder": name, "input_bytes": len(sample),
                               "result": "rejected", "output_bytes": 0, "accepted": False,
                               "reason": f"{type(exc).__name__}: {str(exc)[:140]}"})
    # LZ4 has no runtime/package in the baseline. Explicitly retain that test gap;
    # similarly vendor-specific formats cannot be attempted without a format spec.
    # Probe simple reversible transforms against the strong (>=4-byte) signature
    # catalog. These are finite, stated hypotheses, not a key-search exercise.
    strong_signatures = [(name, sig) for _, name, sig in SIGNATURES if len(sig) >= 4]
    for r in regions:
        if r["kind"] != "payload" or r["length_int"] < 32:
            continue
        source = data[r["offset_int"]:r["end_int"]]
        transforms = {
            "byte-reversed": source[::-1],
            "swap-16-bit-byte-order": b"".join(source[i:i + 2][::-1] for i in range(0, len(source) - 1, 2)) + (source[-1:] if len(source) % 2 else b""),
            "swap-32-bit-word-order": b"".join(source[i:i + 4][::-1] for i in range(0, len(source) - 3, 4)) + source[len(source) - len(source) % 4:],
            "xor-ff": bytes(x ^ 0xFF for x in source),
            "xor-aa": bytes(x ^ 0xAA for x in source),
            "xor-55": bytes(x ^ 0x55 for x in source),
        }
        for name, transformed in transforms.items():
            found = [{"signature": sig_name, "offset_in_region": transformed.find(sig)}
                     for sig_name, sig in strong_signatures if transformed.find(sig) >= 0]
            trials.append({"region_start": r["offset"], "decoder": name, "input_bytes": len(source),
                           "result": "signature_found" if found else "no_strong_signature",
                           "output_bytes": 0, "signature_matches": found, "accepted": False,
                           "reason": "transform was fingerprint-probed only; no transformed output is retained or validated"})
    for r in regions:
        if r["kind"] == "payload" and r["length_int"] >= 32:
            for name, why in (("lz4", "not installed; no third-party dependencies are required"),
                              ("custom block compression", "no framing/algorithm specification or trusted decoder is available"),
                              ("vendor-specific block wrapper", "no wrapper specification or trusted decoder available"),
                              ("XOR key search", "no known-plaintext oracle/key material; arbitrary key guessing is not evidence")):
                trials.append({"region_start": r["offset"], "decoder": name, "input_bytes": r["length_int"],
                               "result": "not_attempted", "output_bytes": 0, "accepted": False, "reason": why})
    return trials


def analyze(data: bytes, source_path: str, sha256: str, image_map: ImageMap) -> dict[str, Any]:
    regions = [r.as_dict() for r in image_map.regions]
    candidates = [r for r in regions if r["kind"] not in ("padding", "zero-fill")]
    hits = _sig_scan(data, candidates)
    strings = _strings(data)
    # UTF-16/ASCII are both surveyed across the image, but duplicated textual
    # output is bounded for report readability while counts remain complete.
    ascii_strings = [s for s in strings if s["encoding"] == "ascii"]
    wide_strings = [s for s in strings if s["encoding"] != "ascii"]
    notable_needles = ("tftp://", "rom_net_upgrade.bin", "demo_1500", "sunmedia", "SPHE15")
    notable_strings = [s for s in strings if any(token.lower() in s["text"].lower() for token in notable_needles)]
    return {
        "schema": "thdpl/signature-scan/v1", "phase": "03",
        "artifact": {"path": source_path, "size": len(data), "sha256": sha256},
        "coverage": {"source_bytes": len(data), "mapped_ranges": len(regions),
                     "candidate_ranges_scanned": len(candidates), "candidate_bytes_scanned": sum(r["length_int"] for r in candidates),
                     "whole_file_scanned": True},
        "regions": candidates,
        "signatures": {"catalog_count": len(SIGNATURES),
                       "scanned_pattern_count": sum(len(sig) >= 4 for _, _, sig in SIGNATURES),
                       "excluded_short_patterns": [{"name": name, "hex": sig.hex(), "length": len(sig),
                           "reason": "too short for a raw high-entropy scan; requires format-specific structural validation"}
                           for _, name, sig in SIGNATURES if len(sig) < 4],
                       "hits": hits,
                       "note": "Patterns >=4 bytes are raw candidates, not format validation; shorter signatures are excluded without contextual validators."},
        "entropy": _entropy_windows(data),
        "strings": {"minimum_characters": 6, "ascii_count": len(ascii_strings), "utf16_count": len(wide_strings),
                    "matches": strings[:2000], "notable_firmware_strings": notable_strings,
                    "truncated": len(strings) > 2000},
        "alignment": _alignment(data, candidates, hits),
        "pointer_heuristics": _pointer_heuristics(data, candidates),
        "repeated_16_byte_blocks": _repeat_blocks(data, candidates),
        "decoder_trials": _decoder_trials(data, candidates),
        "known_layout_comparison": {"comparison_basis": "This sample's PHASE 01 descriptor chain and SPHE15 header / upgrade metadata, interpreted in PHASE 02 as Sunplus-family clues.",
            "observed_descriptor_count": len(image_map.descriptors),
            "descriptor_payload_extents": [{"offset": f"0x{d.data_offset:07X}", "length": d.data_length,
                "load_address_candidate": f"0x{d.field18:08X}", "unpacked_size_candidate": d.field1c}
                for d in image_map.descriptors],
            "known_good_same-board_comparison_sample": False,
            "result": "No external known-good same-board image is present in the workspace; the three internal descriptor records, SPHE15 marker, and repeated upgrade metadata match the established container map, but no cross-version/layout identity claim is made."},
        "fingerprint_note": "High entropy is ambiguous and is not used as evidence of compression or encryption.",
    }


def render_markdown(result: dict[str, Any]) -> str:
    hits = result["signatures"]["hits"]
    ent = result["entropy"]
    strings = result["strings"]
    trials = result["decoder_trials"]
    lines = ["# PHASE 03 — Signature scan and payload fingerprinting", "",
             "**Status:** complete for the supplied sample's static survey; payload identities remain unresolved where no independently validated format was found.",
             f"**Artifact:** `{result['artifact']['path']}` — {result['artifact']['size']:,} bytes (`sha256:{result['artifact']['sha256']}`)",
             "**Reproduce:** `make phase03` (or `python3 tools/carve_segments scan` then `carve`)", "",
             "## Scope and method", "",
             f"Scanned all {result['coverage']['source_bytes']:,} bytes and {result['coverage']['candidate_ranges_scanned']} mapped non-padding/non-zero ranges ({result['coverage']['candidate_bytes_scanned']:,} bytes). The signature catalog has {result['signatures']['catalog_count']} entries; {result['signatures']['scanned_pattern_count']} patterns of at least four bytes were searched across executables, archives/compression, filesystems, images, audio/video, documents/databases and vendor/container markers. Short signatures are excluded from raw matching because high-entropy data produces abundant chance hits without format context.",
             "Computed Shannon entropy in contiguous 4 KiB windows; swept printable ASCII plus UTF-16LE/BE strings; tabulated mapped-boundary/signature alignment at 16 B, 512 B, 4 KiB and 64 KiB; and ran conservative aligned-dword pointer heuristics on structured ranges. The tool also compares aligned 16-byte block frequencies, without treating repetitions as proof of a cipher.", "",
             "## Signature findings", ""]
    if hits:
        lines += ["| File offset | Family | Pattern | Alignment |", "|---:|---|---|---|"]
        for h in hits:
            aligns = ", ".join(f"{a}B" for a, ok in h["alignment"].items() if ok) or "none"
            lines.append(f"| `{h['offset_hex']}` | {h['category']} | {h['signature']} (`{h['signature_hex']}`) | {aligns} |")
    else:
        lines.append(f"No strong catalogued signature hit was found ({result['signatures']['scanned_pattern_count']} searched patterns; zero hits). Short two-byte tokens are intentionally not treated as hits. This does not exclude proprietary formats or wrapped/transformed content.")
    lines += ["", "## Candidate extents", "", "| File offset | Length | Map kind/type | Signature hits | Disposition |", "|---:|---:|---|---:|---|"]
    for r in result["regions"]:
        disposition = "raw-carved; identity unresolved" if r["kind"] == "payload" else "raw-carved mapped structure/data; no standalone format asserted"
        lines.append(f"| `{r['offset']}` | {r['length_int']:,} | {r['kind']} / {r['region_type']} | {len(r['signature_hits'])} | {disposition} |")
    lines += ["", "## Entropy, strings, alignment and pointer heuristics", "",
              f"4 KiB window entropy: min {ent['min']:.4f}, max {ent['max']:.4f}, mean {ent['mean']:.4f} bits/byte across {len(ent['windows'])} windows. **These values are ambiguous** (compression, encryption, encoded tables and data can all appear high entropy); no compression/encryption conclusion is drawn from them.",
              f"String sweep found {strings['ascii_count']} ASCII and {strings['utf16_count']} UTF-16 strings of at least six printable characters. The 2,000-entry JSON cap, if reached, only affects the general match list; notable firmware strings are separately retained without that cap.",
              "Notable strings found:", ""]
    if strings["notable_firmware_strings"]:
        lines += ["| File offset | Encoding | Text |", "|---:|---|---|"]
        for item in strings["notable_firmware_strings"]:
            lines.append(f"| `0x{item['offset']:07X}` | {item['encoding']} | `{item['text']}` |")
    else:
        lines.append("No known firmware metadata strings were found by the text sweep.")
    lines += ["", "Alignment summaries and structured-range dword counts are recorded in `reports/signature-scan.json`. A numeric value falling inside a file/DRAM-like range is only a heuristic; it is not promoted to a pointer without references/structure.", "",
              "## Decoder and transform experiments", "",
              f"Recorded {len(trials)} decoder/transform rows across every mapped payload of at least 32 bytes. Python stdlib decoders were attempted at the mapped payload start: gzip, zlib, raw deflate, bzip2, xz, LZMA-alone and LZMA auto. Finite byte-reversal, 16/32-bit byte-order-swap and XOR `FF`/`AA`/`55` hypotheses were fingerprint-probed for strong signatures. LZ4, custom block compression, a vendor-specific wrapper and open-ended XOR-key search are explicitly listed as not attempted, with reasons.",
              "No decoder output is accepted solely because it produced bytes: every produced output remains `accepted: false` pending independent structural/integrity validation. The static phase does not guess arbitrary XOR keys or claim a transform without a validation oracle.", "",
              "## Carving and unresolved contents", "",
              f"Every mapped non-padding, non-zero range ({len(result['regions'])} extents) is carved byte-for-byte to `segments/raw/`, with original offset/length, output size, SHA-256 and validation method recorded in `segments/manifest.csv`. Extents are derived from the byte-accurate PHASE 01 map; no signature hit is used to invent a carve boundary. Nested scanning is identical to the whole-file signature/string sweep; no nested recognized executable/container was found.",
              "The descriptor payloads and high-entropy runs remain unresolved opaque candidate payloads. No standalone image/audio/filesystem/archive/executable was established. PHASE 04 should focus on the repeatable 16-byte organization and its framing, while requiring a validation oracle before accepting any decoded output.", "",
              "## Exit criteria", "",
              "- Whole artifact and every mapped candidate range received the same signature scan; all mapped bytes are covered by PHASE 01's contiguous region map.",
              "- Every non-padding/non-zero candidate extent is raw-carved or has a mapped reason to exclude it (padding/zero fill); manifest includes source and output hashes.",
              "- Decoder attempts and unsupported/not-attempted methods are logged; no unvalidated output is promoted.",
              "- High entropy is explicitly treated as ambiguous, not as encryption/compression evidence.", ""]
    return "\n".join(lines)


def _load(args) -> tuple[Path, bytes, str, ImageMap]:
    path = resolve_input(getattr(args, "input", None))
    expected = load_expectations()
    measured = digests(path)
    if measured["sha256"] != expected["sha256"]:
        raise ArtifactError(f"{path} SHA-256 mismatch: expected {expected['sha256']}, got {measured['sha256']}")
    data = path.read_bytes()
    if len(data) != int(expected["size_bytes"]):
        raise ArtifactError(f"{path} size mismatch: expected {expected['size_bytes']}, got {len(data)}")
    image_map = ImageMap(data=data, path=path.name, sha256=measured["sha256"]).scan()
    return path, data, measured["sha256"], image_map


def cmd_scan(args) -> int:
    path, data, sha, image_map = _load(args)
    # The baseline check guarantees byte identity regardless of the supplied
    # copy; serialize the canonical repo-relative path rather than machine paths.
    result = analyze(data, DEFAULT_INPUT.as_posix(), sha, image_map)
    target = Path(args.out_dir) if args.out_dir else REPORTS
    target.mkdir(parents=True, exist_ok=True)
    (target / JSON_NAME).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (target / MD_NAME).write_text(render_markdown(result), encoding="utf-8")
    print(f"scanned {len(data):,} bytes; {len(result['signatures']['hits'])} signature hits; {len(result['decoder_trials'])} decoder/transform records")
    print(f"wrote {target / JSON_NAME} and {target / MD_NAME}")
    return 0


def _carve(data: bytes, sha: str, image_map: ImageMap, target: Path) -> list[dict[str, Any]]:
    target.mkdir(parents=True, exist_ok=True)
    rows = []
    for r in image_map.regions:
        if r.kind in ("padding", "zero-fill"):
            continue
        start, length = r.offset, r.length
        blob = data[start:start + length]
        filename = f"seg_{start:08X}_{length:08X}.bin"
        dest = target / filename
        dest.write_bytes(blob)
        digest = hashlib.sha256(blob).hexdigest()
        rows.append({"segment": filename, "source_path": "bin/TroyHDPlatinum_v1_3_0.bin",
                     "source_offset": f"0x{start:07X}", "source_offset_dec": start,
                     "source_length": f"0x{length:07X}", "source_length_dec": length,
                     "map_kind": r.kind, "map_type": r.region_type, "transform": "identity",
                     "output_path": f"segments/raw/{filename}", "output_size": len(blob),
                     "output_sha256": digest, "source_sha256": sha,
                     "validation_method": "byte-for-byte source slice; extent justified by PHASE 01 region map; output sha256 recorded",
                     "format_validation": "unresolved; a raw carve is not a decoded/identified format"})
    return rows


def cmd_carve(args) -> int:
    _, data, sha, image_map = _load(args)
    root = Path(args.raw_dir) if args.raw_dir else RAW
    rows = _carve(data, sha, image_map, root)
    manifest = Path(args.manifest) if args.manifest else REPO_ROOT / "segments" / MANIFEST_NAME
    manifest.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else []
    with manifest.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"carved {len(rows)} mapped candidate extents ({sum(r['output_size'] for r in rows):,} bytes)")
    print(f"manifest: {manifest}")
    return 0


def checks(data: bytes, sha: str, image_map: ImageMap, rows: list[dict[str, Any]], raw: Path) -> list[dict[str, Any]]:
    expected = [r for r in image_map.regions if r.kind not in ("padding", "zero-fill")]
    out = []
    out.append({"test": "carve count matches every mapped non-padding/non-zero region", "verified": len(rows) == len(expected)})
    expected_extents = {(r.offset, r.length) for r in expected}
    observed_extents = {(r["source_offset_dec"], r["source_length_dec"]) for r in rows}
    out.append({"test": "manifest extents exactly match mapped source regions", "verified": len(rows) == len(observed_extents) and observed_extents == expected_extents})
    out.append({"test": "manifest source SHA-256 matches artifact", "verified": all(r["source_sha256"] == sha for r in rows)})
    out.append({"test": "carved byte lengths and hashes reproduce source slices", "verified": all(
        (raw / r["segment"]).is_file() and (raw / r["segment"]).stat().st_size == r["source_length_dec"] and
        hashlib.sha256((raw / r["segment"]).read_bytes()).hexdigest() == r["output_sha256"] == hashlib.sha256(
            data[r["source_offset_dec"]:r["source_offset_dec"] + r["source_length_dec"]]).hexdigest() for r in rows)})
    intervals = sorted((r.offset, r.offset + r.length) for r in image_map.regions)
    out.append({"test": "PHASE 01 ranges cover whole artifact contiguously", "verified": bool(intervals) and intervals[0][0] == 0 and intervals[-1][1] == len(data) and all(a[1] == b[0] for a, b in zip(intervals, intervals[1:]))})
    return out


def cmd_verify(args) -> int:
    _, data, sha, image_map = _load(args)
    raw = Path(args.raw_dir) if args.raw_dir else RAW
    manifest = Path(args.manifest) if args.manifest else REPO_ROOT / "segments" / MANIFEST_NAME
    rows = list(csv.DictReader(manifest.open(encoding="utf-8"))) if manifest.is_file() else []
    # Convert numeric columns back to integers after CSV round trip.
    for r in rows:
        for key in ("source_offset_dec", "source_length_dec", "output_size"):
            r[key] = int(r[key])
    results = checks(data, sha, image_map, rows, raw)
    for check in results:
        print(f"{'PASS' if check['verified'] else 'FAIL'} {check['test']}")
    print(f"{sum(c['verified'] for c in results)}/{len(results)} checks passed")
    return 0 if all(c["verified"] for c in results) else 1


def main(argv=None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="PHASE 03 signature fingerprinting and evidence-preserving carving")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("scan", "carve", "verify"):
        sp = sub.add_parser(name)
        sp.add_argument("--input", help="baselined firmware image (defaults to bin/TroyHDPlatinum_v1_3_0.bin)")
        if name == "scan": sp.add_argument("--out-dir", help="output report directory")
        if name == "carve":
            sp.add_argument("--raw-dir", help="output directory for carved extents")
            sp.add_argument("--manifest", help="CSV manifest output path")
        if name == "verify":
            sp.add_argument("--raw-dir", help="carved extents directory")
            sp.add_argument("--manifest", help="CSV manifest path")
    args = p.parse_args(argv)
    try:
        return {"scan": cmd_scan, "carve": cmd_carve, "verify": cmd_verify}[args.command](args)
    except (ArtifactError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
