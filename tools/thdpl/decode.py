"""PHASE 04 transform investigation. No speculative transform is emitted as decoded data."""
from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import math
import zlib
from pathlib import Path

from .artifact import REPO_ROOT

REPORT_JSON = REPO_ROOT / "reports" / "transform-pipeline.json"
REPORT_MD = REPO_ROOT / "reports" / "transform-pipeline.md"
MANIFEST_JSON = REPO_ROOT / "segments" / "manifest.json"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def block_profile(data: bytes, width: int = 16) -> dict[str, int | float]:
    aligned = len(data) // width
    chunks = [data[i * width:(i + 1) * width] for i in range(aligned)]
    frequencies: dict[bytes, int] = {}
    for chunk in chunks:
        frequencies[chunk] = frequencies.get(chunk, 0) + 1
    repeated = [n for n in frequencies.values() if n > 1]
    return {
        "width": width,
        "aligned_blocks": aligned,
        "distinct_blocks": len(frequencies),
        "repeated_distinct": len(repeated),
        "repeated_blocks_beyond_first": sum(n - 1 for n in repeated),
        "max_frequency": max(frequencies.values(), default=0),
        "tail_bytes": len(data) % width,
    }


def _decode_attempt(data: bytes, name: str) -> dict[str, object]:
    """Probe a whole segment; a prefix decode is never treated as success."""
    try:
        if name == "zlib":
            obj = zlib.decompressobj()
            out = obj.decompress(data, 64 * 1024 * 1024)
            out += obj.flush()
            complete = obj.eof and not obj.unused_data and not obj.unconsumed_tail
        elif name == "gzip":
            obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = obj.decompress(data, 64 * 1024 * 1024)
            out += obj.flush()
            complete = obj.eof and not obj.unused_data and not obj.unconsumed_tail
        elif name == "raw-deflate":
            obj = zlib.decompressobj(-zlib.MAX_WBITS)
            out = obj.decompress(data, 64 * 1024 * 1024)
            out += obj.flush()
            complete = obj.eof and not obj.unused_data and not obj.unconsumed_tail
        elif name == "bzip2":
            obj = bz2.BZ2Decompressor()
            out = obj.decompress(data, max_length=64 * 1024 * 1024)
            complete = obj.eof and not obj.unused_data
        elif name == "xz":
            obj = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            out = obj.decompress(data, max_length=64 * 1024 * 1024)
            complete = obj.eof and not obj.unused_data
        elif name == "lzma-alone":
            obj = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = obj.decompress(data, max_length=64 * 1024 * 1024)
            complete = obj.eof and not obj.unused_data
        else:
            raise ValueError(name)
        return {
            "decoder": name,
            "status": "complete-stream" if complete else "incomplete-or-trailing-data",
            "output_size": len(out),
            "output_sha256": digest(out) if out else None,
            "accepted_as_decoded": False,
            "reason": "complete stream still requires independent content/integrity validation" if complete
                      else "decoder did not consume the entire segment as one complete stream",
        }
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        return {
            "decoder": name,
            "status": "rejected",
            "output_size": 0,
            "output_sha256": None,
            "accepted_as_decoded": False,
            "reason": type(exc).__name__,
        }


def analyze_segment(data: bytes) -> dict[str, object]:
    # Whole-segment decoders only: random starts inside opaque payloads produce
    # accidental short streams and are not evidence of a transform.
    decoders = ["zlib", "gzip", "raw-deflate", "bzip2", "lzma-alone", "xz"]
    probes = [_decode_attempt(data, name) for name in decoders]

    # Only reversible, deterministic rearrangements already motivated by the
    # PHASE 03 byte/word-swap tests are remeasured here. No inferred keys.
    def swap_words(width: int) -> bytes:
        full = len(data) - (len(data) % width)
        swapped = b"".join(data[i:i + width][::-1] for i in range(0, full, width))
        return swapped + data[full:]

    swaps = {"identity": data, "swap16": swap_words(2), "swap32": swap_words(4)}
    swap_metrics = {
        name: {"sha256": digest(value), "entropy_bits_per_byte": round(entropy(value), 6),
              "printable_ascii_fraction": round(sum(32 <= b < 127 for b in value) / max(1, len(value)), 6)}
        for name, value in swaps.items()
    }
    return {
        "size": len(data),
        "sha256": digest(data),
        "entropy_bits_per_byte": round(entropy(data), 6),
        "block16": block_profile(data),
        "decoder_probes": probes,
        "decoder_complete_streams": sum(p["status"] == "complete-stream" for p in probes),
        "rearrangement_probes": swap_metrics,
        "decoded_output": None,
        "classification": "opaque / transform unresolved",
    }


def analyze(image_path: Path, image_sha256: str) -> dict[str, object]:
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    if manifest.get("artifact", {}).get("sha256") != image_sha256:
        raise ValueError("PHASE 03 manifest is for a different firmware artifact")
    results = []
    with open(image_path, "rb") as fw:
        for segment in manifest["segments"]:
            offset, size = int(segment["offset_dec"]), int(segment["length_dec"])
            fw.seek(offset)
            data = fw.read(size)
            if len(data) != size or digest(data) != segment["sha256"]:
                raise ValueError(f"segment fingerprint mismatch: {segment['segment']}")
            row = analyze_segment(data)
            kind = segment["kind"]
            row.update({"segment": segment["segment"], "source_offset": segment["offset"],
                        "source_length": segment["length"], "kind": kind})
            if kind == "structure":
                row["classification"] = "container structure; no payload transform inferred"
            elif kind == "data":
                row["classification"] = "data region; encoding unresolved"
            results.append(row)

    payloads = [r for r in results if r["kind"] == "payload"]
    structured = [r["segment"] for r in payloads if r["block16"]["repeated_distinct"] > 0]
    uniform = [r["segment"] for r in payloads if r["block16"]["repeated_distinct"] == 0]
    return {
        "schema": "thdpl/transform-investigation/v1",
        "phase": "04",
        "artifact": {"path": "bin/TroyHDPlatinum_v1_3_0.bin", "sha256": image_sha256,
                     "size": (REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin").stat().st_size},
        "method": "read-only full-segment probes; input slices checked against segments/manifest.json",
        "summary": {
            "segments_examined": len(results),
            "payloads_examined": len(payloads),
            "complete_standard_streams": sum(r["decoder_complete_streams"] for r in results),
            "validated_decoded_outputs": 0,
            "block16_repeats_payloads": structured,
            "no_repeated_aligned_16_byte_blocks_payloads": uniform,
            "decoded_files_written": 0,
        },
        "checksum_assessment": {
            "status": "unresolved",
            "evidence": "PHASE 03 computed CRC-32, Adler-32, byte/word sums, XOR and CRC-16 candidates for all seven descriptor-declared payloads; no candidate matched any stored descriptor field (reports/signature-scan.json checksum_probes).",
            "scope_limitation": "This is not an exhaustive search over undocumented checksums, seeds, byte ranges, or keyed MACs.",
        },
        "differential_assessment": {
            "status": "blocked: no matching comparison image available in repository",
            "available_firmware_versions": ["v1.3.0 only"],
            "comparison_sample": None,
        },
        "key_or_official_tool_assessment": {
            "status": "unresolved; no key schedule, matching updater, or decoder is present in this checkout",
            "brute_force_attempted": False,
            "known_plaintext_attempted": False,
            "known_plaintext_reason": "No validated plaintext-to-ciphertext block correspondence or cryptographic primitive was identified; visible metadata strings are already plaintext and do not provide a cipher oracle.",
        },
        "interpretation": {
            "confirmed": [
                "No standard full-segment zlib, gzip, raw-deflate, bzip2, LZMA-Alone, or XZ stream was accepted as decoded output in this run.",
                "No transform output is written: candidates lack a validated structural/checksum oracle.",
                "Every examined input slice is byte-identical to its PHASE 03 manifest fingerprint.",
            ],
            "probable": [
                "The payload inventory falls into different aligned 16-byte repetition classes; the class split is consistent with heterogeneous data paths or block-oriented processing, but does not identify a cipher.",
            ],
            "unresolved": [
                "Whether opaque payloads are encrypted, compressed by a proprietary codec, obfuscated, or encoded data.",
                "The meaning/algorithm of descriptor digest fields and any keyed protection.",
                "Transform order and any keys/initialization data.",
            ],
        },
        "segments": results,
        "safety": "Input firmware is only read. No image is patched, repacked, or written to hardware.",
    }


def render_markdown(report: dict[str, object]) -> str:
    summary = report["summary"]
    lines = [
        "# PHASE 04 — Compression, encryption, and obfuscation investigation", "",
        "**Status: investigation complete; transforms remain unresolved.** This phase records reproducible negative tests and evidence boundaries; it does not claim firmware decryption.", "",
        f"**Artifact:** `{report['artifact']['path']}` ({report['artifact']['size']:,} bytes)",
        f"**SHA-256:** `{report['artifact']['sha256']}`", "",
        "Reproduce with `make phase04` (read-only analysis plus tests). The input slices are checked against `segments/manifest.json`; generated files are the JSON evidence and this report only.", "",
        "## Findings", "",
        f"- Examined {summary['segments_examined']} mapped segments, including {summary['payloads_examined']} payloads.",
        f"- Complete standard compression streams: {summary['complete_standard_streams']} (whole-segment tests). No payload was accepted as decoded.",
        "- Decoder probes: zlib, gzip, raw DEFLATE, bzip2, LZMA-Alone, and XZ. Acceptance requires a complete stream; prefix-only or trailing-garbage output is rejected. Even a complete stream is not emitted without independent validation.",
        "- 16-byte repetition differences remain fingerprint observations only. Neither a 16-byte block width nor high entropy proves AES or encryption.",
        "- No XOR key search is repeated here: PHASE 03 already tested all 256 single-byte keys and the identified fixed patterns; none showed a decoding gain. PHASE 03 also tested 16-/32-bit swaps.",
        "- Descriptor checksum candidates: no CRC-32, Adler-32, simple sums/XOR, or CRC-16 candidate matched any of the seven stored fields. This is a bounded negative result, not an exhaustive checksum identification.",
        "- Version differential is blocked: this checkout contains only v1.3.0; no matching v1.2.9 or other same-board image is available for a valid diff.",
        "- No matching offline updater/decoder or key schedule is present in the checkout. No key guessing or bypass was attempted; known-plaintext analysis was not justified because there is no validated plaintext/ciphertext block correspondence.", "",
        "## Per-segment probe ledger", "",
        "| Segment | Offset | Bytes | SHA-256 | Entropy | 16-byte repeated blocks | Compression probes |",
        "|---|---:|---:|---|---:|---:|---:|",
    ]
    for row in report["segments"]:
        block = row["block16"]
        n = row["decoder_complete_streams"]
        lines.append(f"| `{row['segment']}` | `{row['source_offset']}` | {row['size']:,} | `{row['sha256']}` | {row['entropy_bits_per_byte']:.4f} | {block['repeated_distinct']} distinct ({block['repeated_blocks_beyond_first']} excess) | {n}/6 complete |")
    lines += [
        "", "## Conclusions and remaining blockers", "",
        "**Confirmed:** the tested standard streams do not provide a validated decode; all source slices match the PHASE 03 fingerprints; no decoded file was created. PHASE 03's tested common transforms and descriptor checksum candidates are documented above and in `reports/signature-scan.md`.", "",
        "**Probable only:** at least two aligned 16-byte repetition classes occur among payloads. This is compatible with different payload regimes (including block processing) but is not enough to label either class plaintext or ciphertext.", "",
        "**Unresolved:** payload encoding and transform order; exact checksum/digest semantics; cryptographic key or proprietary decoder; matching-version differential. To resume, obtain an authentic same-board comparison firmware or matching vendor updater/decoder and verify its provenance before analysis. Continue with any accessible segments in PHASE 05 rather than labeling opaque bytes as code.", "",
        "No hardware-write or flashing operation was performed. The firmware input was not modified.", "",
    ]
    return "\n".join(lines)


def write_report(report: dict[str, object]) -> None:
    REPORT_JSON.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    REPORT_MD.write_text(render_markdown(report), encoding="utf-8")
