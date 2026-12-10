"""PHASE 04: recover (or precisely bound) the payload transform layer.

Where PHASE 03 carved 16 sections and fingerprinted them, PHASE 04 asks the
narrow question PLAN.md poses next: *what transform, if any, converts those
bytes into their actual plaintext before disassembly?*

The module is deliberately conservative.  PLAN.md forbids labelling a range
"decrypted", "decompressed" or "code" without a validation oracle, and forbids
random trial-and-error without one.  Every probe in this module therefore has
an explicit oracle:

``identity / field parse``
    The seven plaintext structures are re-parsed from the image and validated
    against the descriptor chain, the two byte-identical metadata TLV records,
    the SPHE15 header geometry and the whole-image CRC-32 trailer.  This is a
    *decode of structure*, not of an encryption layer.
``standard decoder``
    Six standard decompressors at seven offsets per segment.  A hit is accepted
    only when it is long enough, structured, and compatible with the declared
    unpacked size; an accidental short decode is rejected.
``simple transform``
    ~800 deterministic byte/word transforms per encoded segment (single-byte
    XOR/add/sub, 16-byte repeating XOR with the two known block patterns,
    word swaps, rotations, nibble swap).  Accepted only on a known magic, a
    long text-like run, or a MIPS-like instruction profile.
``checksum oracle``
    The nine unexplained 32-bit digest fields are treated as known-answer
    tests: every simple transform of every declared payload is hashed with six
    standard checksum variants.  A match would validate a transform; none
    occurs.  This also tests whether the digest is over stored rather than
    unpacked bytes.
``AES key census``
    A pure-Python AES forward cipher (``thdpl.aes``) tests weak/vendor-derived
    keys against the hypothesis that the dominant 16-byte block is the ECB/CBC
    encryption of an all-zero plaintext block.  No key is recovered; the
    required key is named precisely in the blocked-region ledger.
``block-layer decomposition``
    A lossless, round-trip-validated 16-byte block dictionary over the four
    block-structured regions.  This *reveals structure* (105 distinct repeated
    ciphertext blocks, all 16-byte aligned) but is explicitly not a decryption.

The final verdict is a negative one, and it is stated as such: no encrypted
payload is converted to plaintext in this phase.  The seven plaintext
structures are decoded and validated, the block layer is characterised and
reproducibly decomposed, and the nine encoded regions are listed as blocked
with the exact missing requirement.  A ``diff`` command is provided for the
public v1.2.9 sibling image; that image is not retrievable in this analysis
environment, so the differential attempt is recorded as a blocker rather than
silently skipped.

Confidence vocabulary is inherited from PHASE 01: ``confirmed`` (re-derived
with a passing test), ``probable``, ``hypothesis``, ``unresolved``.
"""

from __future__ import annotations

import bz2
import csv
import hashlib
import io
import json
import lzma
import math
import re
import struct
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Sequence

from . import aes
from .carve import (
    PATTERN_A,
    PATTERN_B,
    SubEntry,
    ascii_strings,
    build_segment_defs,
    parse_subentries,
    rich_printable_run,
)
from .container import entropy, find_all, find_descriptors, hexs

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

SCHEMA = "thdpl/transform-pipeline/v1"
PHASE = "04"

#: The four regions PHASE 03 found to carry repeated 16-byte blocks.
BLOCK_REGIONS = ("head-block-2", "config-area", "payload-1", "pre-header")

#: Segments whose bytes are already readable vendor structures (no transform).
PLAINTEXT_SEGMENTS = (
    "descriptor-record@0x0010000",
    "descriptor-record@0x0026400",
    "descriptor-record@0x0080000",
    "loader-record",
    "metadata-block-1",
    "sphe-header-area",
    "container-trailer",
)

#: The nine segments whose content is not plaintext and not decoded here.
ENCODED_SEGMENTS = (
    "head-block-1",
    "head-block-2",
    "config-area",
    "payload-1",
    "payload-2",
    "mid-payload",
    "payload-3",
    "bulk-tail",
    "pre-header",
)

#: Declared payload segments carry an LMA and an unpacked size; these are the
#: ranges the checksum oracle tests against the stored digest fields.
PAYLOAD_SEGMENTS = (
    "payload-1",
    "payload-2",
    "mid-payload",
    "payload-3",
    "bulk-tail",
    "pre-header",
    "sphe-header-area",
)

#: Standard 4+ byte magics used as a strict "a decoder produced a container"
#: oracle.  Short magics are excluded because they occur by chance.
MAGICS: tuple[tuple[str, bytes], ...] = (
    ("ELF", b"\x7fELF"),
    ("uImage", b"\x27\x05\x19\x56"),
    ("SquashFS", b"hsqs"),
    ("CramFS", b"\x45\x3d\xcd\x28"),
    ("ZIP", b"PK\x03\x04"),
    ("gzip", b"\x1f\x8b\x08"),
    ("xz", b"\xfd7zXZ\x00"),
    ("zstd", b"\x28\xb5\x2f\xfd"),
    ("LZ4", b"\x04\x22\x4d\x18"),
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("ROMFS", b"-rom1fs-"),
)

#: Decompressor names tried at every probe offset.
DECODERS = ("zlib", "gzip", "raw-deflate", "bzip2", "lzma-alone", "xz")

#: Offsets (relative to a segment) at which a framed stream may start.  PHASE
#: 03 probed offset 0 only; PHASE 04 also probes past a possible vendor header.
PROBE_OFFSETS = (0, 0x10, 0x20, 0x40, 0x100, 0x400, 0x1000)

#: Maximum bytes handed to a decompressor probe (bounds accidental expansion).
DECODER_PROBE_BYTES = 1 << 18

#: Sample size for the byte/word transform sweep (per encoded segment).
SIMPLE_PROBE_BYTES = 1 << 14

#: Minimum rich text-like run for a transform to be accepted (PHASE 03 uses 32).
RICH_RUN_ACCEPT = 32

#: Minimum output of a standard decoder to be considered more than an accident.
MIN_DECODED_BYTES = 1024

#: The publicly listed sibling release.  It is a lead for differential
#: known-plaintext analysis, not evidence about this image's contents.
REFERENCE_VERSION = "v1.2.9 (2025-03-10)"
REFERENCE_URL = (
    "https://vitordasani.com/user/images/atulizacoes/duosat/"
    "Duosat-Troy-HD-Platinum_v1.2.9_2025-03-10.zip"
)
REFERENCE_LISTING = "https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum"
REFERENCE_BLOCKER = (
    "the analysis sandbox permits outbound network access only to the code/package "
    "hosts listed by the environment; a direct fetch of the vendor ZIP was attempted "
    "and refused by the network policy. No v1.2.9 bytes were available for a diff."
)

#: The precise remaining requirement for the blocked regions.
BLOCKER_REQUIREMENT = (
    "the 16-byte block-cipher key and mode/IV (AES-128/256-ECB or an equivalent "
    "vendor block cipher is consistent with the aligned repeated blocks), plus the "
    "transform used by the four uniform high-entropy regions; both must come from a "
    "vendor updater/loader binary, a decrypted matching dump, or a differential "
    "known-plaintext pair. The digest algorithm behind the header +0x00 / sub-entry "
    "+0x08 fields must also be identified before any candidate plaintext can be "
    "validated against those fields."
)


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def _u32le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _u32be(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def _csv_bytes(fieldnames: Sequence[str], rows: Iterable[dict[str, object]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buffer.getvalue().encode("utf-8")


def _json_bytes(payload: object) -> bytes:
    return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _pct(value: float) -> str:
    return f"{value * 100:.2f}%"


def _region_of(offset: int, segments: Sequence[object]) -> str:
    for segment in segments:
        if segment.offset <= offset < segment.end:  # type: ignore[attr-defined]
            return segment.name  # type: ignore[attr-defined]
    return "padding/unmapped"


# --------------------------------------------------------------------------- #
# Segment discovery and classification
# --------------------------------------------------------------------------- #


def discover_segments(data: bytes) -> tuple[list[object], dict[int, list[SubEntry]], list[object]]:
    """Re-derive the PHASE 03 segment geometry from the image (no hard-coded map)."""
    records = find_descriptors(data)
    subentries: dict[int, list[SubEntry]] = {}
    for record in records:
        offset = record.offset  # type: ignore[attr-defined]
        header_size = record.data_offset - offset  # type: ignore[attr-defined]
        entries, _, _ = parse_subentries(data, offset, header_size)
        subentries[offset] = entries
    segments = build_segment_defs(data, records, subentries)
    return records, subentries, segments


@dataclass(frozen=True)
class RegionVerdict:
    """PHASE 04 classification of one PHASE 03 segment."""

    name: str
    offset: int
    length: int
    kind: str
    transform: str
    status: str
    confidence: str
    entropy: float
    evidence: str
    validation: tuple[str, ...]
    blocker: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "segment": self.name,
            "offset": hexs(self.offset),
            "length": hexs(self.length),
            "length_dec": self.length,
            "kind": self.kind,
            "transform": self.transform,
            "status": self.status,
            "confidence": self.confidence,
            "entropy": round(self.entropy, 4),
            "evidence": self.evidence,
            "validation": list(self.validation),
            "blocker": self.blocker,
        }


def classify_regions(data: bytes, segments: Sequence[object]) -> list[RegionVerdict]:
    """Assign each segment to plaintext / block-encoded / uniform-encoded."""
    out: list[RegionVerdict] = []
    for segment in segments:
        name = segment.name  # type: ignore[attr-defined]
        blob = data[segment.offset : segment.end]  # type: ignore[attr-defined]
        ent = entropy(blob)
        if name in PLAINTEXT_SEGMENTS:
            out.append(
                RegionVerdict(
                    name=name,
                    offset=segment.offset,  # type: ignore[attr-defined]
                    length=segment.length,  # type: ignore[attr-defined]
                    kind="plaintext-structure",
                    transform="identity + field parse",
                    status="decoded (structure)",
                    confidence="confirmed",
                    entropy=ent,
                    evidence="vendor tag/field geometry + independent CRC/trailer checks",
                    validation=(
                        "descriptor-chain" if name.startswith("descriptor") else "structure-fields",
                        "sha256(input slice) == sha256(decoded structure source)",
                    ),
                )
            )
        elif name in BLOCK_REGIONS:
            out.append(
                RegionVerdict(
                    name=name,
                    offset=segment.offset,  # type: ignore[attr-defined]
                    length=segment.length,  # type: ignore[attr-defined]
                    kind="encoded-block-structured",
                    transform="unresolved 16-byte block transform",
                    status="blocked",
                    confidence="confirmed (pattern) / hypothesis (cipher)",
                    entropy=ent,
                    evidence=">=3x repeated 16-byte blocks, all file-offset aligned; no key",
                    validation=("block-dictionary round trip", "16-byte alignment census"),
                    blocker=BLOCKER_REQUIREMENT,
                )
            )
        else:
            out.append(
                RegionVerdict(
                    name=name,
                    offset=segment.offset,  # type: ignore[attr-defined]
                    length=segment.length,  # type: ignore[attr-defined]
                    kind="encoded-uniform",
                    transform="unresolved (compression / stream cipher / random data)",
                    status="blocked",
                    confidence="unresolved",
                    entropy=ent,
                    evidence="uniform byte histogram; no repeated 16-byte block, no standard framing",
                    validation=("standard-decoder negative", "simple-transform negative"),
                    blocker=BLOCKER_REQUIREMENT,
                )
            )
    return out


# --------------------------------------------------------------------------- #
# Plaintext structure decode
# --------------------------------------------------------------------------- #


def decode_structures(
    data: bytes,
    records: Sequence[object],
    subentries: dict[int, list[SubEntry]],
    segments: Sequence[object],
) -> dict[str, object]:
    """Parse the seven plaintext vendor structures into a reviewable record."""
    record_rows = []
    stored_fields: list[dict[str, object]] = []
    for record in records:
        row = record.as_dict()  # type: ignore[attr-defined]
        record_rows.append(row)
        stored_fields.append(
            {
                "field": f"header@{hexs(record.offset)}+0x00",  # type: ignore[attr-defined]
                "value": f"0x{record.magic:08X}",  # type: ignore[attr-defined]
                "role": "unexplained digest",
            }
        )
    for offset, entries in subentries.items():
        for entry in entries:
            if entry.is_nonempty:
                stored_fields.append(
                    {
                        "field": f"sub{entry.index}@{hexs(entry.entry_offset)}+0x08",
                        "value": f"0x{entry.checksum:08X}",
                        "role": "unexplained digest",
                    }
                )

    metadata_needle = b"\x4b\x00tftp://cdtftp01/user name/rom_net_upgrade.bin"
    metadata_offsets = find_all(data, metadata_needle)
    metadata_rows = []
    for offset in metadata_offsets:
        prefix = int.from_bytes(data[offset : offset + 2], "little")
        body = data[offset + 2 : offset + 2 + prefix]
        tokens = [part.decode("ascii", "replace") for part in body.split(b"\x00") if part]
        metadata_rows.append(
            {
                "offset": hexs(offset),
                "length_prefix": prefix,
                "body_sha256": _sha256(body),
                "strings": tokens,
            }
        )

    sphe_offset = data.find(b"SPHE15")
    sphe = {
        "offset": hexs(sphe_offset) if sphe_offset >= 0 else None,
        "magic": "SPHE15",
        "dword_08_le": f"0x{_u32le(data, sphe_offset + 0x08):08X}" if sphe_offset >= 0 else None,
        "length_field_le": f"0x{_u32le(data, sphe_offset + 0x0C):08X}" if sphe_offset >= 0 else None,
        "length_field_implies_end": hexs(0x80000 + _u32le(data, sphe_offset + 0x0C))
        if sphe_offset >= 0
        else None,
        "build_stamp_hex": data[sphe_offset + 0x10 : sphe_offset + 0x1C].hex()
        if sphe_offset >= 0
        else None,
    }
    loader_offset = data.find(b"LOADER\n")
    loader = {
        "offset": hexs(loader_offset) if loader_offset >= 0 else None,
        "tag": "LOADER\\n",
        "build_stamp_hex": data[loader_offset + 0x16 : loader_offset + 0x22].hex()
        if loader_offset >= 0
        else None,
        "dwords": [
            f"0x{_u32le(data, loader_offset + pos):08X}"
            for pos in range(8, min(0x80, len(data) - loader_offset) - 3, 4)
        ][:24]
        if loader_offset >= 0
        else [],
    }
    trailer = {
        "offset": hexs(len(data) - 16),
        "magic": "!BCV",
        "stored_crc32_be": f"0x{_u32be(data, len(data) - 4):08X}",
        "computed_crc32": f"0x{zlib.crc32(data[:-16]) & 0xFFFFFFFF:08X}",
        "verified": (zlib.crc32(data[:-16]) & 0xFFFFFFFF) == _u32be(data, len(data) - 4),
    }
    return {
        "schema": "thdpl/plaintext-structures/v1",
        "phase": PHASE,
        "descriptor_records": record_rows,
        "subentries": [
            entry.as_dict()
            for entries in subentries.values()
            for entry in entries
            if entry.is_nonempty
        ],
        "unexplained_digest_fields": stored_fields
        + [
            {"field": "sphe15@+0x08", "value": sphe["dword_08_le"], "role": "unexplained dword"},
            {
                "field": "sphe15@0xCBA0FC",
                "value": f"0x{_u32le(data, 0xCBA0FC):08X}",
                "role": "unexplained dword",
            },
        ],
        "metadata_tlv_records": metadata_rows,
        "sphe15_header": sphe,
        "loader_record": loader,
        "container_trailer": trailer,
        "note": (
            "identity transform: these bytes are plaintext in the image. This record "
            "parses their fields; it does not decrypt anything."
        ),
    }


def structural_validation(
    data: bytes, structures: dict[str, object], records: Sequence[object], segments: Sequence[object]
) -> dict[str, dict[str, object]]:
    """Independent checks that make the identity/field-parse decode meaningful."""
    checks: dict[str, dict[str, object]] = {}

    chain_ok = (
        len(records) == 3
        and all(r.sentinel == 0x40000000 and r.flags == 1 for r in records)  # type: ignore[attr-defined]
        and [r.next_record for r in records] == [0x26400, 0x80000, 0]  # type: ignore[attr-defined]
        and all(r.data_offset % 0x400 == 0 and r.data_end <= len(data) for r in records)  # type: ignore[attr-defined]
    )
    checks["descriptor-chain"] = {
        "passed": chain_ok,
        "observed": f"{len(records)} records, next={[r.next_record for r in records]}",  # type: ignore[attr-defined]
        "expected": "3 records, chain 0x10000 -> 0x26400 -> 0x80000 -> 0",
    }

    sphe_offset = data.find(b"SPHE15")
    length_ok = (
        sphe_offset == 0xCBA000
        and _u32le(data, sphe_offset + 0x0C) == 0xC3A000
        and 0x80000 + _u32le(data, sphe_offset + 0x0C) == sphe_offset
    )
    checks["sphe15-length-geometry"] = {
        "passed": length_ok,
        "observed": f"SPHE15 at {hexs(sphe_offset)}, field 0x{_u32le(data, sphe_offset + 0x0C):08X}",
        "expected": "0xCBA000 and 0x00C3A000 (0x80000 + field == header offset)",
    }

    meta = structures["metadata_tlv_records"]
    meta_ok = (
        isinstance(meta, list)
        and len(meta) == 2
        and all(int(row["length_prefix"]) == 75 for row in meta)  # type: ignore[index]
        and meta[0]["body_sha256"] == meta[1]["body_sha256"]  # type: ignore[index]
        and "tftp://cdtftp01/user name/rom_net_upgrade.bin" in meta[0]["strings"]  # type: ignore[index]
    )
    checks["metadata-tlv-copies"] = {
        "passed": bool(meta_ok),
        "observed": f"{len(meta) if isinstance(meta, list) else 0} copies, identical="
        f"{meta[0]['body_sha256'] == meta[1]['body_sha256'] if isinstance(meta, list) and len(meta) == 2 else False}",
        "expected": "2 byte-identical 0x004B-length records with the TFTP URL",
    }

    loader_offset = data.find(b"LOADER\n")
    sphe_stamp = data[sphe_offset + 0x10 : sphe_offset + 0x1C]
    loader_stamp = data[loader_offset + 0x16 : loader_offset + 0x22] if loader_offset >= 0 else b""
    shared = find_all(data, b"\xff\x04\xff\x05")
    loader_ok = loader_offset == 0x54A78 and loader_stamp == sphe_stamp and len(shared) == 2
    checks["loader-and-shared-fragment"] = {
        "passed": loader_ok,
        "observed": f"LOADER at {hexs(loader_offset)}, stamp match={loader_stamp == sphe_stamp}, "
        f"ff04ff05 hits={len(shared)}",
        "expected": "0x54A78, matching 12-byte build stamp, 2 shared fragments",
    }

    trailer = structures["container_trailer"]
    crc_ok = bool(isinstance(trailer, dict) and trailer.get("verified"))
    checks["container-trailer-crc32"] = {
        "passed": crc_ok,
        "observed": f"stored={trailer.get('stored_crc32_be') if isinstance(trailer, dict) else '?'} "
        f"computed={trailer.get('computed_crc32') if isinstance(trailer, dict) else '?'}",
        "expected": "big-endian CRC-32 over [0x0, size-16)",
    }
    return checks


# --------------------------------------------------------------------------- #
# Checksum known-answer oracle
# --------------------------------------------------------------------------- #


def digest_variants(blob: bytes, sum32: int | None = None) -> dict[str, int]:
    """Six standard 32-bit digests over one candidate byte stream.

    ``sum32`` can be supplied by the caller when it is already known from a
    byte histogram (single-byte XOR keys), which avoids a Python-level pass
    over an 11 MiB payload for every one of the 255 keys.
    """
    crc = zlib.crc32(blob) & 0xFFFFFFFF
    return {
        "crc32": crc,
        "crc32_inverted": crc ^ 0xFFFFFFFF,
        "adler32": zlib.adler32(blob) & 0xFFFFFFFF,
        "sum32": (sum(blob) & 0xFFFFFFFF) if sum32 is None else sum32,
        "md5_prefix_le": int.from_bytes(hashlib.md5(blob).digest()[:4], "little"),
        "sha1_prefix_le": int.from_bytes(hashlib.sha1(blob).digest()[:4], "little"),
    }


def xor_repeating(blob: bytes, key: bytes) -> bytes:
    """XOR ``blob`` with a repeating ``key`` using C-speed strided translation."""
    out = bytearray(blob)
    for phase, byte in enumerate(key):
        table = bytes(value ^ byte for value in range(256))
        out[phase :: len(key)] = bytes(blob[phase :: len(key)]).translate(table)
    return bytes(out)


def swap16(blob: bytes) -> bytes:
    pairs = (len(blob) // 2) * 2
    out = bytearray(blob)
    out[0:pairs:2] = blob[1:pairs:2]
    out[1:pairs:2] = blob[0:pairs:2]
    return bytes(out)


def swap32(blob: bytes) -> bytes:
    quads = (len(blob) // 4) * 4
    out = bytearray(blob)
    # Reverse each 4-byte word with four C-speed slice assignments.
    a = blob[0:quads:4]
    b = blob[1:quads:4]
    c = blob[2:quads:4]
    d = blob[3:quads:4]
    out[0:quads:4] = d
    out[1:quads:4] = c
    out[2:quads:4] = b
    out[3:quads:4] = a
    return bytes(out)


def checksum_transforms(blob: bytes) -> Iterator[tuple[str, str, bytes]]:
    """The transform families tested against the stored digest fields.

    These are the reversible whole-payload transforms that a vendor tool could
    plausibly apply before storing a checksum.  Add/rotate variants are covered
    separately by :func:`simple_transform_probes` on a sample; including them
    here too would multiply the cost of hashing the 11 MiB bulk payload without
    adding a new family.
    """
    yield ("identity", "none", blob)
    for key in range(1, 256):
        table = bytes(value ^ key for value in range(256))
        yield ("xor8", f"0x{key:02X}", blob.translate(table))
    for name, key in (("xor16-a", PATTERN_A), ("xor16-b", PATTERN_B)):
        yield (name, key.hex(), xor_repeating(blob, key))
    yield ("swap16", "16-bit word byte swap", swap16(blob))
    yield ("swap32", "32-bit word byte reversal", swap32(blob))


def simple_transforms(blob: bytes) -> Iterator[tuple[str, str, bytes]]:
    """Yield ``(family, parameters, transformed bytes)`` for one byte stream.

    Every transform is a bijection on bytes, so entropy alone can never accept
    one; the caller applies structural oracles instead.
    """
    yield from checksum_transforms(blob)
    for shift in range(1, 8):
        table = bytes(((value << shift) | (value >> (8 - shift))) & 0xFF for value in range(256))
        yield ("rotl8", str(shift), blob.translate(table))
    table = bytes(((value << 4) | (value >> 4)) & 0xFF for value in range(256))
    yield ("nibble-swap", "4-bit halves", blob.translate(table))
    for key in range(1, 256):
        table = bytes((value + key) & 0xFF for value in range(256))
        yield ("add8", f"0x{key:02X}", blob.translate(table))
    for key in range(1, 256):
        table = bytes((value - key) & 0xFF for value in range(256))
        yield ("sub8", f"0x{key:02X}", blob.translate(table))


def checksum_oracle_scan(
    data: bytes, segments: Sequence[object], stored_values: Iterable[int]
) -> dict[str, object]:
    """Known-answer test: does any simple transform hash to a stored digest?

    The nine unexplained 32-bit fields are treated as a validation oracle.  A
    match would mean a transform was found *and* the digest is over stored
    bytes; a clean sweep means either the digest covers unpacked plaintext or
    uses a non-standard algorithm.  Either way the result is reproducible.
    """
    wanted = set(stored_values)
    payloads = [s for s in segments if s.name in PAYLOAD_SEGMENTS]  # type: ignore[attr-defined]
    matches: list[dict[str, object]] = []
    per_payload: list[dict[str, object]] = []
    probes = 0
    per_transform_count = len(list(checksum_transforms(b"")))
    for segment in payloads:
        blob = data[segment.offset : segment.end]  # type: ignore[attr-defined]
        histogram = Counter(blob)
        found = 0
        for family, params, out in checksum_transforms(blob):
            probes += 1
            # For a single-byte XOR, sum32 follows from the source histogram:
            # sum(b ^ k) == sum(count[v] * (v ^ k)).  Everything else is a
            # handful of transforms, so a direct sum is cheap there.
            known_sum = (
                sum(count * (value ^ int(params, 16)) for value, count in histogram.items())
                & 0xFFFFFFFF
                if family == "xor8"
                else None
            )
            for algorithm, value in digest_variants(out, known_sum).items():
                if value in wanted:
                    found += 1
                    matches.append(
                        {
                            "segment": segment.name,  # type: ignore[attr-defined]
                            "transform": family,
                            "parameters": params,
                            "algorithm": algorithm,
                            "value": f"0x{value:08X}",
                        }
                    )
        per_payload.append(
            {
                "segment": segment.name,  # type: ignore[attr-defined]
                "input_sha256": _sha256(blob),
                "input_size": len(blob),
                "transforms_tested": per_transform_count,
                "matches": found,
            }
        )
    return {
        "stored_digest_fields": [f"0x{value:08X}" for value in sorted(wanted)],
        "stored_field_count": len(wanted),
        "payloads_tested": len(payloads),
        "transforms_per_payload": per_transform_count,
        "digest_algorithms": sorted(digest_variants(b"").keys()),
        "probes": probes,
        "matches": matches,
        "per_payload": per_payload,
        "verdict": (
            "no standard 32-bit digest of any simply transformed stored payload "
            "matches any unexplained digest field"
            if not matches
            else "MATCH FOUND - a transform is validated by a stored digest"
        ),
        "limitation": (
            "custom CRC polynomials, truncated cryptographic digests other than "
            "MD5/SHA-1 prefixes, and digests over unpacked plaintext are not "
            "covered; the latter cannot be tested until a decoder exists"
        ),
    }


# --------------------------------------------------------------------------- #
# Standard decoder probes
# --------------------------------------------------------------------------- #


def _try_decode(name: str, blob: bytes) -> bytes | None:
    """Try one framed decompressor with a hard output cap.

    A random LZMA-Alone header can claim a multi-gigabyte dictionary, so every
    decoder is driven through a decompressor object with ``max_length`` rather
    than the one-shot convenience function.  This keeps a hostile/random probe
    from exhausting the analysis host.
    """
    cap = DECODER_PROBE_BYTES * 4
    try:
        if name == "zlib":
            return zlib.decompressobj().decompress(blob, cap)
        if name == "gzip":
            return zlib.decompressobj(31).decompress(blob, cap)
        if name == "raw-deflate":
            return zlib.decompressobj(-15).decompress(blob, cap)
        if name == "bzip2":
            return bz2.BZ2Decompressor().decompress(blob, max_length=cap)
        if name == "lzma-alone":
            # Validate the 5-byte properties/dictionary header before handing
            # random bytes to liblzma (which would otherwise allocate eagerly).
            if len(blob) < 5 or blob[0] > 0x5D:
                return None
            dict_size = int.from_bytes(blob[1:5], "little")
            if dict_size > (1 << 26):
                return None
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(blob, max_length=cap)
        if name == "xz":
            if not blob.startswith(b"\xfd7zXZ\x00"):
                return None
            return lzma.LZMADecompressor(format=lzma.FORMAT_XZ).decompress(blob, max_length=cap)
    except (OSError, EOFError, lzma.LZMAError, zlib.error, ValueError, MemoryError):
        return None
    return None


def standard_decoder_probes(data: bytes, segments: Sequence[object]) -> dict[str, object]:
    """Breadth-first framed-decoder sweep with a strict acceptance oracle."""
    attempts: list[dict[str, object]] = []
    accepted: list[dict[str, object]] = []
    by_segment: dict[str, int] = defaultdict(int)
    for segment in segments:
        name = segment.name  # type: ignore[attr-defined]
        blob = data[segment.offset : segment.end]  # type: ignore[attr-defined]
        unpacked = segment.unpacked  # type: ignore[attr-defined]
        for offset in PROBE_OFFSETS:
            if offset >= len(blob):
                continue
            window = blob[offset : offset + DECODER_PROBE_BYTES]
            for decoder in DECODERS:
                by_segment[name] += 1
                out = _try_decode(decoder, window)
                if out is None:
                    continue
                ent = entropy(out) if out else 0.0
                magic = next((m for m, sig in MAGICS if out.startswith(sig)), "")
                rich, _ = rich_printable_run(out[:4096], window[:4096])
                plausible_size = unpacked is None or len(out) <= int(unpacked) * 3 // 2
                structured = ent < 7.5 or bool(magic) or rich >= RICH_RUN_ACCEPT
                ok = len(out) >= MIN_DECODED_BYTES and structured and plausible_size
                row = {
                    "segment": name,
                    "offset": hexs(segment.offset + offset),  # type: ignore[attr-defined]
                    "decoder": decoder,
                    "output_size": len(out),
                    "entropy": round(ent, 4),
                    "magic": magic,
                    "rich_run": rich,
                    "accepted": ok,
                }
                attempts.append(row)
                if ok:
                    accepted.append(row)
    return {
        "decoders": list(DECODERS),
        "offsets": [hexs(o) for o in PROBE_OFFSETS],
        "probe_window": DECODER_PROBE_BYTES,
        "attempts": sum(by_segment.values()),
        "per_segment": dict(sorted(by_segment.items())),
        "non_rejecting_probes": attempts[:40],
        "accepted": accepted,
        "acceptance_rule": (
            f"output >= {MIN_DECODED_BYTES} bytes AND (entropy < 7.5 OR known 4+ byte "
            f"magic OR text-like run >= {RICH_RUN_ACCEPT}) AND output <= 1.5x "
            "declared unpacked size when known"
        ),
    }


# --------------------------------------------------------------------------- #
# Simple byte/word transform sweep
# --------------------------------------------------------------------------- #


def _mips_profile(blob: bytes) -> dict[str, float | int]:
    """Cheap MIPS32-LE plausibility metrics for a candidate instruction stream.

    Real MIPS32 little-endian code has a strongly non-uniform high byte (opcode
    + rs), frequent ``addiu sp,sp,-N`` prologues and ``jr ra`` epilogues.  A
    random byte stream has ~25% high bytes below 0x40 and essentially none of
    the two signatures.  This is an oracle, not a disassembler.
    """
    quads = (len(blob) // 4) * 4
    if quads < 64:
        return {"high_byte_lt_0x40": 0.0, "prologues": 0, "epilogues": 0}
    high = blob[3:quads:4]
    small = sum(1 for byte in high if byte < 0x40)
    # Little-endian MIPS32: ``addiu sp,sp,-N`` is 0x27BDFFxx, stored as
    # ``xx FF BD 27``; ``jr ra`` is 0x03E00008, stored as ``08 00 E0 03``.
    prologues = blob.count(b"\xff\xbd\x27")
    epilogues = blob.count(b"\x08\x00\xe0\x03")
    return {
        "high_byte_lt_0x40": small / len(high),
        "prologues": prologues,
        "epilogues": epilogues,
    }


def simple_transform_probes(data: bytes, segments: Sequence[object]) -> dict[str, object]:
    """Sweep deterministic byte/word transforms; accept only on a hard oracle."""
    families: dict[str, dict[str, object]] = defaultdict(
        lambda: {"tested": 0, "best_rich_run": 0, "best_mips": 0.0, "best_magic": 0, "accepted": 0}
    )
    accepted: list[dict[str, object]] = []
    best_candidates: list[dict[str, object]] = []
    notable_rejections: list[dict[str, object]] = []
    for segment in segments:
        if segment.name not in ENCODED_SEGMENTS:  # type: ignore[attr-defined]
            continue
        blob = data[segment.offset : segment.end]  # type: ignore[attr-defined]
        sample = blob[:SIMPLE_PROBE_BYTES]
        for family, params, out in simple_transforms(sample):
            stats = families[family]
            stats["tested"] = int(stats["tested"]) + 1
            magic = sum(1 for _, sig in MAGICS if sig in out[:4096])
            rich, _ = rich_printable_run(out, sample)
            mips = _mips_profile(out)
            mips_score = float(mips["high_byte_lt_0x40"])
            stats["best_rich_run"] = max(int(stats["best_rich_run"]), rich)
            stats["best_mips"] = max(float(stats["best_mips"]), mips_score)
            stats["best_magic"] = max(int(stats["best_magic"]), magic)
            ok = (
                family != "identity"
                and (
                    magic > 0
                    or rich >= RICH_RUN_ACCEPT
                    or (mips_score >= 0.70 and int(mips["prologues"]) >= 4)
                )
            )
            if ok:
                stats["accepted"] = int(stats["accepted"]) + 1
                accepted.append(
                    {
                        "segment": segment.name,  # type: ignore[attr-defined]
                        "transform": family,
                        "parameters": params,
                        "magic_hits": magic,
                        "rich_run": rich,
                        "mips_high_byte_ratio": round(mips_score, 4),
                        "prologues": mips["prologues"],
                    }
                )
            elif mips_score >= 0.70:
                # A transform that merely zeroes the known repeated blocks
                # inflates the high-byte ratio without producing code. Record
                # it so the guard against this false positive is visible.
                notable_rejections.append(
                    {
                        "segment": segment.name,  # type: ignore[attr-defined]
                        "transform": family,
                        "parameters": params,
                        "mips_high_byte_ratio": round(mips_score, 4),
                        "prologues": mips["prologues"],
                        "epilogues": mips["epilogues"],
                        "reason": "high-byte ratio alone is not MIPS code; no stack prologues",
                    }
                )
            if rich >= 12 or magic or mips_score >= 0.4:
                best_candidates.append(
                    {
                        "segment": segment.name,  # type: ignore[attr-defined]
                        "transform": family,
                        "parameters": params,
                        "magic_hits": magic,
                        "rich_run": rich,
                        "mips_high_byte_ratio": round(mips_score, 4),
                    }
                )
    best_candidates.sort(
        key=lambda row: (row["magic_hits"], row["rich_run"], row["mips_high_byte_ratio"]),
        reverse=True,
    )
    return {
        "sample_bytes": SIMPLE_PROBE_BYTES,
        "segments_tested": len(ENCODED_SEGMENTS),
        "transforms_per_segment": len(list(simple_transforms(b""))),
        "families": dict(sorted(families.items())),
        "best_candidates": best_candidates[:12],
        "notable_rejections": notable_rejections[:12],
        "accepted": accepted,
        "acceptance_rule": (
            f"non-identity transform AND (known 4+ byte magic OR text-like run >= "
            f"{RICH_RUN_ACCEPT} OR MIPS high-byte ratio >= 0.70 with >= 4 stack prologues)"
        ),
        "note": (
            "byte bijections leave entropy unchanged, so entropy is deliberately not "
            "used as an acceptance oracle here"
        ),
    }


# --------------------------------------------------------------------------- #
# 16-byte block layer: codebook, symbol map, lossless round trip
# --------------------------------------------------------------------------- #


@dataclass
class BlockLayer:
    codebook: list[dict[str, object]]
    symbol_rows: list[dict[str, object]]
    unique_blocks: bytes
    roundtrip_sha256: str
    original_sha256: str
    total_blocks: int
    repeated_occurrences: int
    unaligned_in_encoded: int
    random_expectation: str

    @property
    def roundtrip_ok(self) -> bool:
        return self.roundtrip_sha256 == self.original_sha256

    def as_dict(self) -> dict[str, object]:
        return {
            "block_size": 16,
            "regions": [row["region"] for row in self.symbol_rows],
            "total_blocks": self.total_blocks,
            "distinct_repeated_blocks": len(self.codebook),
            "repeated_occurrences": self.repeated_occurrences,
            "repeat_share": round(self.repeated_occurrences / self.total_blocks, 6)
            if self.total_blocks
            else 0.0,
            "unaligned_occurrences_in_encoded_regions": self.unaligned_in_encoded,
            "random_expectation_for_one_triple_repeat": self.random_expectation,
            "codebook": self.codebook,
            "symbol_rows": self.symbol_rows,
            "unique_blocks_sha256": _sha256(self.unique_blocks),
            "unique_blocks_size": len(self.unique_blocks),
            "original_sha256": self.original_sha256,
            "roundtrip_sha256": self.roundtrip_sha256,
            "roundtrip_verified": self.roundtrip_ok,
        }


def block_layer(data: bytes, segments: Sequence[object]) -> BlockLayer:
    """Build a lossless block dictionary for the ECB-like encoded regions."""
    encoded = [s for s in segments if s.name in BLOCK_REGIONS]  # type: ignore[attr-defined]
    entries: list[tuple[str, int, bytes]] = []
    tails: dict[str, bytes] = {}
    for segment in encoded:
        blob = data[segment.offset : segment.end]  # type: ignore[attr-defined]
        full = (len(blob) // 16) * 16
        for index in range(0, full, 16):
            entries.append((segment.name, segment.offset + index, blob[index : index + 16]))  # type: ignore[attr-defined]
        tails[segment.name] = blob[full:]  # type: ignore[attr-defined]

    counts = Counter(block for _, _, block in entries)
    repeated = sorted(
        ((block, count) for block, count in counts.items() if count >= 3),
        key=lambda item: (-item[1], item[0]),
    )
    symbols = {block: f"B{index:03d}" for index, (block, _) in enumerate(repeated)}
    by_block: dict[bytes, list[int]] = defaultdict(list)
    for _, offset, block in entries:
        by_block[block].append(offset)

    encoded_bounds = [(s.offset, s.end) for s in encoded]  # type: ignore[attr-defined]
    unaligned = 0
    for block, _ in repeated:
        start = 0
        while True:
            hit = data.find(block, start)
            if hit < 0:
                break
            if any(lo <= hit < hi for lo, hi in encoded_bounds) and hit % 16:
                unaligned += 1
            start = hit + 1

    codebook_rows: list[dict[str, object]] = []
    for block, count in repeated:
        offsets = by_block[block]
        regions = Counter(_region_of(off, segments) for off in offsets)
        codebook_rows.append(
            {
                "symbol": symbols[block],
                "block_hex": block.hex(),
                "count": count,
                "first_offset": hexs(min(offsets)),
                "last_offset": hexs(max(offsets)),
                "regions": ",".join(f"{name}:{n}" for name, n in sorted(regions.items())),
                "aligned": all(off % 16 == 0 for off in offsets),
            }
        )

    symbol_rows: list[dict[str, object]] = []
    unique = bytearray()
    for segment in encoded:
        blob = data[segment.offset : segment.end]  # type: ignore[attr-defined]
        full = (len(blob) // 16) * 16
        tokens: list[str] = []
        for index in range(0, full, 16):
            block = blob[index : index + 16]
            if block in symbols:
                tokens.append(symbols[block])
            else:
                tokens.append("?")
                unique.extend(block)
        tail = tails[segment.name]  # type: ignore[attr-defined]
        unique.extend(tail)
        symbol_rows.append(
            {
                "region": segment.name,  # type: ignore[attr-defined]
                "offset": hexs(segment.offset),  # type: ignore[attr-defined]
                "length": hexs(segment.length),  # type: ignore[attr-defined]
                "block_count": full // 16,
                "tail_bytes": len(tail),
                "tail_hex": tail.hex(),
                "symbols": " ".join(tokens),
            }
        )

    # Round trip: re-encode the symbol stream and compare with the source.
    reconstructed = bytearray()
    lookup = {row["symbol"]: bytes.fromhex(str(row["block_hex"])) for row in codebook_rows}
    cursor = 0
    for row in symbol_rows:
        for token in str(row["symbols"]).split():
            if token == "?":
                reconstructed.extend(unique[cursor : cursor + 16])
                cursor += 16
            else:
                reconstructed.extend(lookup[token])
        tail_len = int(row["tail_bytes"])
        reconstructed.extend(unique[cursor : cursor + tail_len])
        cursor += tail_len
    assert cursor == len(unique), (cursor, len(unique))

    original = b"".join(data[s.offset : s.end] for s in encoded)  # type: ignore[attr-defined]
    n = len(entries)
    expectation = n**3 / (6 * 2**128) if n else 0.0
    return BlockLayer(
        codebook=codebook_rows,
        symbol_rows=symbol_rows,
        unique_blocks=bytes(unique),
        roundtrip_sha256=_sha256(bytes(reconstructed)),
        original_sha256=_sha256(original),
        total_blocks=n,
        repeated_occurrences=sum(count for _, count in repeated),
        unaligned_in_encoded=unaligned,
        random_expectation=f"{expectation:.3e}",
    )


def zero_block_map(data: bytes, segments: Sequence[object]) -> dict[str, object]:
    """Known-plaintext hypothesis map for the dominant repeated block.

    ``PATTERN_A`` is *hypothesised* to be the ciphertext of an all-zero 16-byte
    plaintext block (it occurs in exactly the regions that carry long zero
    fills).  This map records every occurrence; it does not decrypt the rest.
    """
    offsets = find_all(data, PATTERN_A)
    by_region = Counter(_region_of(off, segments) for off in offsets)
    runs: list[dict[str, object]] = []
    start = previous = offsets[0] if offsets else 0
    for off in offsets[1:]:
        if off != previous + 16:
            runs.append({"start": hexs(start), "end": hexs(previous + 16), "blocks": (previous - start) // 16 + 1})
            start = off
        previous = off
    if offsets:
        runs.append({"start": hexs(start), "end": hexs(previous + 16), "blocks": (previous - start) // 16 + 1})
    return {
        "block_hex": PATTERN_A.hex(),
        "plaintext_hypothesis": "16 zero bytes (ECB-like repeated plaintext block)",
        "confidence": "hypothesis",
        "occurrences": len(offsets),
        "all_16_byte_aligned": all(off % 16 == 0 for off in offsets),
        "by_region": dict(sorted(by_region.items())),
        "runs": runs,
        "first_offset": hexs(offsets[0]) if offsets else None,
        "last_offset": hexs(offsets[-1]) if offsets else None,
        "offsets": [hexs(off) for off in offsets],
        "note": "known-plaintext *candidate* only; without a key it cannot be extended to other blocks",
    }


# --------------------------------------------------------------------------- #
# AES key census
# --------------------------------------------------------------------------- #


def candidate_keys(data: bytes) -> list[tuple[str, bytes]]:
    """Curated weak/vendor-derived AES keys (never a brute-force key search)."""
    out: dict[bytes, str] = {}

    def add(label: str, key: bytes) -> None:
        if len(key) in (16, 24, 32):
            out.setdefault(key, label)

    plaintext_ranges = (
        (0x0, 0x1000, "image-head"),
        (0x10000, 0x10400, "descriptor-1"),
        (0x26400, 0x26800, "descriptor-2"),
        (0x54A78, 0x54AF8, "loader"),
        (0x7F01C, 0x7F069, "metadata-1"),
        (0x80000, 0x81000, "descriptor-3"),
        (0xCB9000, 0xCB9508, "pre-header"),
        (0xCBA000, 0xCBA14D, "sphe15-header"),
        (0xCBC000, len(data), "trailer"),
    )
    for start, end, label in plaintext_ranges:
        for offset in range(start, min(end, len(data)) - 15, 16):
            for size in (16, 24, 32):
                if offset + size <= min(end, len(data)):
                    add(f"{label}@{hexs(offset)}+{size}", data[offset : offset + size])

    vendor_strings = (
        b"SPHE15",
        b"SPHE1502",
        b"SPHE1512",
        b"sunmedia",
        b"demo_1500",
        b"demo_1500@sunmedia",
        b"rom_net_upgrade.bin",
        b"tftp://cdtftp01/user name/rom_net_upgrade.bin",
        b"LOADER\n",
        b"Sunplus",
        b"SUNPLUS",
        b"Troy HD Platinum",
        b"v1.3.0",
        b"!BCV",
        b"1122334455667788",
    )
    for text in vendor_strings:
        for size in (16, 24, 32):
            for pad in (b"\x00", b" ", b"\xff"):
                add(f"ascii-pad/{text[:12]!r}/{size}", text.ljust(size, pad)[:size])
        for digest in (
            hashlib.md5(text).digest(),
            hashlib.sha1(text).digest(),
            hashlib.sha256(text).digest(),
        ):
            for size in (16, 24, 32):
                if len(digest) >= size:
                    add(f"digest/{text[:12]!r}/{size}", digest[:size])
    for size in (16, 24, 32):
        add("all-zero", b"\x00" * size)
        add("all-ff", b"\xff" * size)
        add("ascending", bytes(range(size)))
        add("11223344-pattern", (bytes.fromhex("1122334455667788") * 4)[:size])
        add("pattern-a", (PATTERN_A * 2)[:size])
        add("pattern-b", (PATTERN_B * 2)[:size])
    return [(label, key) for key, label in out.items()]


def aes_key_probe(
    keys: Sequence[tuple[str, bytes]],
    target: bytes,
    ivs: dict[str, bytes] | None = None,
) -> tuple[list[dict[str, object]], dict[str, bytes]]:
    """Test ``keys`` against ``target`` under ECB/CBC-style IV variants.

    Separated from :func:`aes_key_census` so the tests can supply a positive
    control (a known key and its encryption of the zero block).
    """
    modes = ivs or {
        "ecb/zero-iv": b"\x00" * 16,
        "cbc/all-ff-iv": b"\xff" * 16,
    }
    matches: list[dict[str, object]] = []
    for label, key in keys:
        for mode, iv in modes.items():
            if aes.encrypt_block(iv, key) == target:
                matches.append({"key_label": label, "key_hex": key.hex(), "mode": mode})
    return matches, modes


def aes_key_census(data: bytes, target: bytes = PATTERN_A) -> dict[str, object]:
    """Test weak keys against the zero-plaintext-block ECB/CBC hypothesis."""
    keys = candidate_keys(data)
    ivs = {
        "ecb/zero-iv": b"\x00" * 16,
        "cbc/all-ff-iv": b"\xff" * 16,
        "cbc/header-magic-iv": data[0xCBA008:0xCBA00C] * 4,
    }
    matches, modes = aes_key_probe(keys, target, ivs)
    return {
        "primitive": "FIPS-197 AES forward cipher (pure Python, thdpl/aes.py)",
        "hypothesis": "PATTERN_A == block_cipher(key, 16 zero bytes)",
        "confidence": "hypothesis",
        "keys_tested": len(keys),
        "key_lengths": sorted({len(key) for _, key in keys}),
        "modes": list(modes),
        "encryptions": len(keys) * len(modes),
        "matches": matches,
        "verdict": (
            "no tested weak or vendor-derived key reproduces the repeated block; "
            "the cipher and key remain unidentified"
            if not matches
            else "a candidate key reproduces the known-plaintext block"
        ),
        "limitation": (
            "a single known plaintext/ciphertext block does not permit key recovery "
            "for a secure block cipher; this census only rules out weak/derived keys"
        ),
    }


# --------------------------------------------------------------------------- #
# Differential analysis (tooling ready, sample blocked)
# --------------------------------------------------------------------------- #


def differential_status() -> dict[str, object]:
    return {
        "status": "blocked",
        "reference_version": REFERENCE_VERSION,
        "reference_listing": REFERENCE_LISTING,
        "reference_zip_url": REFERENCE_URL,
        "blocker": REFERENCE_BLOCKER,
        "tooling": "python3 tools/decode_payloads diff --reference <path-to-v1.2.9.bin>",
        "requirement": (
            "obtain the v1.2.9 image from an authorised source outside this sandbox, "
            "verify its own container CRC, and run the diff command to look for shared "
            "plaintext blocks, stable metadata and changed ciphertext blocks"
        ),
        "note": "no byte-level diff is claimed; the attempt is recorded, not skipped",
    }


def compare_images(primary: bytes, reference: bytes, segments: Sequence[object]) -> dict[str, object]:
    """Byte-level differential report for a supplied sibling firmware image."""
    common_prefix = 0
    limit = min(len(primary), len(reference))
    while common_prefix < limit and primary[common_prefix] == reference[common_prefix]:
        common_prefix += 1
    common_suffix = 0
    while (
        common_suffix < limit - common_prefix
        and primary[len(primary) - 1 - common_suffix] == reference[len(reference) - 1 - common_suffix]
    ):
        common_suffix += 1
    per_segment = []
    for segment in segments:
        start, end = segment.offset, segment.end  # type: ignore[attr-defined]
        if end > min(len(primary), len(reference)):
            per_segment.append({"segment": segment.name, "status": "outside reference"})  # type: ignore[attr-defined]
            continue
        a, b = primary[start:end], reference[start:end]
        changed_blocks = sum(
            1
            for i in range(0, min(len(a), len(b)) - 15, 16)
            if a[i : i + 16] != b[i : i + 16]
        )
        shared_blocks = sum(
            1
            for i in range(0, min(len(a), len(b)) - 15, 16)
            if a[i : i + 16] == b[i : i + 16] and a[i : i + 16] not in (b"\x00" * 16, b"\xff" * 16)
        )
        per_segment.append(
            {
                "segment": segment.name,  # type: ignore[attr-defined]
                "identical": a == b,
                "changed_16byte_blocks": changed_blocks,
                "shared_nonconstant_16byte_blocks": shared_blocks,
            }
        )
    return {
        "schema": "thdpl/phase04-differential/v1",
        "primary": {"size": len(primary), "sha256": _sha256(primary)},
        "reference": {"size": len(reference), "sha256": _sha256(reference)},
        "common_prefix": hexs(common_prefix),
        "common_suffix": hexs(common_suffix),
        "per_segment": per_segment,
        "note": (
            "shared non-constant 16-byte blocks at the same offset are a "
            "known-plaintext leak only if the sibling image is confirmed to target "
            "the same board; verify that before using them"
        ),
    }


# --------------------------------------------------------------------------- #
# Decoded products and blockers
# --------------------------------------------------------------------------- #


def blocked_regions(segments: Sequence[object], regions: Sequence[RegionVerdict]) -> list[dict[str, object]]:
    by_name = {r.name: r for r in regions}
    out = []
    for segment in segments:
        name = segment.name  # type: ignore[attr-defined]
        if name not in ENCODED_SEGMENTS:
            continue
        verdict = by_name[name]
        out.append(
            {
                "segment": name,
                "offset": hexs(segment.offset),  # type: ignore[attr-defined]
                "length": hexs(segment.length),  # type: ignore[attr-defined]
                "class": verdict.kind,
                "entropy": round(verdict.entropy, 4),
                "declared_unpacked": hexs(segment.unpacked) if segment.unpacked else None,  # type: ignore[attr-defined]
                "load_addr": f"0x{segment.load_addr:08X}" if segment.load_addr else None,  # type: ignore[attr-defined]
                "probes_failed": (
                    "standard decoders, simple byte/word transforms, checksum oracle, "
                    "weak-key AES census, known-plaintext block substitution"
                ),
                "remaining_requirement": BLOCKER_REQUIREMENT,
                "confidence": verdict.confidence,
            }
        )
    return out


def transform_attempts(analysis: "TransformAnalysis") -> list[dict[str, object]]:
    """One row per transform family, with its oracle and outcome."""
    checksum = analysis.checksum
    decoders = analysis.decoders
    simple = analysis.simple
    aes_census = analysis.aes
    block = analysis.block_layer
    return [
        {
            "family": "identity + field parse",
            "parameters": "7 plaintext structures",
            "oracle": "descriptor chain, metadata TLV copies, SPHE15 geometry, whole-image CRC-32",
            "tested": 7,
            "accepted": 7,
            "claim": "structural decode only (no encryption layer)",
        },
        {
            "family": "standard decompressors",
            "parameters": f"{len(DECODERS)} decoders x {len(PROBE_OFFSETS)} offsets",
            "oracle": decoders["acceptance_rule"],
            "tested": decoders["attempts"],
            "accepted": len(decoders["accepted"]),
            "claim": "no framed compressed stream found",
        },
        {
            "family": "simple byte/word transforms",
            "parameters": f"{simple['transforms_per_segment']} transforms x {simple['segments_tested']} segments",
            "oracle": simple["acceptance_rule"],
            "tested": simple["transforms_per_segment"] * simple["segments_tested"],
            "accepted": len(simple["accepted"]),
            "claim": "no XOR/add/rotate/swap transform validated",
        },
        {
            "family": "stored-digest known-answer test",
            "parameters": f"{checksum['transforms_per_payload']} transforms x {checksum['payloads_tested']} payloads x "
            f"{len(checksum['digest_algorithms'])} digests",
            "oracle": "match one of the 9 unique stored 32-bit digest fields",
            "tested": checksum["probes"],
            "accepted": len(checksum["matches"]),
            "claim": "digest is not a standard hash of simply transformed stored bytes",
        },
        {
            "family": "AES weak-key census",
            "parameters": f"{aes_census['keys_tested']} keys x {len(aes_census['modes'])} modes",
            "oracle": "block_cipher(key, 0^16) == PATTERN_A",
            "tested": aes_census["encryptions"],
            "accepted": len(aes_census["matches"]),
            "claim": "no weak/vendor-derived key found; cipher remains a hypothesis",
        },
        {
            "family": "16-byte block dictionary",
            "parameters": f"{len(block.codebook)} repeated blocks, {block.total_blocks} total blocks",
            "oracle": "lossless re-encode SHA-256 equals source SHA-256",
            "tested": block.total_blocks,
            "accepted": 1 if block.roundtrip_ok else 0,
            "claim": "structural decomposition, explicitly NOT decryption",
        },
        {
            "family": "differential known plaintext",
            "parameters": REFERENCE_VERSION,
            "oracle": "byte-level diff against a board-matched sibling image",
            "tested": 0,
            "accepted": 0,
            "claim": "blocked: sibling image not retrievable in this environment",
        },
    ]


def evidence_ledger(analysis: "TransformAnalysis") -> list[dict[str, object]]:
    """File offset / observation / hypothesis / confidence / reproduction."""
    z = analysis.zero_map
    b = analysis.block_layer
    c = analysis.checksum
    return [
        {
            "id": "E25",
            "offset": "0x0010000, 0x0026400, 0x0080000, 0x0054A78, 0x007F01C, 0x0CBA000, 0x0CBC000",
            "observation": "7 plaintext vendor structures parse with passing field/CRC checks",
            "hypothesis": "these ranges need no transform; they are the readable boot/update metadata",
            "confidence": "confirmed",
            "reproduce": "python3 tools/decode_payloads decoded",
        },
        {
            "id": "E26",
            "offset": "0x0001010-0x0CB9400",
            "observation": f"{z['occurrences']} occurrences of {PATTERN_A.hex()}, all 16-byte aligned, "
            f"confined to {', '.join(sorted(z['by_region']))}",
            "hypothesis": "dominant block is an ECB-like encryption of a zero plaintext block",
            "confidence": "confirmed (pattern) / hypothesis (plaintext)",
            "reproduce": "python3 tools/decode_payloads blocked; decoded/zero-block-map.csv",
        },
        {
            "id": "E27",
            "offset": ", ".join(str(row["region"]) for row in b.symbol_rows),
            "observation": f"{len(b.codebook)} distinct 16-byte blocks repeat >=3 times "
            f"({b.repeated_occurrences} occurrences of {b.total_blocks} aligned blocks); "
            f"random expectation {b.random_expectation}",
            "hypothesis": "a deterministic 16-byte block transform (ECB-like block cipher) covers these regions",
            "confidence": "confirmed (pattern) / hypothesis (cipher)",
            "reproduce": "python3 tools/decode_payloads verify; decoded/block-codebook.csv",
        },
        {
            "id": "E28",
            "offset": "encoded payload ranges",
            "observation": f"{analysis.decoders['attempts']} decoder probes and "
            f"{analysis.simple['transforms_per_segment'] * analysis.simple['segments_tested']} "
            "simple transform probes produce no accepted output",
            "hypothesis": "no standard compressor or trivial XOR/swap obfuscation applies",
            "confidence": "confirmed (negative)",
            "reproduce": "python3 tools/decode_payloads pipeline",
        },
        {
            "id": "E29",
            "offset": "descriptor +0x00 / sub-entry +0x08 / SPHE15 dwords",
            "observation": f"{c['probes']} known-answer digest probes find {len(c['matches'])} matches",
            "hypothesis": "digest fields cover unpacked plaintext or use a non-standard algorithm",
            "confidence": "confirmed (negative) / hypothesis (semantics)",
            "reproduce": "python3 tools/decode_payloads verify",
        },
        {
            "id": "E30",
            "offset": "whole image",
            "observation": f"{analysis.aes['keys_tested']} weak/vendor-derived AES keys and "
            f"{len(analysis.aes['modes'])} ECB/CBC IV variants fail the zero-block test",
            "hypothesis": "the block-cipher key is not a trivial constant or a hash of a vendor string",
            "confidence": "confirmed (negative)",
            "reproduce": "python3 tools/decode_payloads verify",
        },
        {
            "id": "E31",
            "offset": "(external)",
            "observation": f"{REFERENCE_VERSION} is publicly listed at {REFERENCE_LISTING}",
            "hypothesis": "a board-matched sibling image would provide differential known plaintext",
            "confidence": "unresolved (sample unavailable)",
            "reproduce": "python3 tools/decode_payloads diff --reference <path>",
        },
    ]


# --------------------------------------------------------------------------- #
# Analysis orchestration
# --------------------------------------------------------------------------- #


class TransformAnalysis:
    """The complete, deterministic PHASE 04 analysis of the baselined image."""

    def __init__(self, data: bytes, path: str, sha256: str) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.records: list[object] = []
        self.subentries: dict[int, list[SubEntry]] = {}
        self.segments: list[object] = []
        self.regions: list[RegionVerdict] = []
        self.structures: dict[str, object] = {}
        self.validation: dict[str, dict[str, object]] = {}
        self.block_layer = BlockLayer([], [], b"", "", "", 0, 0, 0, "0")
        self.zero_map: dict[str, object] = {}
        self.checksum: dict[str, object] = {}
        self.decoders: dict[str, object] = {}
        self.simple: dict[str, object] = {}
        self.aes: dict[str, object] = {}
        self.differential: dict[str, object] = {}
        self.outputs: list[dict[str, object]] = []
        self.blocked: list[dict[str, object]] = []
        self.attempts: list[dict[str, object]] = []
        self.evidence: list[dict[str, object]] = []
        self.decoded_files: dict[str, bytes] = {}
        self.checks_cache: list[dict[str, object]] = []

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "TransformAnalysis":
        self.records, self.subentries, self.segments = discover_segments(self.data)
        self.structures = decode_structures(self.data, self.records, self.subentries, self.segments)
        self.validation = structural_validation(self.data, self.structures, self.records, self.segments)
        self.regions = classify_regions(self.data, self.segments)
        self.block_layer = block_layer(self.data, self.segments)
        self.zero_map = zero_block_map(self.data, self.segments)
        stored = [
            int(str(field["value"]), 16)
            for field in self.structures["unexplained_digest_fields"]  # type: ignore[index]
        ]
        stored += [_u32be(self.data, len(self.data) - 4)]
        self.checksum = checksum_oracle_scan(self.data, self.segments, stored)
        self.decoders = standard_decoder_probes(self.data, self.segments)
        self.simple = simple_transform_probes(self.data, self.segments)
        self.aes = aes_key_census(self.data)
        self.differential = differential_status()
        self.blocked = blocked_regions(self.segments, self.regions)
        self.attempts = transform_attempts(self)
        self.evidence = evidence_ledger(self)
        self._build_outputs()
        self.checks_cache = self._checks()
        return self

    def _build_outputs(self) -> None:
        files: dict[str, bytes] = {}
        files["decoded/structures.json"] = _json_bytes(self.structures)
        codebook_fields = ["symbol", "block_hex", "count", "first_offset", "last_offset", "regions", "aligned"]
        files["decoded/block-codebook.csv"] = _csv_bytes(codebook_fields, self.block_layer.codebook)
        files["decoded/block-symbol-map.json"] = _json_bytes(
            {
                "schema": "thdpl/block-symbol-map/v1",
                "phase": PHASE,
                "block_size": 16,
                "codebook_size": len(self.block_layer.codebook),
                "regions": self.block_layer.symbol_rows,
                "note": "Bxxx = codebook block; ? = read next 16 bytes from block-unique.bin",
            }
        )
        files["decoded/block-unique.bin"] = self.block_layer.unique_blocks
        zero_rows = [
            {
                "offset": offset,
                "region": _region_of(int(offset, 16), self.segments),
                "block_hex": PATTERN_A.hex(),
                "plaintext_hypothesis": "16 zero bytes",
                "confidence": "hypothesis",
            }
            for offset in self.zero_map["offsets"]  # type: ignore[index]
        ]
        files["decoded/zero-block-map.csv"] = _csv_bytes(
            ["offset", "region", "block_hex", "plaintext_hypothesis", "confidence"], zero_rows
        )

        manifest_rows = []
        for path, payload in files.items():
            manifest_rows.append(
                {
                    "output": path,
                    "input": "bin/TroyHDPlatinum_v1_3_0.bin",
                    "input_sha256": self.sha256,
                    "transform": {
                        "decoded/structures.json": "identity + field parse",
                        "decoded/block-codebook.csv": "16-byte block census",
                        "decoded/block-symbol-map.json": "block dictionary encode",
                        "decoded/block-unique.bin": "block dictionary residual",
                        "decoded/zero-block-map.csv": "known-plaintext block substitution (hypothesis)",
                    }[path],
                    "parameters": {
                        "decoded/structures.json": "little-endian descriptor fields, 0x004B TLV, BE CRC-32",
                        "decoded/block-codebook.csv": "16-byte aligned blocks, repeat threshold >=3",
                        "decoded/block-symbol-map.json": "Bxxx tokens + ? residuals + per-region tail",
                        "decoded/block-unique.bin": "non-codebook blocks in file order, then region tails",
                        "decoded/zero-block-map.csv": f"ciphertext block {PATTERN_A.hex()}",
                    }[path],
                    "output_size": len(payload),
                    "output_sha256": _sha256(payload),
                    "output_md5": _md5(payload),
                    "validation": {
                        "decoded/structures.json": "descriptor chain + TLV copies + SPHE15 geometry + CRC-32",
                        "decoded/block-codebook.csv": "all occurrences 16-byte aligned; repeat count above random expectation",
                        "decoded/block-symbol-map.json": "lossless re-encode SHA-256 equals source SHA-256",
                        "decoded/block-unique.bin": "lossless re-encode SHA-256 equals source SHA-256",
                        "decoded/zero-block-map.csv": "all offsets 16-byte aligned and inside block-structured regions",
                    }[path],
                    "claim": {
                        "decoded/structures.json": "structural decode (not decryption)",
                        "decoded/block-codebook.csv": "structural decomposition (not decryption)",
                        "decoded/block-symbol-map.json": "structural decomposition (not decryption)",
                        "decoded/block-unique.bin": "structural decomposition (not decryption)",
                        "decoded/zero-block-map.csv": "known-plaintext candidate (not decryption)",
                    }[path],
                    "confidence": "confirmed" if path != "decoded/zero-block-map.csv" else "hypothesis",
                }
            )
        self.outputs = manifest_rows
        fields = [
            "output", "input", "input_sha256", "transform", "parameters", "output_size",
            "output_sha256", "output_md5", "validation", "claim", "confidence",
        ]
        files["decoded/manifest.csv"] = _csv_bytes(fields, manifest_rows)
        files["decoded/manifest.json"] = _json_bytes(
            {
                "schema": "thdpl/decoded-manifest/v1",
                "phase": PHASE,
                "artifact": {"path": self.path, "sha256": self.sha256, "size": self.size},
                "outputs": manifest_rows,
                "note": (
                    "No encrypted payload is claimed as decoded. These products are "
                    "validated structure parses and lossless structural decompositions."
                ),
            }
        )
        self.decoded_files = files

    # -- checks ------------------------------------------------------------ #

    def _checks(self) -> list[dict[str, object]]:
        checks: list[dict[str, object]] = []

        def add(name: str, expected: object, observed: object, passed: bool) -> None:
            checks.append(
                {"check": name, "expected": expected, "observed": observed, "passed": bool(passed)}
            )

        add(
            "artifact-baseline",
            "sha256 802879fc…b258, 13352976 bytes",
            f"sha256 {self.sha256}, {self.size} bytes",
            self.sha256 == "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
            and self.size == 13352976,
        )
        for name, check in self.validation.items():
            add(f"structure/{name}", check["expected"], check["observed"], bool(check["passed"]))
        add(
            "all-segments-classified",
            "16 regions, 7 decoded structures + 9 blocked",
            f"{len(self.regions)} regions, "
            f"{sum(1 for r in self.regions if r.status.startswith('decoded'))} decoded, "
            f"{sum(1 for r in self.regions if r.status == 'blocked')} blocked",
            len(self.regions) == 16
            and sum(1 for r in self.regions if r.status.startswith("decoded")) == 7
            and sum(1 for r in self.regions if r.status == "blocked") == 9,
        )
        add(
            "block-codebook-aligned",
            "0 unaligned occurrences in encoded regions",
            f"{self.block_layer.unaligned_in_encoded} unaligned, "
            f"{len(self.block_layer.codebook)} distinct repeated blocks",
            self.block_layer.unaligned_in_encoded == 0 and len(self.block_layer.codebook) == 105,
        )
        add(
            "block-codebook-above-random",
            ">=100 distinct repeated blocks, expectation < 1e-20",
            f"{len(self.block_layer.codebook)} distinct, {self.block_layer.repeated_occurrences} occurrences, "
            f"expectation {self.block_layer.random_expectation}",
            len(self.block_layer.codebook) >= 100
            and float(self.block_layer.random_expectation) < 1e-20,
        )
        add(
            "block-dictionary-roundtrip",
            "re-encoded SHA-256 == source SHA-256",
            f"{self.block_layer.roundtrip_sha256} vs {self.block_layer.original_sha256}",
            self.block_layer.roundtrip_ok,
        )
        add(
            "pattern-a-zero-block-map",
            "1064 aligned occurrences, all in 4 block regions",
            f"{self.zero_map['occurrences']} occurrences, aligned={self.zero_map['all_16_byte_aligned']}, "
            f"regions={sorted(self.zero_map['by_region'])}",
            self.zero_map["occurrences"] == 1064
            and bool(self.zero_map["all_16_byte_aligned"])
            and set(self.zero_map["by_region"]) == set(BLOCK_REGIONS),  # type: ignore[arg-type]
        )
        add(
            "no-standard-decoder-accepted",
            "0 accepted decompressor outputs",
            f"{self.decoders['attempts']} probes, {len(self.decoders['accepted'])} accepted",
            not self.decoders["accepted"] and int(self.decoders["attempts"]) > 500,
        )
        add(
            "no-simple-transform-accepted",
            "0 accepted XOR/add/rotate/swap transforms",
            f"{len(self.simple['accepted'])} accepted of "
            f"{self.simple['transforms_per_segment'] * self.simple['segments_tested']}",
            not self.simple["accepted"],
        )
        add(
            "checksum-oracle-no-match",
            "0 matches across all transformed payload digests",
            f"{self.checksum['probes']} probes, {len(self.checksum['matches'])} matches",
            not self.checksum["matches"] and int(self.checksum["probes"]) > 1000,
        )
        add(
            "aes-weak-key-census-negative",
            "0 weak/vendor-derived AES keys reproduce PATTERN_A",
            f"{self.aes['encryptions']} encryptions, {len(self.aes['matches'])} matches",
            not self.aes["matches"] and int(self.aes["encryptions"]) > 1000,
        )
        add(
            "every-blocked-region-has-requirement",
            "9 blocked regions with a precise missing requirement",
            f"{len(self.blocked)} blocked, all with requirement="
            f"{all('block-cipher key' in str(row['remaining_requirement']) for row in self.blocked)}",
            len(self.blocked) == 9
            and all("block-cipher key" in str(row["remaining_requirement"]) for row in self.blocked),
        )
        add(
            "every-decoded-output-has-validation",
            "5 outputs with a validation oracle and an input hash",
            f"{len(self.outputs)} outputs, all validated="
            f"{all(row['validation'] and row['input_sha256'] for row in self.outputs)}",
            len(self.outputs) == 5
            and all(row["validation"] and row["input_sha256"] for row in self.outputs),
        )
        add(
            "no-unvalidated-decode-claim",
            "no output claims decryption",
            f"claims={sorted({str(row['claim']) for row in self.outputs})}",
            all("not decryption" in str(row["claim"]) for row in self.outputs),
        )
        add(
            "differential-analysis-documented",
            "v1.2.9 attempt recorded with URL, blocker and ready command",
            f"status={self.differential['status']}, url={self.differential['reference_zip_url']}",
            self.differential["status"] == "blocked"
            and bool(self.differential["reference_zip_url"])
            and bool(self.differential["tooling"]),
        )
        return checks

    def checks(self) -> list[dict[str, object]]:
        return self.checks_cache

    # -- serialisation ----------------------------------------------------- #

    def summary(self) -> dict[str, object]:
        passed = sum(1 for c in self.checks() if c["passed"])
        return {
            "size": self.size,
            "sha256": self.sha256,
            "segments": len(self.segments),
            "decoded_structures": sum(1 for r in self.regions if r.status.startswith("decoded")),
            "blocked_regions": len(self.blocked),
            "distinct_repeated_blocks": len(self.block_layer.codebook),
            "repeated_block_occurrences": self.block_layer.repeated_occurrences,
            "pattern_a_occurrences": self.zero_map["occurrences"],
            "decoder_probes": self.decoders["attempts"],
            "simple_transform_probes": self.simple["transforms_per_segment"]
            * self.simple["segments_tested"],
            "checksum_oracle_probes": self.checksum["probes"],
            "aes_key_encryptions": self.aes["encryptions"],
            "decoded_outputs": len(self.outputs),
            "evidence_entries": len(self.evidence),
            "checks_passed": passed,
            "checks_total": len(self.checks()),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": SCHEMA,
            "phase": PHASE,
            "artifact": {"path": self.path, "size": self.size, "sha256": self.sha256},
            "summary": self.summary(),
            "regions": [r.as_dict() for r in self.regions],
            "structures": self.structures,
            "structural_validation": self.validation,
            "block_layer": self.block_layer.as_dict(),
            "zero_block_map": {
                key: value for key, value in self.zero_map.items() if key != "offsets"
            },
            "checksum_oracle": self.checksum,
            "decoder_probes": self.decoders,
            "simple_transform_probes": self.simple,
            "aes_key_census": self.aes,
            "differential": self.differential,
            "transform_attempts": self.attempts,
            "decoded_outputs": self.outputs,
            "blocked_regions": self.blocked,
            "evidence": self.evidence,
            "checks": self.checks(),
            "exit_criteria": exit_criteria(self),
        }


def exit_criteria(analysis: TransformAnalysis) -> dict[str, object]:
    outputs_ok = all(row["validation"] and row["input_sha256"] for row in analysis.outputs)
    blocked_ok = len(analysis.blocked) == 9 and all(
        row["remaining_requirement"] for row in analysis.blocked
    )
    return {
        "every-claimed-decoded-region-has-a-reproducible-transform-and-validation": {
            "status": "PASS" if outputs_ok else "FAIL",
            "evidence": "decoded/manifest.csv, reports/transform-pipeline.md §5",
        },
        "all-inaccessible-encrypted-regions-listed-with-precise-requirement": {
            "status": "PASS" if blocked_ok else "FAIL",
            "evidence": "reports/transform-pipeline.md §7, decoded/manifest.json",
        },
        "no-unvalidated-decryption-claim": {
            "status": "PASS"
            if all("not decryption" in str(row["claim"]) for row in analysis.outputs)
            else "FAIL",
            "evidence": "reports/transform-pipeline.md §1, §8",
        },
        "differential-attempt-recorded": {
            "status": "PASS" if analysis.differential["status"] == "blocked" else "FAIL",
            "evidence": "reports/transform-pipeline.md §6",
        },
    }


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #


def render_markdown(analysis: TransformAnalysis) -> str:
    """Render ``reports/transform-pipeline.md`` from the analysis object."""
    s = analysis.summary()
    lines: list[str] = []
    add = lines.append

    add("# PHASE 04 — Recover any compression, encryption, or obfuscation layer")
    add("")
    add("**Status:** complete (negative result recorded, not hidden)")
    add("**Phase objective (PLAN.md):** convert protected payloads into their actual bytes before disassembly.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes (`0x{analysis.size:07X}`)")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/decode_payloads scan` (deterministic; the run time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/decode_payloads scan       # reports/transform-pipeline.{json,md} + decoded/")
    add("python3 tools/decode_payloads verify     # re-check every PHASE 04 invariant")
    add("make phase04                           # scan + verify + tests")
    add("```")
    add("")
    add("Every transform attempt below is re-derived from the image. Nothing is called")
    add("*decrypted*, *decompressed* or *code* without a passing validation oracle.")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add("**No encrypted payload was converted to plaintext in this phase.** The image uses")
    add("a deterministic 16-byte block transform over four structured regions, and four")
    add("further high-entropy regions carry no recoverable framing, repeats or trivial")
    add("obfuscation. The key, mode/IV and (for the uniform regions) the transform are")
    add("not present in the image, and the public sibling release needed for a")
    add("differential known-plaintext attack is not retrievable in this environment.")
    add("")
    add("What *was* recovered, with validation:")
    add("")
    add(f"- **{s['decoded_structures']} plaintext vendor structures** parsed and cross-checked")
    add("  (descriptor chain, LOADER record, two metadata TLV copies, SPHE15 header,");
    add("  container trailer);")
    add(f"- **{s['distinct_repeated_blocks']} distinct repeated 16-byte blocks** "
        f"({s['repeated_block_occurrences']} occurrences) in a lossless, round-trip-validated")
    add("  block dictionary — a *structural decomposition*, not a decryption;")
    add(f"- **{s['pattern_a_occurrences']} occurrences of the dominant block** mapped as a")
    add("  known-plaintext *candidate* (all 16-byte aligned, all in the four structured regions).")
    add("")
    add("| Question PHASE 04 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| Is any region standard-compressed? | No — "
        f"{s['decoder_probes']} decoder probes, 0 accepted | confirmed (negative) |")
    add("| Is any region single-byte / repeating-XOR / swapped / rotated? | No — "
        f"{s['simple_transform_probes']} probes, 0 accepted | confirmed (negative) |")
    add("| Do the unexplained digest fields validate a transform? | No — "
        f"{s['checksum_oracle_probes']} known-answer probes, 0 matches | confirmed (negative) |")
    add("| Is the repeated block a weak-key AES encryption of zeros? | No tested key — "
        f"{s['aes_key_encryptions']} encryptions, 0 matches | confirmed (negative) |")
    add("| What protects the structured regions? | A deterministic 16-byte block transform "
        "(ECB-like block cipher is the leading hypothesis) | confirmed (pattern) / hypothesis (cipher) |")
    add("| Can the protected bytes be disassembled yet? | **No** — key/mode missing | unresolved |")
    add("| Was differential analysis against v1.2.9 performed? | **No** — sample retrieval blocked; "
        "tooling and exact blocker recorded | unresolved |")
    add("")
    add("High entropy is never used as evidence of encryption. The block-alignment census")
    add("and the failed oracles are the evidence.")
    add("")
    add("---")
    add("")
    add("## 2. Per-region transform classification")
    add("")
    add("All 16 PHASE 03 segments are classified; there is no silent “unanalysed” range.")
    add("")
    add("| Segment | Offset | Length | Class | Transform | Status | Confidence |")
    add("|---|---|---|---|---|---|---|")
    for r in analysis.regions:
        add(
            f"| `{r.name}` | `{hexs(r.offset)}` | `{hexs(r.length)}` | {r.kind} | "
            f"{r.transform} | {r.status} | {r.confidence} |"
        )
    add("")
    add("The seven `plaintext-structure` rows are readable bytes: their transform is")
    add("identity plus a field parse, validated in §3. The nine blocked rows are listed")
    add("individually in §7 with the exact remaining requirement.")
    add("")
    add("---")
    add("")
    add("## 3. Decoded plaintext structures (identity + field parse)")
    add("")
    add("`decoded/structures.json` holds the parsed descriptor records, sub-entry tables,")
    add("LOADER record, metadata TLV records, SPHE15 header and container trailer.")
    add("The following independent checks make that decode meaningful:")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for name, check in analysis.validation.items():
        add(
            f"| {name} | {check['expected']} | {check['observed']} | "
            f"**{'PASS' if check['passed'] else 'FAIL'}** |"
        )
    add("")
    add("The whole-image CRC-32 is over the *stored* bytes. It proves the shipped")
    add("ciphertext is intact; it cannot validate a hypothetical plaintext, which is")
    add("why the digest fields in §4 matter.")
    add("")
    add("---")
    add("")
    add("## 4. Transform attempts and their validation oracles")
    add("")
    add("| Family | Parameters | Oracle | Tested | Accepted | Claim |")
    add("|---|---|---|---:|---:|---|")
    for row in analysis.attempts:
        add(
            f"| {row['family']} | {row['parameters']} | {row['oracle']} | "
            f"{row['tested']} | {row['accepted']} | {row['claim']} |"
        )
    add("")
    add("### 4.1 Standard decompressors")
    add("")
    add(f"Decoders: `{', '.join(DECODERS)}`. Offsets: "
        f"`{', '.join(hexs(o) for o in PROBE_OFFSETS)}` (relative to each segment),")
    add(f"window {DECODER_PROBE_BYTES} bytes. Acceptance rule: "
        f"{analysis.decoders['acceptance_rule']}.")
    add(f"Result: **{analysis.decoders['attempts']} probes, "
        f"{len(analysis.decoders['accepted'])} accepted**.")
    add("")
    add("### 4.2 Simple byte/word transforms")
    add("")
    add(f"{analysis.simple['transforms_per_segment']} transforms per segment over a "
        f"{analysis.simple['sample_bytes']}-byte sample of each of the "
        f"{analysis.simple['segments_tested']} encoded segments: single-byte XOR/add/sub,")
    add("repeating 16-byte XOR with PATTERN_A/B, 16/32-bit word swaps, byte rotations")
    add("and nibble swap. Byte bijections leave entropy unchanged, so the oracle is")
    add("structural: known magic, text-like run, or a MIPS-like instruction profile.")
    add(f"Acceptance rule: {analysis.simple['acceptance_rule']}.")
    add(f"Result: **{len(analysis.simple['accepted'])} accepted**.")
    if analysis.simple["best_candidates"]:
        add("")
        add("Best-scoring rejected candidates (all far below the thresholds):")
        add("")
        add("| Segment | Transform | Params | Magic | Rich run | MIPS high-byte ratio |")
        add("|---|---|---|---:|---:|---:|")
        for row in analysis.simple["best_candidates"][:8]:
            add(
                f"| `{row['segment']}` | {row['transform']} | `{row['parameters'][:24]}` | "
                f"{row['magic_hits']} | {row['rich_run']} | {row['mips_high_byte_ratio']} |"
            )
    if analysis.simple["notable_rejections"]:
        add("")
        add("**False-positive guard.** XOR with PATTERN_A turns the known repeated")
        add("blocks into zeros, which alone pushes the MIPS high-byte ratio above 0.70")
        add("on `pre-header`. Those candidates contain no `addiu sp,sp,-N` prologues")
        add("or `jr ra` epilogues, no text and no magic, so they are rejected:")
        add("")
        add("| Segment | Transform | High-byte ratio | Prologues | Epilogues |")
        add("|---|---|---:|---:|---:|")
        for row in analysis.simple["notable_rejections"][:6]:
            add(
                f"| `{row['segment']}` | {row['transform']} | {row['mips_high_byte_ratio']} | "
                f"{row['prologues']} | {row['epilogues']} |"
            )
    add("")
    add("### 4.3 Stored-digest known-answer test")
    add("")
    add("Nine unique 32-bit values (three descriptor `+0x00`, four sub-entry")
    add("`+0x08`, SPHE15 `+0x08`, the dword at `0xCBA0FC`, and the trailer CRC) are")
    add("treated as known-answer tests. For each of the "
        f"{analysis.checksum['payloads_tested']} declared payloads, all")
    add(f"{analysis.checksum['transforms_per_payload']} simple transforms are hashed with")
    add(f"`{', '.join(analysis.checksum['digest_algorithms'])}`.")
    add(f"Result: **{analysis.checksum['probes']} probes, "
        f"{len(analysis.checksum['matches'])} matches** — {analysis.checksum['verdict']}.")
    add("")
    add(f"Limitation: {analysis.checksum['limitation']}.")
    add("")
    add("### 4.4 AES weak-key census")
    add("")
    add("`thdpl/aes.py` implements the FIPS-197 forward cipher (validated against all")
    add("three Appendix C vectors in `tests/test_phase04.py`) so the leading block-cipher")
    add("hypothesis can be tested without third-party packages. The hypothesis is")
    add(f"`PATTERN_A == block_cipher(key, 0^16)`; {analysis.aes['keys_tested']} weak or")
    add(f"vendor-derived keys in {analysis.aes['key_lengths']}-byte lengths are tested")
    add(f"against {', '.join(analysis.aes['modes'])}. Result: **{analysis.aes['encryptions']}")
    add(f"encryptions, {len(analysis.aes['matches'])} matches**.")
    add("")
    add(f"{analysis.aes['limitation']}.")
    add("")
    add("---")
    add("")
    add("## 5. The 16-byte block layer")
    add("")
    add("The four block-structured regions contain "
        f"{analysis.block_layer.total_blocks} aligned 16-byte blocks, of which")
    add(f"{analysis.block_layer.repeated_occurrences} "
        f"({_pct(analysis.block_layer.repeated_occurrences / analysis.block_layer.total_blocks)})")
    add(f"are repeats of {len(analysis.block_layer.codebook)} distinct blocks. For a random")
    add("stream the expected number of distinct values appearing three or more times is")
    add(f"about {analysis.block_layer.random_expectation}. All occurrences inside the encoded")
    add(f"regions are 16-byte aligned ({analysis.block_layer.unaligned_in_encoded} unaligned),")
    add("which is the signature of an ECB-like block transform rather than coincidence.")
    add("")
    add("Top codebook entries (`decoded/block-codebook.csv`):")
    add("")
    add("| Symbol | Block | Count | First | Last | Regions |")
    add("|---|---|---:|---|---|---|")
    for row in analysis.block_layer.codebook[:12]:
        add(
            f"| `{row['symbol']}` | `{str(row['block_hex'])[:32]}…` | {row['count']} | "
            f"{row['first_offset']} | {row['last_offset']} | {row['regions']} |"
        )
    add("")
    add("`decoded/block-symbol-map.json` + `decoded/block-unique.bin` + the codebook form")
    add("a **lossless dictionary decomposition**: re-encoding the symbol stream reproduces")
    add("the source bytes exactly. This is a meaningful validation oracle —")
    add(f"`{analysis.block_layer.roundtrip_sha256}` == `{analysis.block_layer.original_sha256}` —")
    add("but it recovers *structure only*. It is explicitly not a decryption and no")
    add("output in `decoded/` claims to be executable plaintext.")
    add("")
    add(f"`decoded/zero-block-map.csv` lists all {analysis.zero_map['occurrences']} occurrences of")
    add(f"`{PATTERN_A.hex()}`, the block hypothesised to be an encrypted zero page:")
    add("")
    add("| Region | Occurrences |")
    add("|---|---:|")
    for name, count in sorted(analysis.zero_map["by_region"].items()):  # type: ignore[union-attr]
        add(f"| `{name}` | {count} |")
    add("")
    longest = sorted(analysis.zero_map["runs"], key=lambda run: int(run["blocks"]), reverse=True)[:6]  # type: ignore[index]
    add("Longest aligned runs (blocks): "
        + ", ".join(f"{run['blocks']} @ {run['start']}" for run in longest))  # type: ignore[index]
    add("")
    add("---")
    add("")
    add("## 6. Differential analysis")
    add("")
    add(f"PLAN.md asks for byte-level diffs against matching releases. The vendor listing")
    add(f"names **{REFERENCE_VERSION}** at `{REFERENCE_LISTING}` with a download at")
    add(f"`{REFERENCE_URL}`. A direct fetch was attempted and refused by the sandbox")
    add("network policy, so no sibling bytes were available.")
    add("")
    add(f"- **Status:** {analysis.differential['status']}")
    add(f"- **Blocker:** {analysis.differential['blocker']}")
    add(f"- **Ready command:** `{analysis.differential['tooling']}`")
    add(f"- **Requirement:** {analysis.differential['requirement']}")
    add("")
    add("`diff` reports size/hash, common prefix/suffix, per-segment equality and")
    add("shared/changed 16-byte blocks. Shared non-constant blocks at the same offset")
    add("would be a known-plaintext leak *only* after the sibling is confirmed to target")
    add("the same board revision.")
    add("")
    add("---")
    add("")
    add("## 7. Blocked regions and the precise remaining requirement")
    add("")
    add("| Segment | Offset | Length | Class | Entropy | Declared unpacked | LMA |")
    add("|---|---|---|---|---:|---|---|")
    for row in analysis.blocked:
        add(
            f"| `{row['segment']}` | {row['offset']} | {row['length']} | {row['class']} | "
            f"{row['entropy']} | {row['declared_unpacked'] or '—'} | {row['load_addr'] or '—'} |"
        )
    add("")
    add("**Remaining requirement (identical for all nine):** " + BLOCKER_REQUIREMENT)
    add("")
    add("In particular, the four uniform regions may be compressed data, a stream cipher,")
    add("or encoded tables; the phase does not choose between them. The `unpacked` sizes")
    add("in the descriptor table are *declared* values, not measured decompression")
    add("results, and are not used as evidence that a decoder exists.")
    add("")
    add("External context (lead only, not artifact evidence): public SPHE15 discussion")
    add("associates recent Sunplus receiver software with AES-based protection and")
    add("notes that newer releases cannot be edited without the corresponding protection")
    add("values. That is consistent with the block structure above but does not identify")
    add("this image's cipher, key or digest algorithm.")
    add("")
    add("---")
    add("")
    add("## 8. Decoded outputs and hashes")
    add("")
    add("| Output | Transform | Size | SHA-256 | Validation | Claim |")
    add("|---|---|---:|---|---|---|")
    for row in analysis.outputs:
        add(
            f"| `{row['output']}` | {row['transform']} | {row['output_size']} | "
            f"`{str(row['output_sha256'])[:16]}…` | {row['validation']} | {row['claim']} |"
        )
    add("")
    add("Every row records the input artifact hash, decoder parameters and validation")
    add("result in `decoded/manifest.{csv,json}`. The full digests are in the manifest.")
    add("")
    add("---")
    add("")
    add("## 9. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in analysis.checks():
        add(
            f"| {check['check']} | {check['expected']} | {check['observed']} | "
            f"**{'PASS' if check['passed'] else 'FAIL'}** |"
        )
    add("")
    passed = sum(1 for c in analysis.checks() if c["passed"])
    add(f"`tools/decode_payloads verify` re-derives all of the above and exits non-zero on")
    add(f"any mismatch ({passed}/{len(analysis.checks())} passing when this report was generated).")
    add("")
    add("---")
    add("")
    add("## 10. PHASE 04 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    for name, row in exit_criteria(analysis).items():  # type: ignore[assignment]
        add(f"| {name} | **{row['status']}** | {row['evidence']} |")  # type: ignore[index]
    add("")
    add("## 11. Evidence ledger")
    add("")
    add("| ID | Offset | Observation | Hypothesis | Confidence | Reproduce |")
    add("|---|---|---|---|---|---|")
    for row in analysis.evidence:
        add(
            f"| {row['id']} | `{row['offset']}` | {row['observation']} | "
            f"{row['hypothesis']} | {row['confidence']} | `{row['reproduce']}` |"
        )
    add("")
    add("## 12. Handoff to PHASE 05")
    add("")
    add("PHASE 05 cannot start on the protected payloads: there is no decoded machine")
    add("code. What it *can* do now is prepare the MIPS32-LE disassembly project and")
    add("the file-offset/runtime-address map from PHASE 02/03, while PHASE 04's blockers")
    add("are resolved. In order of leverage:")
    add("")
    add("1. obtain a vendor updater/loader or a decrypted matching dump and recover the")
    add("   block-cipher key, mode/IV and digest algorithm;")
    add("2. obtain the v1.2.9 sibling image and run `tools/decode_payloads diff`;")
    add("3. identify the digest algorithm from two independent fields so candidate")
    add("   plaintexts can be validated against the descriptor checksums;")
    add("4. only then re-run `scan`: any new decoder must pass the §4 oracles before its")
    add("   output is written to `decoded/` or handed to the disassembler.")
    add("")
    add("No image is considered safe to flash, and nothing in this phase modifies the")
    add("supplied artifact (PLAN.md operating rules 1–3).")
    add("")
    return "\n".join(lines)
