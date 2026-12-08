"""Low-level read-only scanning primitives for PHASE 01 (PLAN.md).

Every function here operates on an in-memory ``bytes`` buffer (or a
read-only file handle) and never modifies the firmware image. The
primitives are deliberately small and independently testable so that
``tools/scan_image.py`` can compose them into the region map without
embedding any hard-coded interpretation of the container format.

Contents
--------
* :func:`find_all` -- every occurrence of a byte needle.
* :func:`find_runs` -- maximal runs of a single byte value.
* :func:`shannon_entropy` -- entropy of a buffer in bits/byte.
* :func:`entropy_windows` -- non-overlapping entropy profile.
* :func:`printable_strings` / :func:`utf16le_strings` -- string sweeps.
* :func:`signature_sweep` -- standard magic-byte sweep with a
  random-expectation model so that 2-byte hits in high-entropy data
  are not mistaken for embedded containers.
* :func:`repeated_block_runs` -- contiguous runs of one repeated
  aligned block (used for the 16-byte repeated pattern in this image).
* :func:`alignment_report` -- 16/512/4 KiB/64 KiB alignment facts.
* :func:`crc32`, :func:`crc32c`, :func:`adler32`, :func:`byte_sum` --
  checksum candidates used by the header/trailer tests. ``crc32c``
  is implemented here because the standard library has no Castagnoli
  variant; it is table-driven and covered by known-answer tests.
"""

from __future__ import annotations

import binascii
import collections
import math
import re
import struct
import zlib
from dataclasses import dataclass

# --------------------------------------------------------------------------- #
# Occurrence and run search
# --------------------------------------------------------------------------- #


def find_all(data: bytes, needle: bytes) -> list[int]:
    """Return every offset at which ``needle`` occurs in ``data``.

    Overlapping occurrences are all reported. An empty needle is
    rejected because it would match at every position.
    """
    if not needle:
        raise ValueError("needle must not be empty")
    offsets: list[int] = []
    start = 0
    while True:
        found = data.find(needle, start)
        if found < 0:
            return offsets
        offsets.append(found)
        start = found + 1


@dataclass(frozen=True)
class Run:
    """A maximal run of one byte value: ``[start, end)``."""

    start: int
    end: int
    value: int

    @property
    def length(self) -> int:
        return self.end - self.start

    def as_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "start_hex": f"0x{self.start:X}",
            "end": self.end,
            "end_hex": f"0x{self.end:X}",
            "length": self.length,
            "length_hex": f"0x{self.length:X}",
            "value": f"0x{self.value:02X}",
        }


def find_runs(data: bytes, value: int, min_length: int = 256) -> list[Run]:
    """Return every maximal run of ``value`` with length >= ``min_length``.

    Runs are reported in file order and never overlap. ``min_length``
    defaults to 256 so that incidental short runs inside high-entropy
    payloads do not flood the region map; callers that need every run
    pass a smaller threshold explicitly.
    """
    if not 0 <= value <= 255:
        raise ValueError(f"value must be a byte, got {value!r}")
    if min_length < 1:
        raise ValueError(f"min_length must be >= 1, got {min_length!r}")
    runs: list[Run] = []
    size = len(data)
    index = 0
    while index < size:
        if data[index] != value:
            index += 1
            continue
        end = index + 1
        while end < size and data[end] == value:
            end += 1
        if end - index >= min_length:
            runs.append(Run(start=index, end=end, value=value))
        index = end
    return runs


# --------------------------------------------------------------------------- #
# Entropy
# --------------------------------------------------------------------------- #


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy of ``data`` in bits per byte (0.0-8.0)."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    entropy = -sum((count / total) * math.log2(count / total) for count in counts.values())
    # A uniform window mathematically yields -0.0; normalise it so JSON
    # and reports show 0.0.
    return 0.0 if entropy == 0 else entropy


@dataclass(frozen=True)
class EntropyWindow:
    """Entropy and byte-composition facts for one window."""

    start: int
    end: int
    entropy: float
    distinct: int
    zero_count: int
    ff_count: int

    def as_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "start_hex": f"0x{self.start:X}",
            "end": self.end,
            "end_hex": f"0x{self.end:X}",
            "length": self.end - self.start,
            "entropy": round(self.entropy, 4),
            "distinct_bytes": self.distinct,
            "zero_count": self.zero_count,
            "ff_count": self.ff_count,
        }


def entropy_windows(data: bytes, window: int = 4096) -> list[EntropyWindow]:
    """Split ``data`` into non-overlapping ``window``-byte entropy windows.

    The final window may be shorter. Windows are returned in file order.
    """
    if window < 1:
        raise ValueError(f"window must be >= 1, got {window!r}")
    windows: list[EntropyWindow] = []
    for start in range(0, len(data), window):
        chunk = data[start : start + window]
        windows.append(
            EntropyWindow(
                start=start,
                end=start + len(chunk),
                entropy=shannon_entropy(chunk),
                distinct=len(set(chunk)),
                zero_count=chunk.count(0),
                ff_count=chunk.count(0xFF),
            )
        )
    return windows


# --------------------------------------------------------------------------- #
# String sweeps
# --------------------------------------------------------------------------- #

_ASCII_RUN = re.compile(rb"[ -~]{4,}")
_UTF16LE_RUN = re.compile(rb"(?:[ -~]\x00){4,}")


@dataclass(frozen=True)
class StringHit:
    """One printable string occurrence."""

    offset: int
    text: str
    encoding: str

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:X}",
            "text": self.text,
            "encoding": self.encoding,
            "length": len(self.text),
        }


def printable_strings(data: bytes, min_length: int = 4) -> list[StringHit]:
    """Return every ASCII printable run of at least ``min_length`` chars."""
    if min_length < 1:
        raise ValueError(f"min_length must be >= 1, got {min_length!r}")
    pattern = re.compile(rb"[ -~]{" + str(min_length).encode() + rb",}")
    return [
        StringHit(offset=match.start(), text=match.group().decode("ascii"), encoding="ascii")
        for match in pattern.finditer(data)
    ]


def utf16le_strings(data: bytes, min_length: int = 4) -> list[StringHit]:
    """Return every UTF-16LE printable run of at least ``min_length`` chars."""
    if min_length < 1:
        raise ValueError(f"min_length must be >= 1, got {min_length!r}")
    pattern = re.compile(rb"(?:[ -~]\x00){" + str(min_length).encode() + rb",}")
    hits: list[StringHit] = []
    for match in pattern.finditer(data):
        try:
            text = match.group().decode("utf-16le")
        except UnicodeDecodeError:  # pragma: no cover - regex guarantees decodability
            continue
        hits.append(StringHit(offset=match.start(), text=text, encoding="utf-16le"))
    return hits


# --------------------------------------------------------------------------- #
# Signature sweep (with random-expectation model)
# --------------------------------------------------------------------------- #

#: Standard container/executable magics checked by the sweep. Two-byte
#: entries are included deliberately: the sweep reports them together
#: with the number of hits expected by chance in uniformly random data
#: of the same size, so a count near the expectation is correctly read
#: as "no evidence" rather than as dozens of embedded files.
SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("ELF", b"\x7fELF"),
    ("uImage", b"\x27\x05\x19\x56"),
    ("gzip", b"\x1f\x8b"),
    ("zlib-789c", b"\x78\x9c"),
    ("zlib-7801", b"\x78\x01"),
    ("zlib-78da", b"\x78\xda"),
    ("ZIP", b"PK\x03\x04"),
    ("SquashFS", b"hsqs"),
    ("JFFS2", b"\x85\x19"),
    ("UBIFS", b"UBI#"),
    ("LZMA-alone", b"\x5d\x00\x00"),
    ("bzip2", b"BZh"),
    ("XZ", b"\xfd7zXZ\x00"),
    ("LZ4-frame", b"\x04\x22\x4d\x18"),
    ("PNG", b"\x89PNG"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF", b"GIF8"),
    ("PDF", b"%PDF"),
    ("tar-ustar", b"ustar"),
    ("cpio-070701", b"070701"),
    ("PE-MZ", b"MZ"),
    ("MachO", b"\xfe\xed\xfa"),
)


@dataclass(frozen=True)
class SignatureHit:
    """Result of sweeping one signature over the whole image."""

    name: str
    magic_hex: str
    magic_length: int
    count: int
    offsets: tuple[int, ...]
    expected_random: float
    verdict: str

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "magic_hex": self.magic_hex,
            "magic_length": self.magic_length,
            "count": self.count,
            "offsets_hex": [f"0x{offset:X}" for offset in self.offsets],
            "expected_random_hits": round(self.expected_random, 2),
            "verdict": self.verdict,
        }


def signature_sweep(data: bytes) -> list[SignatureHit]:
    """Sweep every signature in :data:`SIGNATURES` over ``data``.

    ``expected_random`` is ``len(data) / 256**magic_length`` -- the
    number of hits expected in uniformly random data of the same size.
    The verdict is ``"no evidence"`` when the observed count is
    consistent with chance (within a generous factor for short magics),
    ``"candidate"`` when it clearly exceeds chance, and ``"absent"``
    when the count is zero. Short magics (1-2 bytes) can never be
    ``"candidate"`` on count alone; they need structural validation in
    PHASE 03 before they mean anything.
    """
    results: list[SignatureHit] = []
    size = len(data)
    for name, magic in SIGNATURES:
        offsets = tuple(find_all(data, magic))
        expected = size / float(256**len(magic)) if size else 0.0
        count = len(offsets)
        if count == 0:
            verdict = "absent"
        elif len(magic) <= 2:
            # 2-byte magics hit ~200 times by chance in a 13 MB image;
            # only a count far above chance would be interesting, and
            # even then it would need a decoder to confirm.
            verdict = "no evidence (count consistent with chance)" if count <= max(expected * 3, 10) else "candidate (exceeds chance; needs validation)"
        elif count <= max(expected * 3, 2):
            verdict = "no evidence (count consistent with chance)"
        else:
            verdict = "candidate (exceeds chance; needs validation)"
        results.append(
            SignatureHit(
                name=name,
                magic_hex=magic.hex(),
                magic_length=len(magic),
                count=count,
                offsets=offsets[:20],
                expected_random=expected,
                verdict=verdict,
            )
        )
    return results


# --------------------------------------------------------------------------- #
# Repeated aligned blocks
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class RepeatedRun:
    """A contiguous run of one repeated block: ``[start, end)``."""

    start: int
    end: int
    block_hex: str
    repeats: int

    @property
    def length(self) -> int:
        return self.end - self.start

    def as_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "start_hex": f"0x{self.start:X}",
            "end": self.end,
            "end_hex": f"0x{self.end:X}",
            "length": self.length,
            "length_hex": f"0x{self.length:X}",
            "block_hex": self.block_hex,
            "repeats": self.repeats,
        }


def repeated_block_runs(data: bytes, block_size: int = 16, min_repeats: int = 4) -> list[RepeatedRun]:
    """Find contiguous runs of one repeated aligned block.

    Only block-aligned offsets are considered (``offset % block_size
    == 0``), which matches how the repeated 16-byte pattern in this
    image is laid out. Runs with fewer than ``min_repeats`` repeats
    are dropped. Runs are returned in file order.
    """
    if block_size < 1:
        raise ValueError(f"block_size must be >= 1, got {block_size!r}")
    if min_repeats < 2:
        raise ValueError(f"min_repeats must be >= 2, got {min_repeats!r}")
    runs: list[RepeatedRun] = []
    size = len(data)
    index = 0
    while index + block_size <= size:
        block = data[index : index + block_size]
        # Uniform blocks (all 0x00 / all 0xFF) are padding, already
        # reported by find_runs; they are not repeated structure.
        if len(set(block)) == 1:
            index += block_size
            continue
        repeats = 1
        cursor = index + block_size
        while cursor + block_size <= size and data[cursor : cursor + block_size] == block:
            repeats += 1
            cursor += block_size
        if repeats >= min_repeats:
            runs.append(
                RepeatedRun(
                    start=index,
                    end=index + repeats * block_size,
                    block_hex=block.hex(),
                    repeats=repeats,
                )
            )
            index = cursor
        else:
            index += block_size
    return runs


def most_common_blocks(data: bytes, block_size: int = 16, limit: int = 10) -> list[tuple[str, int]]:
    """Return the most common aligned blocks as ``(hex, count)`` pairs."""
    if block_size < 1:
        raise ValueError(f"block_size must be >= 1, got {block_size!r}")
    counts: collections.Counter[bytes] = collections.Counter()
    for offset in range(0, len(data) - block_size + 1, block_size):
        counts[data[offset : offset + block_size]] += 1
    return [(block.hex(), count) for block, count in counts.most_common(limit)]


# --------------------------------------------------------------------------- #
# Alignment
# --------------------------------------------------------------------------- #

#: Alignment granularities the plan asks the scanner to map.
ALIGNMENTS: tuple[int, ...] = (16, 512, 4096, 65536)


def alignment_report(offsets: list[int], size: int) -> dict[str, object]:
    """Report alignment facts for ``offsets`` and the file ``size``.

    For each granularity, lists which offsets are aligned and the
    remainder of the file size. This is the machine-readable form of
    the "aligned boundaries" analysis in ``reports/container-format.md``.
    """
    report: dict[str, object] = {
        "size": size,
        "size_hex": f"0x{size:X}",
        "by_alignment": {},
    }
    by_alignment: dict[str, object] = {}
    for alignment in ALIGNMENTS:
        by_alignment[str(alignment)] = {
            "size_remainder": size % alignment,
            "aligned_offsets_hex": [f"0x{offset:X}" for offset in offsets if offset % alignment == 0],
            "unaligned_offsets_hex": [f"0x{offset:X}" for offset in offsets if offset % alignment != 0],
        }
    report["by_alignment"] = by_alignment
    return report


# --------------------------------------------------------------------------- #
# Checksum candidates
# --------------------------------------------------------------------------- #


def crc32(data: bytes) -> int:
    """Return the IEEE CRC-32 of ``data`` as an unsigned 32-bit int."""
    return binascii.crc32(data) & 0xFFFFFFFF


def adler32(data: bytes) -> int:
    """Return the Adler-32 of ``data`` as an unsigned 32-bit int."""
    return zlib.adler32(data) & 0xFFFFFFFF


def byte_sum(data: bytes) -> int:
    """Return the sum of all bytes modulo 2**32."""
    return sum(data) & 0xFFFFFFFF


def _crc32c_entry(n: int) -> int:
    poly = 0x82F63B78
    crc = n
    for _ in range(8):
        crc = (crc >> 1) ^ poly if (crc & 1) else crc >> 1
    return crc


# CRC-32C (Castagnoli) table, generated once at import time.
_CRC32C_TABLE: tuple[int, ...] = tuple(_crc32c_entry(n) for n in range(256))


def crc32c(data: bytes) -> int:
    """Return the CRC-32C (Castagnoli) of ``data`` as unsigned 32-bit int."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def checksum_candidates(data: bytes) -> dict[str, int]:
    """Return ``{algorithm: value}`` for every checksum candidate."""
    return {
        "crc32": crc32(data),
        "crc32c": crc32c(data),
        "adler32": adler32(data),
        "byte_sum": byte_sum(data),
    }


def u32le(data: bytes, offset: int) -> int:
    """Read a little-endian u32 at ``offset`` (bounds-checked)."""
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"u32 read at {offset:#x} is outside buffer of {len(data):#x} bytes")
    return struct.unpack_from("<I", data, offset)[0]


def u32be(data: bytes, offset: int) -> int:
    """Read a big-endian u32 at ``offset`` (bounds-checked)."""
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"u32 read at {offset:#x} is outside buffer of {len(data):#x} bytes")
    return struct.unpack_from(">I", data, offset)[0]


def u16le(data: bytes, offset: int) -> int:
    """Read a little-endian u16 at ``offset`` (bounds-checked)."""
    if offset < 0 or offset + 2 > len(data):
        raise ValueError(f"u16 read at {offset:#x} is outside buffer of {len(data):#x} bytes")
    return struct.unpack_from("<H", data, offset)[0]


def u16be(data: bytes, offset: int) -> int:
    """Read a big-endian u16 at ``offset`` (bounds-checked)."""
    if offset < 0 or offset + 2 > len(data):
        raise ValueError(f"u16 read at {offset:#x} is outside buffer of {len(data):#x} bytes")
    return struct.unpack_from(">H", data, offset)[0]
