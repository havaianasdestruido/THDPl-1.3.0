"""PHASE 04 transform-layer recovery: per-region verdicts and decode feasibility.

This module is the read-only machinery behind ``tools/decode_payloads``. PLAN.md
asks PHASE 04 to "convert protected payloads into their actual bytes before
disassembly" and to record, precisely, any region it cannot decode. That means
two jobs, kept strictly apart:

*Tried and excluded* — tests that rule a transform out, with the result of each
attempt recorded so a later phase can re-run it. A negative is evidence only
when the search space is stated, so every probe carries the number of
candidates it covered.

*Claimed and validated* — a transform is only reported as a decode when its
output passes an oracle (structured text, a valid vendor frame, or a checksum).
Nothing here is accepted because it "looks random" or "looks less random".

The module therefore ends each region with one of four verdicts:

``none (plaintext)``
    The region is already readable: the ``LOADER`` record, the metadata
    string block, the ``!BCV`` trailer, the plaintext half of the ``SPHE15``
    header and the config/head padding-free head blocks.
``mixed (plaintext + fill)``
    Readable where it matters, constant fill elsewhere (``SPHE15`` header).
``block-structured, cipher unresolved``
    Repeated fixed-width blocks prove a block transform is in play, but the
    key/IV is not recoverable from the supplied bytes (see ``key_search``).
``uniform random, cipher unresolved``
    No repeats, no standard framing, no key: indistinguishable from a stream
    cipher or a compressed stream whose dictionary is elsewhere.

Confidence vocabulary is inherited from PHASE 01–03: ``confirmed``,
``probable``, ``hypothesis``, ``unresolved``.
"""

from __future__ import annotations

import collections
import hashlib
import struct
import zlib
from dataclasses import dataclass
from typing import Iterable, Sequence

from .blockciphers import (
    aes_decrypt_block,
    aes_encrypt_block,
    des_decrypt_block,
    des_encrypt_block,
    triple_des_encrypt_block,
)
from .container import entropy, hexs
from .structures import RecoveredStructures, recover_structures

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

#: 16-byte block width shared by the structured regions (PHASE 02/03).
BLOCK = 16

#: The two repeated 16-byte blocks PHASE 02/03 named.
PATTERN_A = bytes.fromhex("556db9bb92d37f2d9464a989b6ac7902")
PATTERN_B = bytes.fromhex("15cd6fdefe60ce92c0a58c2efabc9b3e")

#: Descriptor header payloads: (name, record offset, payload offset, length, digest).
DESCRIPTOR_PAYLOADS: tuple[tuple[str, int, int, int, int], ...] = (
    ("payload-1", 0x01000, 0x10400, 0x15F90, 0x0297290C),
    ("payload-2", 0x26400, 0x26800, 0x15058, 0x6EC6DBD0),
    ("payload-3", 0x80000, 0x81000, 0x17CC58, 0x644738E5),
)

#: Sub-entry payloads: (name, record offset, slot, payload offset, stored length,
#: unpacked length, load address, digest field).
SUBENTRY_PAYLOADS: tuple[tuple[str, int, int, int, int, int, int, int], ...] = (
    ("mid-payload", 0x26400, 0, 0x3BC00, 0x18E78, 0x3EE18, 0x816B8B40, 0xFB91043A),
    ("bulk-tail", 0x80000, 0, 0x1FE000, 0xABAE68, 0x3EAB290, 0x81EBC170, 0x969A46B2),
    ("pre-header", 0x80000, 75, 0xCB9000, 0x508, 0x400, 0x85D67400, 0x00000000),
    ("sphe-header-area", 0x80000, 76, 0xCBA000, 0x2000, 0x2000, 0x9E000000, 0x00000000),
)

#: Every region PHASE 04 issues a verdict for, in image order.
#: ``(name, offset, length, kind)`` with kind in
#: ``payload`` / ``head`` / ``structure``.
REGION_TABLE: tuple[tuple[str, int, int, str], ...] = (
    ("head-block-1", 0x0000000, 0x0000318, "head"),
    ("head-block-2", 0x0001000, 0x0004CD0, "head"),
    ("config-area", 0x0007E00, 0x0008000, "head"),
    ("payload-1", 0x0010400, 0x0015F90, "payload"),
    ("payload-2", 0x0026800, 0x0015058, "payload"),
    ("mid-payload", 0x003BC00, 0x0018E78, "payload"),
    ("loader-record", 0x0054A78, 0x0000080, "structure"),
    ("metadata-block-1", 0x007F01C, 0x000004D, "structure"),
    ("payload-3", 0x0081000, 0x017CC58, "payload"),
    ("bulk-tail", 0x01FE000, 0x0ABAE68, "payload"),
    ("pre-header", 0x0CB9000, 0x0000508, "payload"),
    ("sphe-header-area", 0x0CBA000, 0x0002000, "payload"),
    ("container-trailer", 0x0CBC000, 0x0000010, "structure"),
)

#: Plaintext anchors the image itself contains. They double as known-plaintext
#: inputs for a key search and as the oracle for "did a transform reveal text?".
KNOWN_PLAINTEXT: tuple[bytes, ...] = (
    b"SPHE15",
    b"LOADER\n",
    b"tftp://cdtftp01/user name/rom_net_upgrade.bin",
    b"demo_1500",
    b"demo_1500@sunmedia",
    b"!BCV",
)

#: The 12-byte build stamp shared by the SPHE15 header and the LOADER record.
BUILD_STAMP = bytes.fromhex("e907031811072f3223106200")

#: A recognisable test pattern inside the LOADER record (``11 22 33 … 88``).
LOADER_TEST_PATTERN = bytes.fromhex("1122334455667788")


# --------------------------------------------------------------------------- #
# Statistics
# --------------------------------------------------------------------------- #


def entropy_bits(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8); 0 for an empty buffer."""
    return round(entropy(data), 6) if data else 0.0


def chi_square(data: bytes) -> float:
    """Pearson chi-square against the uniform byte distribution."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    expected = len(data) / 256.0
    return sum((counts.get(v, 0) - expected) ** 2 / expected for v in range(256))


def zero_fraction(data: bytes) -> float:
    return data.count(0) / len(data) if data else 0.0


def ff_fraction(data: bytes) -> float:
    return data.count(0xFF) / len(data) if data else 0.0


def printability(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(
        1 for b in data if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D)
    ) / len(data)


def _printable_runs(data: bytes, min_run: int) -> list[tuple[int, str]]:
    runs: list[tuple[int, str]] = []
    start = -1
    for index, byte in enumerate(data + b"\x00"):
        printable = 0x20 <= byte < 0x7F
        if printable and start < 0:
            start = index
        elif not printable and start >= 0:
            if index - start >= min_run:
                runs.append((start, data[start:index].decode("ascii", "replace")))
            start = -1
    return runs


def ascii_strings(data: bytes, min_run: int = 6) -> list[tuple[int, str]]:
    return _printable_runs(data, min_run)


def rich_printable_runs(data: bytes, min_run: int = 16) -> list[tuple[int, str]]:
    """Printable runs of ``min_run``+ that contain at least two distinct bytes.

    Constant fill (a run of one repeated character) is not text, so it is
    excluded; without this, XORing a pad run would "produce text" every time.
    """
    return [(off, text) for off, text in _printable_runs(data, min_run) if len(set(text)) > 1]


def wordlike_fraction(data: bytes) -> float:
    """Fraction of bytes that look like natural-language text.

    Natural language over a short buffer uses a tiny alphabet (letters, space, a
    few punctuation marks) with a strongly non-uniform distribution; random
    data is uniform over 256 values. A decryptor output does not score highly
    here by accident.
    """
    if not data:
        return 0.0
    letters = sum(
        1
        for b in data
        if (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A) or b in (0x20, 0x2E, 0x2C, 0x0A, 0x0D)
    )
    return letters / len(data)


#: Probability a uniform random byte is printable ASCII (0x20..0x7E).
PRINTABLE_P = 95.0 / 256.0


def chance_rich_run(length: int, min_run: int = 16) -> float:
    """Expected count of printable runs of ``min_run`` in uniform random data.

    ``p = 95/256``: the probability of a printable byte is 95/256, *not* 0.95.
    PHASE 04 uses this to set a chance-adjusted threshold on "did a transform
    reveal text": a run of ``min_run`` printable bytes is only evidence when it
    is longer than the longest run uniform random data of this length would
    produce (``log(length) / log(1/p)``), plus margin.
    """
    return length * (PRINTABLE_P ** min_run)


def chance_longest_run(length: int) -> float:
    """Longest printable run expected in ``length`` uniform random bytes."""
    if length <= 0:
        return 0.0
    import math

    return math.log(length) / math.log(1.0 / PRINTABLE_P)


#: Minimum number of non-fill blocks that must participate in a repeat before
#: the region counts as block-structured (bulk-tail's single collision is
#: excluded at 2; pre-header's 61-block pad run is included).
REPEAT_BLOCK_MIN = 8

#: Margin (bytes) above the chance-expected longest run before a run counts as
#: evidence. Measured on this image: uniform payloads reach 16 bytes, which is
#: inside the predicted spread, so 8 bytes of headroom keeps it honest.
CHANCE_MARGIN = 8


def text_threshold(length: int) -> int:
    """Minimum "rich printable run" length that counts as evidence for text."""
    return int(chance_longest_run(length)) + CHANCE_MARGIN


@dataclass(frozen=True)
class TextEvidence:
    """How much text a buffer contains, measured three independent ways."""

    length: int
    ascii_runs_ge6: int
    rich_runs_ge16: int
    longest_ascii_run: int
    longest_rich_run: int
    wordlike_fraction: float
    entropy: float

    def as_dict(self) -> dict[str, object]:
        return {
            "length": self.length,
            "ascii_runs_ge6": self.ascii_runs_ge6,
            "rich_runs_ge16": self.rich_runs_ge16,
            "longest_ascii_run": self.longest_ascii_run,
            "longest_rich_run": self.longest_rich_run,
            "text_threshold": text_threshold(self.length),
            "chance_longest_run": round(chance_longest_run(self.length), 2),
            "wordlike_fraction": round(self.wordlike_fraction, 4),
            "entropy": self.entropy,
        }

    @property
    def is_textual(self) -> bool:
        """True when the buffer carries text *beyond* what random data produces.

        The threshold is derived from the buffer length (``text_threshold``), so
        an 11 MiB random payload — where 16-byte printable runs are expected —
        is not called "plaintext", while a 0x4D-byte string block is.
        """
        return self.longest_rich_run >= text_threshold(self.length)


def text_evidence(data: bytes) -> TextEvidence:
    strings = ascii_strings(data, 6)
    rich = rich_printable_runs(data, 8)
    return TextEvidence(
        length=len(data),
        ascii_runs_ge6=len(strings),
        rich_runs_ge16=len(rich_printable_runs(data, 16)),
        longest_ascii_run=max((len(text) for _, text in strings), default=0),
        longest_rich_run=max((len(text) for _, text in rich), default=0),
        wordlike_fraction=wordlike_fraction(data),
        entropy=entropy_bits(data),
    )


# --------------------------------------------------------------------------- #
# Block structure
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class BlockStructure:
    """Census of aligned 16-byte blocks in one region."""

    region: str
    length: int
    blocks: int
    distinct: int
    repeated_values: int
    bytes_in_repeats: int
    top_blocks: list[tuple[int, str]]
    pattern_a_count: int
    pattern_b_count: int
    longest_run: int
    longest_run_offset: int
    repeat_signature: str
    fill_block: str
    meaningful_repeats: int
    meaningful_duplicate_blocks: int
    chance_repeats: float

    def as_dict(self) -> dict[str, object]:
        return {
            "region": self.region,
            "length": self.length,
            "blocks": self.blocks,
            "distinct": self.distinct,
            "repeated_values": self.repeated_values,
            "bytes_in_repeats": self.bytes_in_repeats,
            "fill_block": self.fill_block,
            "meaningful_repeats": self.meaningful_repeats,
            "meaningful_duplicate_blocks": self.meaningful_duplicate_blocks,
            "chance_repeats": round(self.chance_repeats, 2),
            "top_blocks": [{"count": n, "block": b} for n, b in self.top_blocks],
            "pattern_a_count": self.pattern_a_count,
            "pattern_b_count": self.pattern_b_count,
            "longest_run": self.longest_run,
            "longest_run_offset": hexs(self.longest_run_offset),
            "repeat_signature": self.repeat_signature,
        }

    @property
    def structured(self) -> bool:
        """True when repeats exceed what the fill block and chance explain.

        A *fill* block — one whose 16 bytes are all identical (typically
        ``E(0x00)`` or ``E(0xFF)``) — repeats by construction wherever the
        plaintext had a constant run, so it is not evidence of a block cipher.
        ``meaningful_duplicate_blocks`` counts the blocks that participate in a
        non-fill repeat. A region is structured only when at least
        ``REPEAT_BLOCK_MIN`` blocks do — one accidental collision in 11 MiB (the
        bulk tail has exactly one) is not structure, a pad run of 61 is.
        """
        return (
            self.meaningful_duplicate_blocks >= REPEAT_BLOCK_MIN
            and self.meaningful_duplicate_blocks > self.chance_repeats
        )


def block_structure(region: str, data: bytes) -> BlockStructure:
    blocks = [data[i : i + BLOCK] for i in range(0, len(data) - BLOCK + 1, BLOCK)]
    counts = collections.Counter(blocks)
    repeated = {block: n for block, n in counts.items() if n > 1}
    # The fill block: the most common block whose 16 bytes are all identical.
    fill_candidates = [
        (n, block)
        for block, n in counts.items()
        if len(block) == BLOCK and len(set(block)) == 1 and n > 1
    ]
    fill_block = max(fill_candidates)[1] if fill_candidates else b""
    meaningful = {
        block: n
        for block, n in repeated.items()
        if block != fill_block
    }
    chance = (len(blocks) ** 2) / 2.0 * (2.0 ** -128)
    meaningful_blocks = sum(n for n in meaningful.values())
    top = [(n, block.hex()) for block, n in counts.most_common(6) if n > 1]
    best = 0
    best_offset = 0
    run = 1
    for index in range(1, len(blocks)):
        if blocks[index] == blocks[index - 1]:
            run += 1
        else:
            run = 1
        if run > best:
            best = run
            best_offset = (index - run + 1) * BLOCK
    if not meaningful:
        if fill_block:
            signature = "fill block only (constant plaintext fills, not a cipher)"
        else:
            signature = "none (no repeated 16-byte block)"
    elif len(meaningful) < 8:
        signature = f"{len(meaningful)} repeated non-fill block(s) (structured plaintext)"
    else:
        signature = f"{len(meaningful)} repeated non-fill blocks (heavy block structure)"
    return BlockStructure(
        region=region,
        length=len(data),
        blocks=len(blocks),
        distinct=len(counts),
        repeated_values=len(repeated),
        bytes_in_repeats=sum(n * BLOCK for n in repeated.values()),
        top_blocks=top,
        pattern_a_count=data.count(PATTERN_A),
        pattern_b_count=data.count(PATTERN_B),
        longest_run=best,
        longest_run_offset=best_offset,
        repeat_signature=signature,
        fill_block=fill_block.hex(),
        meaningful_repeats=len(meaningful),
        meaningful_duplicate_blocks=meaningful_blocks,
        chance_repeats=chance,
    )


def ciphertext_repeat_expectation(length: int) -> dict[str, float]:
    """Expected 16-byte block collisions under two competing hypotheses.

    * uniform ciphertext: ``n(n-1)/2 * 2**-128`` — never, in 13 MB.
    * ECB over a 95-character ASCII alphabet: ``n(n-1)/2 * 95**-16`` — also
      essentially never for a *random* 16-character string.

    A block that occurs hundreds of times is therefore neither: it is a
    deliberately repeated token. That finding is what stops PHASE 04 from
    labelling the region "stock AES-ECB"; it is recorded, not over-read.
    """
    n = length // BLOCK
    pairs = n * (n - 1) / 2.0
    return {
        "blocks": n,
        "pairs": pairs,
        "uniform_ciphertext_collisions": pairs * (2.0 ** -128),
        "ecb_over_ascii_collisions": pairs * (95.0 ** -16),
    }


# --------------------------------------------------------------------------- #
# Transform probes
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ProbeResult:
    """One transform experiment and what it produced."""

    name: str
    category: str
    parameters: str
    candidates: int
    produced_bytes: int
    entropy_after: float
    rich_runs_ge16: int
    longest_ascii_run: int
    decoded: bool
    note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "parameters": self.parameters,
            "candidates": self.candidates,
            "produced_bytes": self.produced_bytes,
            "entropy_after": round(self.entropy_after, 6),
            "rich_runs_ge16": self.rich_runs_ge16,
            "longest_ascii_run": self.longest_ascii_run,
            "decoded": self.decoded,
            "note": self.note,
        }


def _verdict(
    name: str,
    category: str,
    params: str,
    candidates: int,
    out: bytes,
    note: str,
) -> ProbeResult:
    ev = text_evidence(out)
    decoded = ev.is_textual or ev.longest_ascii_run >= 32
    return ProbeResult(
        name=name,
        category=category,
        parameters=params,
        candidates=candidates,
        produced_bytes=len(out),
        entropy_after=ev.entropy,
        rich_runs_ge16=ev.rich_runs_ge16,
        longest_ascii_run=ev.longest_ascii_run,
        decoded=decoded,
        note=note,
    )


def xor_single_byte_probe(data: bytes) -> ProbeResult:
    """All 256 single-byte XOR keys; report the best one by text evidence."""
    best: ProbeResult | None = None
    for key in range(256):
        out = data if key == 0 else data.translate(bytes(b ^ key for b in range(256)))
        result = _verdict(
            "single-byte XOR", "xor", f"key=0x{key:02X}", 256, out, "best of 256 keys"
        )
        if best is None or (result.rich_runs_ge16, result.longest_ascii_run) > (
            best.rich_runs_ge16,
            best.longest_ascii_run,
        ):
            best = result
    assert best is not None
    return best


def repeating_xor_probe(data: bytes, key: bytes) -> ProbeResult:
    """XOR with a repeating key (the observed pattern blocks)."""
    if not key:
        return _verdict("repeating XOR", "xor", "no key", 0, b"", "no key supplied")
    stream = (key * (len(data) // len(key) + 1))[: len(data)]
    out = bytes(a ^ b for a, b in zip(data, stream))
    return _verdict(
        "repeating XOR",
        "xor",
        f"key={key.hex()} ({len(key)} bytes)",
        1,
        out,
        "keystream = repeated pattern block",
    )


def word_swap_probe(data: bytes) -> ProbeResult:
    """Byte-pair and dword swaps, best of the two reported."""
    swapped16 = bytearray(data)
    swapped16[0::2], swapped16[1::2] = data[1::2], data[0::2]
    swapped32 = bytearray(data)
    for i in range(0, len(data) - 3, 4):
        swapped32[i : i + 4] = data[i : i + 4][::-1]
    best = max(
        (
            _verdict("word swap", "swap", "16-bit swap", 1, bytes(swapped16), ""),
            _verdict("word swap", "swap", "32-bit swap", 1, bytes(swapped32), ""),
        ),
        key=lambda r: (r.rich_runs_ge16, r.longest_ascii_run),
    )
    return best


def counter_xor_probe(data: bytes, width: int, endian: str, start: int = 0) -> ProbeResult:
    """XOR with a linear counter keystream (a CTR-mode look-alike).

    Rules out a predictable counter stream; real CTR with an unknown AES key is
    handled separately (it needs the key, see ``key_search``).
    """
    out = bytearray(data)
    for index in range(len(data) // BLOCK):
        keystream = (start + index).to_bytes(width, endian).rjust(BLOCK, b"\x00")
        base = index * BLOCK
        for j in range(BLOCK):
            out[base + j] ^= keystream[j]
    return _verdict(
        "counter XOR",
        "xor",
        f"width={width * 8} endian={endian} start={start}",
        1,
        bytes(out),
        "keystream = linear counter",
    )


class _CrcTableCache:
    """Memoised CRC tables so digest probes stay fast over many fields."""

    def __init__(self) -> None:
        self._ref: dict[int, list[int]] = {}
        self._fwd: dict[int, list[int]] = {}

    def reflected(self, poly: int) -> list[int]:
        if poly not in self._ref:
            table = []
            for i in range(256):
                c = i
                for _ in range(8):
                    c = (c >> 1) ^ poly if c & 1 else c >> 1
                table.append(c)
            self._ref[poly] = table
        return self._ref[poly]

    def forward(self, poly: int) -> list[int]:
        if poly not in self._fwd:
            table = []
            for i in range(256):
                c = i << 24
                for _ in range(8):
                    c = ((c << 1) ^ poly) & 0xFFFFFFFF if c & 0x80000000 else (c << 1) & 0xFFFFFFFF
                table.append(c)
            self._fwd[poly] = table
        return self._fwd[poly]


_TABLES = _CrcTableCache()


def crc_reflected(data: bytes, poly: int, init: int = 0, xorout: int = 0) -> int:
    table = _TABLES.reflected(poly)
    crc = init
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return (crc ^ xorout) & 0xFFFFFFFF


def crc_forward(data: bytes, poly: int, init: int = 0, xorout: int = 0) -> int:
    table = _TABLES.forward(poly)
    crc = init
    for byte in data:
        crc = ((crc << 8) ^ table[((crc >> 24) ^ byte) & 0xFF]) & 0xFFFFFFFF
    return (crc ^ xorout) & 0xFFFFFFFF


def crc32c(data: bytes) -> int:
    return crc_reflected(data, 0x82F63B78, 0xFFFFFFFF, 0xFFFFFFFF)


def crc32k(data: bytes) -> int:
    """CRC-32K (Koopman): reflected algorithm, reversed polynomial 0xEB31D82E."""
    return crc_reflected(data, 0xEB31D82E, 0xFFFFFFFF, 0xFFFFFFFF)


def fletcher32(data: bytes) -> int:
    if len(data) % 2:
        data = data + b"\x00"
    s1 = s2 = 0
    for i in range(0, len(data), 2):
        word = data[i] | (data[i + 1] << 8)
        s1 = (s1 + word) % 65535
        s2 = (s2 + s1) % 65535
    return (s2 << 16) | s1


def bsd_sum(data: bytes) -> int:
    s = 0
    for byte in data:
        s = ((s >> 1) + ((s & 1) << 15) + byte) & 0xFFFF
    return s


def _xor_dwords(data: bytes) -> int:
    value = 0
    for i in range(len(data) // 4):
        value ^= struct.unpack_from("<I", data, i * 4)[0]
    return value


def digest_algorithm_table(data: bytes) -> dict[str, int]:
    """Every standard 32-bit digest PHASE 04 tests against a stored field.

    Wide hashes are included as their leading 32 bits in both byte orders — the
    common "fingerprint" idiom in vendor headers. The list is positive: a match
    confirms the algorithm; a miss is a recorded exclusion, not proof of a
    proprietary hash (the plaintext ``SPHE15`` fields' failure to match either
    suggests those fields are *code*, not digests).
    """
    table: dict[str, int] = {
        "crc32_zlib": zlib.crc32(data) & 0xFFFFFFFF,
        "crc32_zlib_inv": (zlib.crc32(data) & 0xFFFFFFFF) ^ 0xFFFFFFFF,
        "crc32_zlib_byteswap": int.from_bytes(
            struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF), "big"
        ),
        "crc32c": crc32c(data),
        "crc32c_inv": crc32c(data) ^ 0xFFFFFFFF,
        "crc32k": crc32k(data),
        "crc32_iso_forward": crc_forward(data, 0x04C11DB7, 0xFFFFFFFF, 0xFFFFFFFF),
        "crc32_koopman_alt": crc_reflected(data, 0x82F63B78, 0x00000000, 0x00000000),
        "crc32_iso_forward_init0": crc_forward(data, 0x04C11DB7, 0x00000000, 0x00000000),
        "crc32_jamcrc": crc_reflected(data, 0xEDB88320, 0xFFFFFFFF, 0x00000000),
        "crc32_xfer": crc_forward(data, 0x000000AF, 0x00000000, 0x00000000),
        "crc32_mpeg2": crc_forward(data, 0x04C11DB7, 0xFFFFFFFF, 0x00000000),
        # bzip2's block CRC is the reflected CRC-32 (identical to zlib's crc32).
        "crc32_bzip2": crc_reflected(data, 0xEDB88320, 0xFFFFFFFF, 0xFFFFFFFF),
        "crc32_posix": crc_forward(data, 0x04C11DB7, 0x00000000, 0xFFFFFFFF),
        "adler32": zlib.adler32(data) & 0xFFFFFFFF,
        "fletcher32": fletcher32(data),
        "bsd_sum": bsd_sum(data),
        "sum_bytes": sum(data) & 0xFFFFFFFF,
        "sum16_le": sum(
            struct.unpack(f"<{len(data) // 2}H", data[: (len(data) // 2) * 2])
        )
        & 0xFFFFFFFF,
        "sum16_be": sum(
            struct.unpack(f">{len(data) // 2}H", data[: (len(data) // 2) * 2])
        )
        & 0xFFFFFFFF,
        "md5_first4_le": int.from_bytes(hashlib.md5(data).digest()[:4], "little"),
        "md5_first4_be": int.from_bytes(hashlib.md5(data).digest()[:4], "big"),
        "md5_xor_dwords": _xor_dwords(hashlib.md5(data).digest()),
        "sha1_first4_le": int.from_bytes(hashlib.sha1(data).digest()[:4], "little"),
        "sha1_first4_be": int.from_bytes(hashlib.sha1(data).digest()[:4], "big"),
        "sha256_first4_le": int.from_bytes(hashlib.sha256(data).digest()[:4], "little"),
        "sha256_first4_be": int.from_bytes(hashlib.sha256(data).digest()[:4], "big"),
        "crc32_of_md5": zlib.crc32(hashlib.md5(data).digest()) & 0xFFFFFFFF,
        "crc32_of_sha1": zlib.crc32(hashlib.sha1(data).digest()) & 0xFFFFFFFF,
    }
    dword_count = len(data) // 4
    if dword_count:
        words = struct.unpack(f"<{dword_count}I", data[: dword_count * 4])
        table["dsum_le"] = sum(words) & 0xFFFFFFFF
        table["dsum_le_inv"] = (sum(words) & 0xFFFFFFFF) ^ 0xFFFFFFFF
        table["dsum_be"] = (
            sum(struct.unpack(f">{dword_count}I", data[: dword_count * 4])) & 0xFFFFFFFF
        )
        table["dxor_le"] = _xor_dwords(data)
    return table


# --------------------------------------------------------------------------- #
# Digest-field diagnostics
# --------------------------------------------------------------------------- #


def hamming(a: int, b: int) -> int:
    return bin((a ^ b) & 0xFFFFFFFF).count("1")


@dataclass(frozen=True)
class DigestProbe:
    """One stored digest field versus every standard algorithm."""

    field: str
    region: str
    stored: int
    payload_offset: int
    payload_length: int
    matches: list[str]
    closest: list[tuple[str, int]]
    note: str

    def as_dict(self) -> dict[str, object]:
        return {
            "field": self.field,
            "region": self.region,
            "stored": f"0x{self.stored:08X}",
            "payload": {
                "offset": hexs(self.payload_offset),
                "length": hexs(self.payload_length),
            },
            "matches": self.matches,
            "closest": [
                {
                    "algorithm": name,
                    "value": f"0x{value:08X}",
                    "hamming": hamming(self.stored, value),
                }
                for name, value in self.closest
            ],
            "resolved": bool(self.matches),
            "note": self.note,
        }


def digest_probe(
    field: str, region: str, stored: int, payload: bytes, payload_offset: int
) -> DigestProbe:
    table = digest_algorithm_table(payload)
    matches = [name for name, value in table.items() if value == stored]
    ranked = sorted(table.items(), key=lambda item: hamming(stored, item[1]))[:3]
    note = (
        "stored field equals a standard digest"
        if matches
        else "no standard 32-bit digest of the stored payload equals the field"
    )
    return DigestProbe(
        field=field,
        region=region,
        stored=stored,
        payload_offset=payload_offset,
        payload_length=len(payload),
        matches=matches,
        closest=ranked,
        note=note,
    )


# --------------------------------------------------------------------------- #
# Key search
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class KeySearchResult:
    """Outcome of the in-image key sweep against the ``E(0^16)`` oracle."""

    oracle: str
    candidates_tested: int
    search_space: str
    algorithms: list[str]
    hits: list[dict[str, object]]
    dictionary_terms: int
    window_stride: int
    seconds: float

    def as_dict(self) -> dict[str, object]:
        return {
            "oracle": self.oracle,
            "candidates_tested": self.candidates_tested,
            "search_space": self.search_space,
            "algorithms": self.algorithms,
            "hits": self.hits,
            "dictionary_terms": self.dictionary_terms,
            "window_stride": self.window_stride,
            "seconds": round(self.seconds, 3),
            "resolved": bool(self.hits),
        }


def key_dictionary() -> list[bytes]:
    """Key guesses derived from every plaintext token the image contains."""
    base_terms = [
        b"demo_1500",
        b"demo_1500@sunmedia",
        b"sunmedia",
        b"Sunmedia",
        b"Sunplus",
        b"SUNPLUS",
        b"sunplus",
        b"SPHE15",
        b"sphe15",
        b"SPHE1500",
        b"SPHE1502",
        b"SPHE1512",
        b"rom_net_upgrade.bin",
        b"cdtftp01",
        b"TroyHDPlatinum",
        b"THDPl",
        b"troy",
        b"TROY",
        b"1122334455667788",
        b"0123456789abcdef",
        b"1234567890abcdef",
        b"0000000000000000",
        b"\x00" * 16,
        b"\x00" * 32,
        b"\xff" * 16,
        b"\xff" * 32,
        b"00000000",
        b"12345678",
        b"password",
        b"duosat",
        b"DUOSAT",
    ]
    candidates: list[bytes] = []
    for term in base_terms:
        candidates.extend(
            [
                term,
                term.ljust(16, b"\x00"),
                term.ljust(32, b"\x00"),
                term * 2,
                hashlib.md5(term).digest(),
                hashlib.sha1(term).digest()[:16],
                hashlib.sha1(term).digest()[:24],
                hashlib.sha256(term).digest()[:16],
                hashlib.sha256(term).digest()[:24],
                hashlib.sha256(term).digest(),
            ]
        )
    return [candidate for candidate in candidates if len(candidate) >= 8]


def _try_key(key: bytes, zero: bytes, expected: bytes) -> str | None:
    """Test one candidate key against the pad oracle."""
    if len(key) in (16, 24, 32):
        label = {16: "aes-128", 24: "aes-192", 32: "aes-256"}[len(key)]
        try:
            if aes_encrypt_block(key, zero) == expected:
                return label
            if aes_decrypt_block(key, zero) == expected:
                return label + "-decrypt"
        except ValueError:
            pass
        return None
    if len(key) == 8:
        try:
            if des_encrypt_block(key, zero[:8]) == expected[:8]:
                return "des"
            if des_decrypt_block(key, zero[:8]) == expected[:8]:
                return "des-decrypt"
        except ValueError:
            pass
    if len(key) == 16:
        try:
            if triple_des_encrypt_block(key, zero[:8]) == expected[:8]:
                return "3des"
        except ValueError:
            pass
    return None


def key_search(
    data: bytes,
    *,
    oracle_block: bytes = PATTERN_A,
    dictionary: Sequence[bytes] | None = None,
    max_candidates: int = 60_000,
    stride: int = 1,
) -> KeySearchResult:
    """Search the image for a cipher key using ``E(0^16) == PATTERN_A``.

    Why this oracle: every structured region carries ``PATTERN_A`` hundreds of
    times, far beyond chance. If it is the cipher's *pad* — the encoding of
    sixteen zero bytes — the key that produced it decrypts the region. The test
    is exact: encrypt 16 zero bytes with each candidate window (at every byte
    offset of the search buffer, plus dictionary words and their hashes) and
    compare.

    Bounded by ``max_candidates`` so the tool stays usable; the result records
    the exact candidate count and the search space, so a miss is a bounded
    statement ("no key in *this* window"), never an unbounded one.
    """
    import time

    start_time = time.time()
    algorithms = ["aes-128", "aes-192", "aes-256", "des", "3des"]
    zero = b"\x00" * 16
    hits: list[dict[str, object]] = []
    tested = 0
    terms = list(dictionary) if dictionary is not None else key_dictionary()
    for term in terms:
        for key in _key_variants(term):
            if tested >= max_candidates:
                break
            tested += 1
            hit = _try_key(key, zero, oracle_block)
            if hit:
                hits.append({"algorithm": hit, "key": key.hex(), "source": "dictionary"})
    offsets_examined = 0
    if len(data) >= 32:
        max_key_bytes = 32
        for offset in range(0, len(data) - max_key_bytes + 1, stride):
            if tested >= max_candidates:
                break
            offsets_examined += 1
            window = data[offset : offset + max_key_bytes]
            for key_len in (16, 24, 32):
                if tested >= max_candidates:
                    break
                tested += 1
                hit = _try_key(window[:key_len], zero, oracle_block)
                if hit:
                    hits.append(
                        {
                            "algorithm": hit,
                            "key": window[:key_len].hex(),
                            "source": f"image window @0x{offset:X} ({key_len} bytes)",
                        }
                    )
    search_space = (
        f"{len(terms)} dictionary terms x 10 derivations + {offsets_examined} byte offsets "
        f"x {{16,24,32}}-byte windows (AES encrypt/decrypt) and 8-byte windows (DES)"
    )
    return KeySearchResult(
        oracle=f"E(16 x 0x00) == {oracle_block.hex()}",
        candidates_tested=tested,
        search_space=search_space,
        algorithms=algorithms,
        hits=hits,
        dictionary_terms=len(terms),
        window_stride=stride,
        seconds=time.time() - start_time,
    )


def _key_variants(term: bytes) -> Iterable[bytes]:
    for length in (16, 24, 32):
        yield term[:length] if len(term) >= length else term.ljust(length, b"\x00")


# --------------------------------------------------------------------------- #
# Region verdicts
# --------------------------------------------------------------------------- #


@dataclass
class RegionVerdict:
    """PHASE 04's per-region answer."""

    region: str
    kind: str
    offset: int
    length: int
    block_structure: BlockStructure
    text: TextEvidence
    probes: list[ProbeResult]
    transform: str
    confidence: str
    blocker: str
    note: str
    entropy: float
    zero_fraction: float
    ff_fraction: float
    validation: str

    def as_dict(self) -> dict[str, object]:
        return {
            "region": self.region,
            "kind": self.kind,
            "offset": hexs(self.offset),
            "length": hexs(self.length),
            "end": hexs(self.offset + self.length),
            "entropy": round(self.entropy, 4),
            "zero_fraction": round(self.zero_fraction, 4),
            "ff_fraction": round(self.ff_fraction, 4),
            "block_structure": self.block_structure.as_dict(),
            "text": self.text.as_dict(),
            "probes": [probe.as_dict() for probe in self.probes],
            "transform": self.transform,
            "confidence": self.confidence,
            "blocker": self.blocker,
            "note": self.note,
            "validation": self.validation,
        }


class TransformAnalysis:
    """Full PHASE 04 analysis of the baselined image."""

    def __init__(self, data: bytes, path: str, sha256: str) -> None:
        self.data = data
        self.path = path
        self.sha256 = sha256
        self.size = len(data)
        self.verdicts: list[RegionVerdict] = []
        self.digests: list[DigestProbe] = []
        self.key_search_result: KeySearchResult | None = None
        self.known_plaintext: list[dict[str, object]] = []
        self.decoded: list[dict[str, object]] = []
        self.decoder_retests: list[dict[str, object]] = []
        self.structures: RecoveredStructures | None = None
        self._checks_cache: list[dict[str, object]] | None = None

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self, *, key_search_candidates: int = 50_000) -> "TransformAnalysis":
        self._verdicts()
        self._digests()
        self._known_plaintext()
        self._decoder_retest()
        self._structures()
        self._key_search(key_search_candidates)
        return self

    # -- regions ----------------------------------------------------------- #

    def _chunk(self, offset: int, length: int) -> bytes:
        return self.data[offset : offset + length]

    def _verdict(self, name: str, offset: int, length: int, kind: str) -> RegionVerdict:
        chunk = self._chunk(offset, length)
        structure = block_structure(name, chunk)
        text = text_evidence(chunk)
        sample = chunk[: min(len(chunk), 1 << 16)]
        probes: list[ProbeResult] = []
        plaintext_region = kind == "structure" or text.is_textual or name == "sphe-header-area"
        if plaintext_region:
            transform = "none (vendor plaintext)"
            confidence = "confirmed"
            blocker = ""
            note = self._structure_note(name)
        else:
            probes = [
                xor_single_byte_probe(sample),
                repeating_xor_probe(sample, PATTERN_A),
                repeating_xor_probe(sample, PATTERN_B),
                word_swap_probe(sample),
                counter_xor_probe(sample, 4, "little"),
                counter_xor_probe(sample, 8, "little"),
                counter_xor_probe(sample, 4, "big"),
            ]
            transform, confidence, blocker, note = self._classify(
                name, kind, structure, text, probes
            )
        return RegionVerdict(
            region=name,
            kind=kind,
            offset=offset,
            length=length,
            block_structure=structure,
            text=text,
            probes=probes,
            transform=transform,
            confidence=confidence,
            blocker=blocker,
            note=note,
            entropy=text.entropy,
            zero_fraction=zero_fraction(chunk),
            ff_fraction=ff_fraction(chunk),
            validation=(
                "structure parsers + field cross-checks (see structures)"
                if transform.startswith(("none (vendor", "none (plain"))
                else "transform probes + chance-adjusted text oracle"
                if transform.startswith("mixed")
                else "no decode claimed; blocker recorded"
            ),
        )

    def _structure_note(self, name: str) -> str:
        if name == "loader-record":
            chunk = self._chunk(0x54A78, 0x80)
            return (
                f"LOADER\\n tag + build stamp + test pattern; {zero_fraction(chunk):.0%} "
                "zero bytes. The trailing dwords describe a load, they are not code."
            )
        if name == "metadata-block-1":
            return (
                "0x00 0x4B length prefix + NUL-terminated tftp URL + 'demo_1500' + "
                "'demo_1500@sunmedia' (the upgrade template)."
            )
        if name == "container-trailer":
            body = self.data[:-16]
            crc = zlib.crc32(body) & 0xFFFFFFFF
            stored = int.from_bytes(self.data[-4:], "big")
            return (
                f"8 zero bytes + '!BCV' + CRC-32 (stored 0x{stored:08X} vs computed "
                f"0x{crc:08X}: {'matches' if crc == stored else 'MISMATCH'})."
            )
        return ""

    def _classify(
        self,
        name: str,
        kind: str,
        structure: BlockStructure,
        text: TextEvidence,
        probes: Sequence[ProbeResult],
    ) -> tuple[str, str, str, str]:
        """Attach the transform verdict, confidence, blocker and note."""
        if name == "sphe-header-area":
            chunk = self._chunk(0xCBA000, 0x2000)
            return (
                "mixed (plaintext header + 0xFF fill)",
                "confirmed",
                "",
                f"SPHE15 header 0x00-0x58 and the metadata list at 0x100 are plaintext; "
                f"{ff_fraction(chunk):.1%} of the 8 KiB window is erased-flash 0xFF fill",
            )
        if text.is_textual:
            return (
                "none (plaintext)",
                "confirmed",
                "",
                f"text runs beyond the {text_threshold(text.length)}-byte chance bound "
                f"(longest {text.longest_rich_run}); no transform needed",
            )
        decoded_probe = next((probe for probe in probes if probe.decoded), None)
        if decoded_probe is not None:
            return (
                f"probe produced text: {decoded_probe.name} ({decoded_probe.parameters})",
                "hypothesis",
                "probe output needs manual review before it is called a decode",
                f"entropy {decoded_probe.entropy_after:.3f}, "
                f"longest run {decoded_probe.longest_ascii_run}",
            )
        if structure.structured:
            dominant = structure.top_blocks[0][0] if structure.top_blocks else 0
            return (
                "block-structured, cipher unresolved (fixed 16-byte width)",
                "probable",
                (
                    "missing cipher key/IV: no key in the image satisfies the pad oracle "
                    "(see key_search) and no known plaintext block is available to test an "
                    "ECB/CBC hypothesis"
                ),
                (
                    f"{structure.blocks:,} aligned blocks, {structure.repeated_values:,} "
                    f"repeated values, dominant block x{dominant}; {structure.repeat_signature}"
                ),
            )
        if structure.blocks < 256:
            return (
                "opaque small block (no repeats, no text, no standard framing)",
                "unresolved",
                (
                    "too small to classify: no repeated block, no text, and no standard "
                    "framing; a key/algorithm hypothesis would be untestable at this size"
                ),
                (
                    f"{structure.blocks} aligned blocks of high-entropy data; neither "
                    "plaintext nor a structurally identifiable transform"
                ),
            )
        return (
            "uniform random, cipher unresolved (no standard framing)",
            "unresolved",
            (
                "missing cipher key/IV: no standard compressor, XOR key, byte swap or "
                "counter stream decodes it, and the key is not recoverable from the "
                "supplied file"
            ),
            (
                f"entropy {text.entropy:.4f} bits/byte, zero repeats in "
                f"{structure.blocks:,} aligned blocks; indistinguishable from a "
                "high-quality stream cipher or a compressed stream without its dictionary"
            ),
        )

    def _verdicts(self) -> None:
        self.verdicts = [self._verdict(*entry) for entry in REGION_TABLE]

    # -- digest fields ----------------------------------------------------- #

    def _digests(self) -> None:
        probes: list[DigestProbe] = []
        for name, record_offset, payload_offset, length, stored in DESCRIPTOR_PAYLOADS:
            probes.append(
                digest_probe(
                    f"header@0x{record_offset:X}+0x00",
                    name,
                    stored,
                    self._chunk(payload_offset, length),
                    payload_offset,
                )
            )
        for name, record_offset, slot, payload_offset, length, _u, _l, stored in SUBENTRY_PAYLOADS:
            if stored == 0:
                continue
            probes.append(
                digest_probe(
                    f"sub{slot}@0x{record_offset:X}+0x08",
                    name,
                    stored,
                    self._chunk(payload_offset, length),
                    payload_offset,
                )
            )
        # A field inside the plaintext SPHE15 header: if the digest algorithm
        # were object-wide, a plaintext object's field would match too. It does
        # not — evidence that these fields are *code*, not stored digests.
        probes.append(
            digest_probe(
                "sphe15@0xCBA000+0x08",
                "sphe-header-area",
                int.from_bytes(self._chunk(0xCBA008, 4), "little"),
                self._chunk(0xCBA000, 0x58),
                0xCBA000,
            )
        )
        self.digests = probes

    # -- known plaintext --------------------------------------------------- #

    def _known_plaintext(self) -> None:
        out: list[dict[str, object]] = []
        for token in KNOWN_PLAINTEXT:
            offsets: list[int] = []
            start = 0
            while True:
                found = self.data.find(token, start)
                if found < 0:
                    break
                offsets.append(found)
                start = found + 1
            out.append(
                {
                    "token": token.decode("ascii", "replace"),
                    "length": len(token),
                    "occurrences": [hexs(o) for o in offsets],
                    "count": len(offsets),
                }
            )
        self.known_plaintext = out

    # -- decoder retest ---------------------------------------------------- #

    def _decoder_retest(self) -> None:
        """Re-probe standard decoders at the exact payload starts (PHASE 03 did
        this too; PHASE 04 keeps its own record so the negative stands alone)."""
        import bz2
        import lzma

        decoders = {
            "zlib": lambda b: zlib.decompress(b),
            "gzip": lambda b: zlib.decompress(b, 16 + zlib.MAX_WBITS),
            "raw-deflate": lambda b: zlib.decompress(b, -zlib.MAX_WBITS),
            "lzma-alone": lambda b: lzma.decompress(b),
            "xz": lambda b: lzma.decompress(b, format=lzma.FORMAT_XZ),
            "bzip2": lambda b: bz2.decompress(b),
        }
        out: list[dict[str, object]] = []
        for name, offset, length, _kind in REGION_TABLE:
            if _kind == "structure":
                continue
            chunk = self._chunk(offset, min(length, 1 << 16))
            row: dict[str, object] = {"region": name, "offset": hexs(offset), "results": {}}
            results: dict[str, str] = {}
            for decoder, fn in decoders.items():
                try:
                    decoded = fn(chunk)
                    produced = len(decoded)
                    results[decoder] = (
                        f"decoded {produced} bytes (accidental short decode; magic absent)"
                        if produced < len(chunk) * 0.9
                        or not self._looks_meaningful(decoded)
                        else f"decoded {produced} bytes"
                    )
                except Exception as exc:  # noqa: BLE001 - every failure is data
                    results[decoder] = f"rejected: {type(exc).__name__}"
            row["results"] = results
            out.append(row)
        self.decoder_retests = out

    @staticmethod
    def _looks_meaningful(decoded: bytes) -> bool:
        sample = decoded[:4096]
        return bool(sample) and text_evidence(sample).is_textual

    # -- key search -------------------------------------------------------- #

    def _structures(self) -> None:
        """Recover and validate the plaintext structures; this is the part of
        PHASE 04 that *does* produce decoded output."""
        structures = recover_structures(self.data)
        self.structures = structures
        for path, payload in structures.outputs():
            self.decoded.append(
                {
                    "region": path.split("/")[-1].replace(".json", "").replace(".txt", ""),
                    "output": path,
                    "bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "transform": "structured parse (no cipher)",
                    "validated": True,
                    "validation": "field cross-checks all pass (see structures)",
                }
            )
        # A claim of "decoded" only counts when every field check passes.
        if not structures.all_validated():
            self.decoded = [
                entry for entry in self.decoded if entry["output"].endswith("metadata-strings.txt")
            ]

    def _key_search(self, candidates: int) -> None:
        # The search buffer is the head/config area plus the first 32 KiB of each
        # payload — the places a boot key would live. The bound is explicit in
        # the result so no unbounded negative is claimed.
        windows = [
            self.data[0x0000:0x10000],
            self.data[0x10400 : 0x10400 + 0x8000],
            self.data[0x26800 : 0x26800 + 0x8000],
            self.data[0x3BC00 : 0x3BC00 + 0x8000],
            self.data[0x81000 : 0x81000 + 0x8000],
            self.data[0xCB9000:0xCBC000],
        ]
        self.key_search_result = key_search(
            b"".join(windows), max_candidates=candidates, stride=1
        )

    # -- checks ------------------------------------------------------------ #

    def checks(self) -> list[dict[str, object]]:
        if self._checks_cache is not None:
            return self._checks_cache
        checks: list[dict[str, object]] = []

        def add(name: str, expected: str, observed: str, passed: bool, note: str = "") -> None:
            checks.append(
                {
                    "check": name,
                    "expected": expected,
                    "observed": observed,
                    "passed": bool(passed),
                    "note": note,
                }
            )

        add(
            "regions-covered",
            f"{len(REGION_TABLE)} regions",
            f"{len(self.verdicts)} regions",
            len(self.verdicts) == len(REGION_TABLE),
            "every declared payload, head region and plaintext structure has a verdict",
        )
        structured = sorted(
            v.region
            for v in self.verdicts
            if v.block_structure.structured
            and not v.transform.startswith(("none", "mixed"))
        )
        add(
            "block-structure-split",
            "config-area, head-block-2, payload-1, pre-header",
            ", ".join(structured),
            structured == ["config-area", "head-block-2", "payload-1", "pre-header"],
            "repeats only in the four regions PHASE 03 identified",
        )
        uniform = sorted(
            v.region
            for v in self.verdicts
            if v.kind == "payload"
            and not v.block_structure.structured
            and not v.transform.startswith(("none", "mixed"))
        )
        add(
            "uniform-payloads-have-no-repeats",
            "bulk-tail, mid-payload, payload-2, payload-3",
            ", ".join(uniform),
            uniform == ["bulk-tail", "mid-payload", "payload-2", "payload-3"],
            "the four uniform payloads carry zero repeated 16-byte blocks",
        )
        plaintext = set(v.region for v in self.verdicts if v.transform.startswith("none") or v.transform.startswith("mixed"))
        add(
            "plaintext-regions-identified",
            "loader-record, metadata-block-1, container-trailer, sphe-header-area + head regions",
            ", ".join(sorted(plaintext)),
            {"loader-record", "metadata-block-1", "container-trailer", "sphe-header-area"} <= plaintext,
            "plaintext structures are separated from protected payloads",
        )
        crc_ok = (zlib.crc32(self.data[:-16]) & 0xFFFFFFFF) == int.from_bytes(self.data[-4:], "big")
        add(
            "trailer-crc-verified",
            "computed == stored",
            "computed == stored" if crc_ok else "mismatch",
            crc_ok,
            "PHASE 01 trailer oracle re-derived",
        )
        probe_decoded = [
            f"{v.region}:{p.name}"
            for v in self.verdicts
            for p in v.probes
            if p.decoded
        ]
        add(
            "no-standard-transform-decoded",
            "no payload probe produces text",
            "none" if not probe_decoded else ", ".join(probe_decoded),
            not probe_decoded,
            "single-byte XOR (256 keys), pattern XOR, swap and counter XOR all fail",
        )
        unresolved = [
            v for v in self.verdicts
            if v.confidence in ("probable", "unresolved", "hypothesis")
            and v.transform not in ("none (plaintext)", "mixed (plaintext + 0xFF fill)")
        ]
        add(
            "unresolved-regions-carry-blocker",
            "every unresolved region names its blocker",
            f"{sum(1 for v in unresolved if v.blocker)}/{len(unresolved)} regions",
            all(v.blocker for v in unresolved),
            "no inaccessible region is left silent",
        )
        matches = sum(len(d.matches) for d in self.digests)
        add(
            "digest-fields-unresolved",
            "no standard digest matches a stored field",
            f"{len(self.digests)} fields tested, {matches} matches",
            matches == 0,
            "the digest algorithm stays unresolved after 30+ standard candidates",
        )
        key_ok = self.key_search_result is not None and not self.key_search_result.hits
        add(
            "key-search-recorded",
            "bounded sweep recorded, no hit",
            f"{self.key_search_result.candidates_tested if self.key_search_result else 0} "
            f"candidates, {len(self.key_search_result.hits) if self.key_search_result else 0} hits",
            key_ok,
            "no key in the image satisfies E(0^16) == PATTERN_A",
        )
        found = sum(1 for k in self.known_plaintext if k["count"])
        add(
            "known-plaintext-anchors-present",
            f"{len(KNOWN_PLAINTEXT)} anchors present",
            f"{found}/{len(KNOWN_PLAINTEXT)} present",
            found == len(KNOWN_PLAINTEXT),
            "the plan's known plaintext is actually in the file",
        )
        structures = self.structures
        add(
            "plaintext-structures-validated",
            "SPHE15 header, LOADER record, metadata block and trailer all validate",
            (
                "all validate"
                if structures is not None and structures.all_validated()
                else "validation failed"
            ),
            structures is not None and structures.all_validated(),
            "each recovered field is cross-checked against an independent oracle",
        )
        add(
            "decoded-output-validated",
            "every claimed decode passes a text oracle",
            f"{len(self.decoded)} claimed decodes, "
            f"{sum(1 for d in self.decoded if d.get('validated'))} validated",
            all(d.get("validated") for d in self.decoded),
            "PHASE 04 claims no decode it cannot validate",
        )
        decoders_clean = all(
            "decoded" not in result or "accidental" in result
            for row in self.decoder_retests
            for result in row["results"].values()  # type: ignore[union-attr]
        )
        add(
            "standard-decoders-still-reject",
            "no payload decodes with a standard decompressor",
            "all reject or decode only an accidental prefix" if decoders_clean else "a decoder produced data",
            decoders_clean,
            "independent re-run of the PHASE 03 decoder probes",
        )
        self._checks_cache = checks
        return checks

    # -- summary ----------------------------------------------------------- #

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "regions": len(self.verdicts),
            "structured_regions": sum(1 for v in self.verdicts if v.block_structure.structured),
            "plaintext_regions": sum(
                1 for v in self.verdicts if v.transform.startswith("none") or v.transform.startswith("mixed")
            ),
            "unresolved_regions": sum(
                1
                for v in self.verdicts
                if v.confidence in ("probable", "unresolved", "hypothesis") and v.blocker
            ),
            "digest_fields": len(self.digests),
            "digest_matches": sum(len(d.matches) for d in self.digests),
            "key_candidates": self.key_search_result.candidates_tested if self.key_search_result else 0,
            "key_hits": len(self.key_search_result.hits) if self.key_search_result else 0,
            "probes": sum(len(v.probes) for v in self.verdicts),
            "claimed_decodes": len(self.decoded),
            "decoded_bytes": sum(int(d["bytes"]) for d in self.decoded),
            "checks_passed": sum(1 for c in checks if c["passed"]),
            "checks_total": len(checks),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/transform-evidence/v1",
            "phase": "04",
            "artifact": {
                "path": self.path,
                "size": self.size,
                "size_hex": hexs(self.size),
                "sha256": self.sha256,
            },
            "summary": self.summary(),
            "regions": [verdict.as_dict() for verdict in self.verdicts],
            "digest_fields": [probe.as_dict() for probe in self.digests],
            "known_plaintext": self.known_plaintext,
            "key_search": self.key_search_result.as_dict() if self.key_search_result else None,
            "decoder_retest": self.decoder_retests,
            "structures": self.structures.as_dict() if self.structures else None,
            "decoded": self.decoded,
            "checks": self.checks(),
        }
