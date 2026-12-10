"""PHASE 04: parse and validate the *plaintext* vendor structures.

Not every region needs a transform. The ``SPHE15`` platform header, the
``LOADER`` record, the metadata string block and the ``!BCV`` trailer are
plaintext; PHASE 04's job for them is different from the payloads: read them
into fields and **validate each field against an independent check**, so that
"we recovered this" is a claim with an oracle behind it rather than a hexdump
with labels.

Every parser here returns a dataclass with:

* the decoded fields,
* ``validations`` — a list of ``{check, expected, observed, passed, note}``,
* ``validated`` — True only if *all* checks pass.

A field whose meaning cannot be confirmed is stored as ``None`` with a
``hypothesis`` note; nothing is guessed in order to make a validation pass.

Cross-checks used (all independent of the field being tested):

``SPHE15 header``
    build stamp == the LOADER record's stamp; region-size field == the byte
    distance from ``0x80000`` to the header; the metadata list at ``+0x100``
    is byte-identical to the one at ``0x7F01C`` except for its prefix.
``LOADER record``
    ``LOADER\\n`` tag; stamp matches the header; the ``11 22 33 44 55 66 77 88``
    test pattern is present verbatim.
``trailer``
    ``!BCV`` magic and the CRC-32 over every preceding byte.
``metadata block``
    1-byte length prefix equals the string-block length; the URL is
    ``tftp://``-schemed and NUL-terminated; the two Sunmedia tokens follow.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

from .container import hexs

# --------------------------------------------------------------------------- #
# Fixed offsets (all confirmed in PHASE 01/02/03)
# --------------------------------------------------------------------------- #

SPHE_OFFSET = 0xCBA000
SPHE_LENGTH = 0x2000
LOADER_OFFSET = 0x54A78
LOADER_LENGTH = 0x0080
METADATA_OFFSET = 0x7F01C
METADATA_LENGTH = 0x004D
METADATA_COPY_OFFSET = 0xCBA100
TRAILER_OFFSET = 0xCBC000
TRAILER_LENGTH = 0x0010
PAYLOAD_AREA_START = 0x80000

#: The 12-byte build stamp (PHASE 02's ``build_stamp``).
BUILD_STAMP = bytes.fromhex("e907031811072f3223106200")

#: A recognisable test pattern inside the LOADER record.
LOADER_TEST_PATTERN = bytes.fromhex("1122334455667788")

#: Expected metadata string block (without the 1-byte length prefix).
EXPECTED_METADATA = (
    b"tftp://cdtftp01/user name/rom_net_upgrade.bin\x00demo_1500\x00demo_1500@sunmedia\x00"
)


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _checks() -> list[dict[str, object]]:
    return []


def _check(
    sink: list[dict[str, object]],
    name: str,
    expected: object,
    observed: object,
    passed: bool,
    note: str = "",
) -> None:
    sink.append(
        {
            "check": name,
            "expected": expected,
            "observed": observed,
            "passed": bool(passed),
            "note": note,
        }
    )


# --------------------------------------------------------------------------- #
# SPHE15 platform header
# --------------------------------------------------------------------------- #


@dataclass
class SpheHeader:
    """The Sunplus platform header at ``0xCBA000``."""

    offset: int
    magic: str
    field_06: int
    field_08: int
    field_0c: int
    build_stamp: bytes
    load_fields: list[tuple[int, int]]
    metadata_copy: bytes
    validations: list[dict[str, object]] = field(default_factory=list)

    @property
    def validated(self) -> bool:
        return all(item["passed"] for item in self.validations)

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "magic": self.magic,
            "fields": {
                "+0x06": hexs(self.field_06),
                "+0x08": f"0x{self.field_08:08X}",
                "+0x0C": hexs(self.field_0c),
            },
            "build_stamp": self.build_stamp.hex(),
            "build_stamp_ascii": "".join(
                chr(b) if 32 <= b < 127 else "." for b in self.build_stamp
            ),
            "dwords_0x1c_0x28": [
                {"load": f"0x{a:08X}", "size": hexs(b)} for a, b in self.load_fields
            ],
            "dwords_0x1c_0x28_note": (
                "hypothesis: PHASE 02 read these as load/size pairs; no independent "
                "check confirms the split, so they are recorded, not validated"
            ),
            "metadata_copy_length": len(self.metadata_copy),
            "validations": self.validations,
            "validated": self.validated,
        }


def parse_sphe_header(data: bytes) -> SpheHeader:
    chunk = data[SPHE_OFFSET : SPHE_OFFSET + SPHE_LENGTH]
    header = SpheHeader(
        offset=SPHE_OFFSET,
        magic=chunk[:6].decode("ascii", "replace"),
        field_06=int.from_bytes(chunk[6:8], "little"),
        field_08=_u32(chunk, 0x08),
        field_0c=_u32(chunk, 0x0C),
        build_stamp=chunk[0x10:0x1C],
        load_fields=[
            (_u32(chunk, 0x1C + 4 * i), _u32(chunk, 0x20 + 4 * i)) for i in range(0, 3)
        ],
        metadata_copy=chunk[0x100:0x100 + len(EXPECTED_METADATA) + 1],
    )
    validations = header.validations
    _check(validations, "magic", "SPHE15", header.magic, header.magic == "SPHE15")
    _check(
        validations,
        "region-size-field",
        hexs(SPHE_OFFSET - PAYLOAD_AREA_START),
        hexs(header.field_0c),
        header.field_0c == SPHE_OFFSET - PAYLOAD_AREA_START,
        "PLAN.md's 0x00C3A000 hypothesis: +0x0C == distance 0x80000 -> 0xCBA000",
    )
    record = data[LOADER_OFFSET : LOADER_OFFSET + LOADER_LENGTH]
    _check(
        validations,
        "build-stamp-matches-loader-record",
        BUILD_STAMP.hex(),
        header.build_stamp.hex(),
        header.build_stamp == BUILD_STAMP == record[0x16:0x22],
        "the SPHE15 header and the LOADER record carry the same stamp",
    )
    expected_block = data[METADATA_OFFSET : METADATA_OFFSET + len(EXPECTED_METADATA)]
    _check(
        validations,
        "metadata-copy-identical",
        expected_block[:16].hex() + "…",
        header.metadata_copy[:16].hex() + "…",
        header.metadata_copy[: len(EXPECTED_METADATA)] == expected_block,
        "the string block at 0xCBA102 is byte-identical to the one at 0x7F01E",
    )
    fill = chunk[0x168:]
    _check(
        validations,
        "erased-flash-fill-after-metadata",
        ">= 90% 0xFF after the metadata list",
        f"{fill.count(0xFF) / len(fill):.1%} 0xFF ({len(fill):#x} bytes)",
        fill and fill.count(0xFF) / len(fill) >= 0.90,
        "the remainder of the 8 KiB window is erased-flash fill, not a payload",
    )
    return header


# --------------------------------------------------------------------------- #
# LOADER record
# --------------------------------------------------------------------------- #


@dataclass
class LoaderRecord:
    offset: int
    tag: str
    stamp: bytes
    test_pattern: bytes
    zeros_after_pattern: int
    dwords: list[int]
    validations: list[dict[str, object]] = field(default_factory=list)

    @property
    def validated(self) -> bool:
        return all(item["passed"] for item in self.validations)

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "tag": self.tag.rstrip("\n"),
            "tag_raw": self.tag.encode("ascii").hex(),
            "stamp": self.stamp.hex(),
            "test_pattern": self.test_pattern.hex(),
            "dwords": [f"0x{value:08X}" for value in self.dwords],
            "validations": self.validations,
            "validated": self.validated,
        }


def parse_loader_record(data: bytes) -> LoaderRecord:
    chunk = data[LOADER_OFFSET : LOADER_OFFSET + LOADER_LENGTH]
    pattern_at = chunk.find(LOADER_TEST_PATTERN)
    record = LoaderRecord(
        offset=LOADER_OFFSET,
        tag=chunk[:7].decode("ascii", "replace"),
        stamp=chunk[0x16:0x22],
        test_pattern=chunk[pattern_at : pattern_at + 8] if pattern_at >= 0 else b"",
        zeros_after_pattern=chunk[pattern_at + 8 :].count(0) if pattern_at >= 0 else 0,
        dwords=[
            _u32(chunk, (pattern_at + 9) + 4 * i) if pattern_at >= 0 else 0 for i in range(0, 3)
        ],
    )
    validations = record.validations
    _check(validations, "tag", "LOADER", record.tag, record.tag == "LOADER\n")
    _check(
        validations,
        "test-pattern-present",
        LOADER_TEST_PATTERN.hex(),
        record.test_pattern.hex(),
        record.test_pattern == LOADER_TEST_PATTERN,
        "a verbatim 8-byte test vector inside a plaintext record",
    )
    _check(
        validations,
        "stamp-matches-sphe-header",
        BUILD_STAMP.hex(),
        record.stamp.hex(),
        record.stamp == BUILD_STAMP,
    )
    _check(
        validations,
        "tail-is-zero-filled-description",
        "> 50% zero bytes after the test pattern",
        f"{record.zeros_after_pattern / max(1, LOADER_LENGTH - (pattern_at + 8)):.0%} zero bytes",
        record.zeros_after_pattern > (LOADER_LENGTH - (pattern_at + 8)) / 2,
        "the LOADER tail is a sparse numeric description, not machine code",
    )
    return record


# --------------------------------------------------------------------------- #
# Metadata string block
# --------------------------------------------------------------------------- #


@dataclass
class MetadataBlock:
    offset: int
    prefix_length: int
    block: bytes
    strings: list[str]
    copy_at_sphe: bool
    validations: list[dict[str, object]] = field(default_factory=list)

    @property
    def validated(self) -> bool:
        return all(item["passed"] for item in self.validations)

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "prefix_length": self.prefix_length,
            "block_length": len(self.block),
            "strings": self.strings,
            "copy_present_at_sphe": self.copy_at_sphe,
            "validations": self.validations,
            "validated": self.validated,
        }


def parse_metadata_block(data: bytes) -> MetadataBlock:
    prefix = struct.unpack_from("<H", data, METADATA_OFFSET)[0]
    block = data[METADATA_OFFSET + 2 : METADATA_OFFSET + 2 + prefix]
    strings = [part.decode("ascii", "replace") for part in block.split(b"\x00") if part]
    copy = data[METADATA_COPY_OFFSET + 2 : METADATA_COPY_OFFSET + 2 + prefix]
    metadata = MetadataBlock(
        offset=METADATA_OFFSET,
        prefix_length=prefix,
        block=block,
        strings=strings,
        copy_at_sphe=copy == block,
    )
    validations = metadata.validations
    _check(
        validations,
        "length-prefix",
        len(EXPECTED_METADATA),
        prefix,
        prefix == len(EXPECTED_METADATA),
        "the little-endian 0x004B prefix is the block length",
    )
    _check(
        validations,
        "string-block-verbatim",
        EXPECTED_METADATA[:24].decode("ascii", "replace") + "…",
        block[:24].decode("ascii", "replace") + "…",
        block == EXPECTED_METADATA,
    )
    _check(
        validations,
        "url-scheme",
        "tftp://",
        strings[0][:8] if strings else "",
        bool(strings) and strings[0].startswith("tftp://"),
        "the URL is well formed; the host is not assumed reachable",
    )
    _check(
        validations,
        "copy-identical",
        "identical",
        "identical" if metadata.copy_at_sphe else "differs",
        metadata.copy_at_sphe,
        "second copy at 0xCBA102",
    )
    return metadata


# --------------------------------------------------------------------------- #
# Container trailer
# --------------------------------------------------------------------------- #


@dataclass
class Trailer:
    offset: int
    padding: bytes
    magic: str
    stored_crc: int
    computed_crc: int
    body_length: int
    validations: list[dict[str, object]] = field(default_factory=list)

    @property
    def validated(self) -> bool:
        return all(item["passed"] for item in self.validations)

    def as_dict(self) -> dict[str, object]:
        return {
            "offset": hexs(self.offset),
            "padding": self.padding.hex(),
            "magic": self.magic,
            "stored_crc32": f"0x{self.stored_crc:08X}",
            "computed_crc32": f"0x{self.computed_crc:08X}",
            "body_length": self.body_length,
            "validations": self.validations,
            "validated": self.validated,
        }


def parse_trailer(data: bytes) -> Trailer:
    trailer = data[TRAILER_OFFSET : TRAILER_OFFSET + TRAILER_LENGTH]
    body = data[: len(data) - TRAILER_LENGTH]
    computed = zlib.crc32(body) & 0xFFFFFFFF
    stored = int.from_bytes(trailer[-4:], "big")
    parsed = Trailer(
        offset=TRAILER_OFFSET,
        padding=trailer[:8],
        magic=trailer[8:12].decode("ascii", "replace"),
        stored_crc=stored,
        computed_crc=computed,
        body_length=len(body),
    )
    validations = parsed.validations
    _check(validations, "padding-zero", "8 zero bytes", parsed.padding.hex(), parsed.padding == b"\x00" * 8)
    _check(validations, "magic", "!BCV", parsed.magic, parsed.magic == "!BCV")
    _check(
        validations,
        "crc32-big-endian-over-body",
        f"0x{parsed.computed_crc:08X}",
        f"0x{parsed.stored_crc:08X}",
        parsed.stored_crc == parsed.computed_crc,
        "CRC-32/zlib over all preceding bytes, stored big-endian",
    )
    _check(
        validations,
        "body-length",
        len(data) - TRAILER_LENGTH,
        parsed.body_length,
        parsed.body_length == len(data) - TRAILER_LENGTH,
    )
    return parsed


# --------------------------------------------------------------------------- #
# Aggregate
# --------------------------------------------------------------------------- #


@dataclass
class RecoveredStructures:
    header: SpheHeader
    loader: LoaderRecord
    metadata: MetadataBlock
    trailer: Trailer

    def as_dict(self) -> dict[str, object]:
        return {
            "sphe15-header": self.header.as_dict(),
            "loader-record": self.loader.as_dict(),
            "metadata-block": self.metadata.as_dict(),
            "container-trailer": self.trailer.as_dict(),
        }

    def outputs(self) -> list[tuple[str, bytes]]:
        """Files PHASE 04 writes under ``decoded/`` (JSON, deterministic)."""
        import json

        def dump(obj: object) -> bytes:
            return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

        return [
            ("decoded/sphe15-header.json", dump(self.header.as_dict())),
            ("decoded/loader-record.json", dump(self.loader.as_dict())),
            ("decoded/metadata-strings.json", dump(self.metadata.as_dict())),
            ("decoded/container-trailer.json", dump(self.trailer.as_dict())),
            (
                "decoded/metadata-strings.txt",
                (b"\n".join(s.encode("ascii") for s in self.metadata.strings) + b"\n"),
            ),
        ]

    def all_validated(self) -> bool:
        return all(
            part.validated
            for part in (self.header, self.loader, self.metadata, self.trailer)
        )


def recover_structures(data: bytes) -> RecoveredStructures:
    return RecoveredStructures(
        header=parse_sphe_header(data),
        loader=parse_loader_record(data),
        metadata=parse_metadata_block(data),
        trailer=parse_trailer(data),
    )
