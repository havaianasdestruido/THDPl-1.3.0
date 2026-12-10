"""PHASE 04 tests: container CRCs, transform probes, reference diff and blockers.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

Layering mirrors PHASE 01–03:

* **pure unit tests** over synthetic buffers: CRC-32/MPEG-2 known-answer and
  slice-by-4 vs bitwise cross-checks, a fully sealed miniature SPHE15 container
  (positive controls plus single-byte/endianness negative controls that prove
  span disjointness), the strict LZMA-Alone two-part oracle, string-block
  parsing, 8-byte half-block recombination, known-keystream PRNG positive and
  negative controls, and lag-XOR/subtract feedback controls;
* **artifact tests** re-derived from ``bin/TroyHDPlatinum_v1_3_0.bin``: all four
  container CRC contracts and their dependency ordering, descriptor coverage,
  the 16-region / 9-protected classification, the 72 shared 16-byte blocks,
  the 61-block ``pre-header`` zero-tail anchor, the keyless negatives and the
  explicitly unresolved per-entry digests;
* **product & CLI tests**: committed ``reports/transform-pipeline.{json,md}``,
  ``decoded/manifest.{json,csv}`` and ``decoded/verified/*.bin`` regenerate
  deterministically; no protected Troy payload is emitted; reference ``diff``
  works end-to-end on a synthetic sealed ``.zip`` (no third-party firmware
  bytes are committed); and missing/mismatched inputs stop with exit code 2.
"""

from __future__ import annotations

import csv
import hashlib
import inspect
import json
import lzma
import random
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import transform as T  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
DECODER = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "sphe": 0xCBA000,
    "loader": 0x54A78,
    "trailer": 0xCBC000,
    "sphe_region_crc": 0x29644D21,
    "sphe_region_len": 0x00C3A000,
    "sphe_table_crc": 0xDB1E7B0A,
    "loader_crc": 0x358E66DF,
    "loader_len": 0x0002E678,
    "bcv_crc": 0x53EF35DD,
    "regions": 16,
    "protected": 9,
    "payloads": 7,
    "nonzero_digests": 5,
    "shared_blocks": 72,
    "shared_non_a": 71,
    "pattern_a_total": 1064,
    "pre_header_a_blocks": 61,
    "verified_slices": 4,
    "keystream_cases": 144,
    "checks": 16,
    "blockers": 13,
}

_ANALYSIS: T.TransformAnalysis | None = None


def _analysis() -> T.TransformAnalysis:
    """One shared full-image analysis (a few seconds) for all artifact tests."""
    global _ANALYSIS
    if _ANALYSIS is None:
        data = ARTIFACT.read_bytes()
        _ANALYSIS = T.TransformAnalysis(
            data=data, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _ANALYSIS


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()
        cls.data = cls.analysis.data


# --------------------------------------------------------------------------- #
# Synthetic sealed SPHE15 container (positive & negative controls)
# --------------------------------------------------------------------------- #

UPGRADE_STRINGS = (
    b"tftp://example.invalid/rom_net_upgrade.bin\x00"
    b"demo_1500\x00"
    b"demo_1500@sunmedia\x00"
)
SYNTH_PLAINTEXT = (
    b"\x24\x08\x00\xb5" + b"synthetic-sdk-module " * 400 + bytes(range(256)) * 8
)


def _lzma_alone_exact(plain: bytes) -> bytes:
    """Stock-like LZMA-Alone: 0x5d, 8 MiB dict, exact u64le unpacked size, EOS."""
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x800000, "lc": 3, "lp": 0, "pb": 2}]
    raw = lzma.compress(plain, format=lzma.FORMAT_ALONE, filters=filters)
    assert raw[0] == 0x5D
    return raw[:5] + len(plain).to_bytes(8, "little") + raw[13:]


def _descriptor(
    *, magic: int, next_rec: int, data_off: int, data_len: int, lma: int, unpacked: int
) -> bytes:
    return struct.pack("<8I", magic, 1, 0x40000000, next_rec, data_off, data_len, lma, unpacked)


def build_mini_image(
    *,
    payload_b: bytes | None = None,
    unpacked_b: int | None = None,
    sphe_be: bool = False,
    table_be: bool = False,
    loader_be: bool = False,
    bcv_le: bool = False,
    with_copy1: bool = True,
) -> bytes:
    """Seal a small two-record SPHE15 image with all four container CRCs.

    Geometry (all 1 KiB aligned):
      rec2   @ 0x2000 (gap 0x400) -> raw module @ 0x2400 (0x100 B) + 0xFF pad
      LOADER @ 0x3000 (0x80 B): authenticates [0x2000, 0x3000)
      copy1  @ 0x7000: u16le + three upgrade strings
      rec3   @ 0x8000 (gap 0x1000) -> module B @ 0x9000 + 0xFF pad
      SPHE15 @ 0xF000: authenticates [0x8000, 0xF000) and SPHE15[0:0xFC)
      !BCV   @ 0x11000: authenticates [0, 0x11000)
    """
    img = bytearray(b"\xFF" * 0x11010)
    raw_a = b"\x00\x24\x08\xb5" + b"A" * 0xFC  # 0x100 B raw module
    if payload_b is None:
        payload_b = _lzma_alone_exact(SYNTH_PLAINTEXT)
    if unpacked_b is None:
        unpacked_b = len(SYNTH_PLAINTEXT)

    img[0x2000:0x2020] = _descriptor(
        magic=0x11111111, next_rec=0x8000, data_off=0x2400, data_len=len(raw_a),
        lma=0x8FF00000, unpacked=len(raw_a),
    )
    img[0x2020:0x2400] = b"\x00" * 0x3E0
    img[0x2400:0x2400 + len(raw_a)] = raw_a

    # LOADER\n + flag/version bytes + unaligned CRC @ +0x0E + unaligned len @ +0x12.
    img[0x3000:0x3080] = b"\x00" * 0x80
    img[0x3000:0x3007] = b"LOADER\n"
    img[0x3007:0x300E] = bytes.fromhex("01000001000200")
    ldr_span = bytes(img[0x2000:0x3000])
    ldr_crc = T.crc32_mpeg2(ldr_span)
    img[0x3000 + 0x0E:0x3000 + 0x12] = ldr_crc.to_bytes(4, "big" if loader_be else "little")
    img[0x3000 + 0x12:0x3000 + 0x16] = (0x3000 - 0x2000).to_bytes(4, "big" if loader_be else "little")

    if with_copy1:
        img[0x7000:0x7002] = len(UPGRADE_STRINGS).to_bytes(2, "little")
        img[0x7002:0x7002 + len(UPGRADE_STRINGS)] = UPGRADE_STRINGS

    img[0x8000:0x8020] = _descriptor(
        magic=0x22222222, next_rec=0, data_off=0x9000, data_len=len(payload_b),
        lma=0x80010000, unpacked=unpacked_b,
    )
    # 12-byte zero sub-entry terminator then 0xFF fill up to data_offset.
    img[0x8020:0x802C] = b"\x00" * 12
    img[0x9000:0x9000 + len(payload_b)] = payload_b
    assert 0x9000 + len(payload_b) <= 0xF000 - 16

    sphe = 0xF000
    img[sphe:sphe + 0x200] = b"\x00" * 0x200
    img[sphe:sphe + 6] = b"SPHE15"
    img[sphe + 6:sphe + 8] = b"\x80\x00"
    reg_crc = T.crc32_mpeg2(bytes(img[0x8000:sphe]))
    img[sphe + 8:sphe + 12] = reg_crc.to_bytes(4, "big" if sphe_be else "little")
    img[sphe + 12:sphe + 16] = (sphe - 0x8000).to_bytes(4, "little")
    tbl_crc = T.crc32_mpeg2(bytes(img[sphe:sphe + 0xFC]))
    img[sphe + 0xFC:sphe + 0x100] = tbl_crc.to_bytes(4, "big" if table_be else "little")
    img[sphe + 0x100:sphe + 0x102] = len(UPGRADE_STRINGS).to_bytes(2, "little")
    img[sphe + 0x102:sphe + 0x102 + len(UPGRADE_STRINGS)] = UPGRADE_STRINGS

    trailer = 0x11000
    img[trailer:trailer + 16] = b"\x00" * 8 + b"!BCV" + b"\x00" * 4
    whole = zlib.crc32(bytes(img[:trailer])) & 0xFFFFFFFF
    img[trailer + 12:trailer + 16] = whole.to_bytes(4, "little" if bcv_le else "big")
    return bytes(img)


# --------------------------------------------------------------------------- #
# Pure unit tests: CRC-32/MPEG-2
# --------------------------------------------------------------------------- #


class Crc32Mpeg2Tests(unittest.TestCase):
    def test_standard_check_vector(self) -> None:
        self.assertEqual(T.crc32_mpeg2(b"123456789"), 0x0376E6E7)
        self.assertEqual(T.crc32_mpeg2_bitwise(b"123456789"), 0x0376E6E7)

    def test_empty_input_preserves_init_and_applies_xorout(self) -> None:
        self.assertEqual(T.crc32_mpeg2(b""), 0xFFFFFFFF)
        self.assertEqual(T.crc32_mpeg2(b"", init=0, xorout=0xFFFFFFFF), 0xFFFFFFFF)
        self.assertNotEqual(T.crc32_mpeg2(b"123456789"), zlib.crc32(b"123456789"))

    def test_slice_by_four_matches_bitwise_all_tail_lengths(self) -> None:
        rng = random.Random(0x04C11DB7)
        buf = bytes(rng.getrandbits(8) for _ in range(521))
        for length in list(range(20)) + [31, 32, 33, 63, 64, 65, 255, 256, 257, 520, 521]:
            for init, xorout in ((0xFFFFFFFF, 0), (0, 0), (0x12345678, 0x9ABCDEF0)):
                chunk = buf[:length]
                self.assertEqual(
                    T.crc32_mpeg2(chunk, init=init, xorout=xorout),
                    T.crc32_mpeg2_bitwise(chunk, init=init, xorout=xorout),
                    (length, hex(init), hex(xorout)),
                )

    def test_chaining_equals_single_pass(self) -> None:
        rng = random.Random(0x04)
        a = bytes(rng.getrandbits(8) for _ in range(37))
        b = bytes(rng.getrandbits(8) for _ in range(19))
        mid = T.crc32_mpeg2(a)
        self.assertEqual(T.crc32_mpeg2(b, init=mid), T.crc32_mpeg2(a + b))

    def test_single_bit_flip_changes_digest(self) -> None:
        msg = bytearray(b"container integrity must detect a single flipped bit")
        msg[11] ^= 0x01
        self.assertNotEqual(T.crc32_mpeg2(bytes(msg)), T.crc32_mpeg2(bytes(msg[:11] + b"\x00" + msg[12:])))


# --------------------------------------------------------------------------- #
# Pure unit tests: sealed mini container, span disjointness & endianness
# --------------------------------------------------------------------------- #


class SyntheticContainerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.image = build_mini_image()

    def test_all_four_container_crcs_verify_on_sealed_image(self) -> None:
        integ = T.analyze_container_integrity(self.image)
        self.assertEqual(integ.sphe_offset, 0xF000)
        self.assertEqual(integ.loader_offset, 0x3000)
        self.assertEqual(integ.trailer_offset, 0x11000)
        self.assertEqual(integ.verified_count, 4)
        self.assertTrue(integ.strings_identical)
        self.assertEqual(integ.sphe_strings.strings if integ.sphe_strings else [], [
            "tftp://example.invalid/rom_net_upgrade.bin", "demo_1500", "demo_1500@sunmedia",
        ])
        reg = integ.get("sphe15-region-crc")
        ldr = integ.get("loader-record-crc")
        assert reg is not None and ldr is not None
        self.assertEqual((reg.span_start, reg.span_end), (0x8000, 0xF000))
        self.assertEqual((ldr.span_start, ldr.span_end), (0x2000, 0x3000))
        self.assertLessEqual(ldr.span_end, reg.span_start)

    def test_loader_mutation_breaks_loader_and_bcv_but_not_sphe(self) -> None:
        bad = bytearray(self.image)
        bad[0x2405] ^= 0x40  # inside [0x2000, 0x3000), below 0x8000
        integ = T.analyze_container_integrity(bytes(bad))
        self.assertFalse(integ.verified("loader-record-crc"))
        self.assertFalse(integ.verified("bcv-trailer-crc"))
        self.assertTrue(integ.verified("sphe15-region-crc"))
        self.assertTrue(integ.verified("sphe15-table-crc"))

    def test_sphe_region_mutation_breaks_region_and_bcv_but_not_table_or_loader(self) -> None:
        bad = bytearray(self.image)
        bad[0x9005] ^= 0x80  # inside [0x8000, 0xF000), outside SPHE15[0:0xFC)
        integ = T.analyze_container_integrity(bytes(bad))
        self.assertTrue(integ.verified("loader-record-crc"))
        self.assertFalse(integ.verified("sphe15-region-crc"))
        self.assertTrue(integ.verified("sphe15-table-crc"))
        self.assertFalse(integ.verified("bcv-trailer-crc"))

    def test_region_crc_mutation_breaks_table_and_bcv_too(self) -> None:
        bad = bytearray(self.image)
        bad[0xF008] ^= 0x01  # SPHE15+0x08 is inside SPHE15[0:0xFC)
        integ = T.analyze_container_integrity(bytes(bad))
        self.assertFalse(integ.verified("sphe15-region-crc"))
        self.assertFalse(integ.verified("sphe15-table-crc"))
        self.assertFalse(integ.verified("bcv-trailer-crc"))

    def test_wrong_endianness_storage_is_rejected_on_every_contract(self) -> None:
        for kwargs, name in (
            ({"sphe_be": True}, "sphe15-region-crc"),
            ({"table_be": True}, "sphe15-table-crc"),
            ({"loader_be": True}, "loader-record-crc"),
            ({"bcv_le": True}, "bcv-trailer-crc"),
        ):
            integ = T.analyze_container_integrity(build_mini_image(**kwargs))
            self.assertFalse(integ.verified(name), (kwargs, name))

    def test_wrong_length_anchor_fails_even_when_crc_matches(self) -> None:
        # Seal a real CRC over [0x7000, SPHE) with matching length 0x8000:
        # arithmetic CRC matches, but the start is NOT the last descriptor
        # record (0x8000) nor 64 KiB aligned, so the anchor check must fail.
        bad = bytearray(self.image)
        bad[0xF00C:0xF010] = (0xF000 - 0x7000).to_bytes(4, "little")
        bad[0xF008:0xF00C] = T.crc32_mpeg2(bytes(bad[0x7000:0xF000])).to_bytes(4, "little")
        integ = T.analyze_container_integrity(bytes(bad))
        reg = integ.get("sphe15-region-crc")
        assert reg is not None
        self.assertEqual(reg.computed, reg.stored)
        self.assertEqual(reg.span_start, 0x7000)
        self.assertFalse(reg.length_matches_span)
        self.assertFalse(reg.verified)


# --------------------------------------------------------------------------- #
# Pure unit tests: string block & strict LZMA-Alone oracle
# --------------------------------------------------------------------------- #


class StringBlockTests(unittest.TestCase):
    def test_valid_three_string_block(self) -> None:
        buf = b"\xFF\xFF" + len(UPGRADE_STRINGS).to_bytes(2, "little") + UPGRADE_STRINGS + b"\xFF"
        parsed = T.parse_string_block(buf, 2)
        self.assertTrue(parsed.valid)
        self.assertEqual(parsed.declared_length, len(UPGRADE_STRINGS))
        self.assertEqual(len(parsed.strings), 3)
        self.assertEqual(parsed.end - parsed.start, len(UPGRADE_STRINGS))

    def test_declared_length_mismatch_is_rejected(self) -> None:
        buf = (len(UPGRADE_STRINGS) + 1).to_bytes(2, "little") + UPGRADE_STRINGS + b"\x00"
        self.assertFalse(T.parse_string_block(buf, 0).valid)

    def test_missing_trailing_nul_or_control_byte_is_rejected(self) -> None:
        no_nul = b"\x04\x00abcX"
        ctrl = b"\x05\x00ab\x01c\x00"
        self.assertFalse(T.parse_string_block(no_nul, 0).valid)
        self.assertFalse(T.parse_string_block(ctrl, 0).valid)
        self.assertFalse(T.parse_string_block(b"\x00\x00", 0).valid)


class LzmaOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plain = SYNTH_PLAINTEXT
        self.packed = _lzma_alone_exact(self.plain)

    def test_exact_size_stream_passes_and_hashes_output(self) -> None:
        att = T.try_lzma_alone("unit", 0x1000, self.packed, len(self.plain), keep_output=True)
        self.assertTrue(att.accepted, att.reason)
        self.assertEqual(att.output_size, len(self.plain))
        self.assertEqual(att.consumed, len(self.packed))
        self.assertEqual(att.trailing_bytes, 0)
        self.assertEqual(att.output_sha256, hashlib.sha256(self.plain).hexdigest())
        self.assertEqual(att._output, self.plain)

    def test_unknown_size_header_with_eos_passes_against_declared_size(self) -> None:
        unknown = self.packed[:5] + b"\xFF" * 8 + self.packed[13:]
        att = T.try_lzma_alone("unit", 0, unknown, len(self.plain))
        self.assertTrue(att.accepted, att.reason)
        self.assertIsNone(att._output)  # output not retained unless requested

    def test_wrong_declared_size_is_rejected_even_with_valid_eos(self) -> None:
        # Header itself disagrees with descriptor.
        att = T.try_lzma_alone("unit", 0, self.packed, len(self.plain) + 1)
        self.assertFalse(att.accepted)
        # Unknown-size header decodes fully, then EOS length oracle rejects.
        unknown = self.packed[:5] + b"\xFF" * 8 + self.packed[13:]
        att2 = T.try_lzma_alone("unit", 0, unknown, len(self.plain) - 1)
        self.assertFalse(att2.accepted)
        self.assertIn("EOS reached", att2.reason)

    def test_truncated_stream_has_no_eos(self) -> None:
        att = T.try_lzma_alone("unit", 0, self.packed[:-2], len(self.plain), max_output=len(self.plain) + 16)
        self.assertFalse(att.accepted)

    def test_invalid_props_and_dictionary_are_rejected_before_decode(self) -> None:
        bad_props = bytes([225]) + self.packed[1:]
        bad_dict = b"\x5d\x01\x00\x00\x00" + self.packed[5:]
        self.assertFalse(T.try_lzma_alone("p", 0, bad_props, 10).accepted)
        self.assertFalse(T.try_lzma_alone("d", 0, bad_dict, 10).accepted)
        self.assertFalse(T.try_lzma_alone("short", 0, b"\x5d\x00", 10).accepted)

    def test_output_cap_prevents_overrun(self) -> None:
        unknown = self.packed[:5] + b"\xFF" * 8 + self.packed[13:]
        att = T.try_lzma_alone("cap", 0, unknown, None, max_output=64)
        self.assertFalse(att.accepted)

    def test_trailing_fill_inside_declared_span_is_counted(self) -> None:
        padded = self.packed + b"\xFF" * 8
        att = T.try_lzma_alone("pad", 0, padded, len(self.plain))
        self.assertTrue(att.accepted, att.reason)
        self.assertEqual(att.trailing_bytes, 8)
        self.assertEqual(att.consumed, len(self.packed))


# --------------------------------------------------------------------------- #
# Pure unit tests: block width, known keystream & feedback probes
# --------------------------------------------------------------------------- #


class BlockWidthTests(unittest.TestCase):
    def test_true_16b_blocks_have_no_half_recombination(self) -> None:
        b1 = bytes(range(16))
        b2 = bytes(range(16, 32))
        res = T.half_block_partners(b1 + b2 + b1 * 3)
        self.assertEqual(res["left_halves_multi_partner"], 0)
        self.assertEqual(res["right_halves_multi_partner"], 0)

    def test_8b_half_recombination_is_detected_on_either_side(self) -> None:
        l = b"L" * 8
        r1, r2 = b"R1" * 4, b"R2" * 4
        left_multi = T.half_block_partners(l + r1 + l + r2)
        self.assertEqual(left_multi["left_halves_multi_partner"], 1)
        right_multi = T.half_block_partners(r1 + l + r2 + l)
        self.assertEqual(right_multi["right_halves_multi_partner"], 1)


class KnownKeystreamTests(unittest.TestCase):
    def test_direct_header_at_offset_zero_and_plus_eight(self) -> None:
        hdr = b"\x5d" + (0x800000).to_bytes(4, "little") + (0x2000).to_bytes(8, "little")
        direct = T.probe_known_lzma_keystream(hdr + b"\xAA" * 16, 0x2000)
        self.assertTrue(any(h["model"] == "direct-lzma" and h["shift"] == 0 for h in direct["hits"]))
        shifted = T.probe_known_lzma_keystream(b"\x11" * 8 + hdr + b"\xBB" * 16, 0x2000)
        self.assertTrue(any(h["model"] == "direct-lzma" and h["shift"] == 8 for h in shifted["hits"]))

    def test_byte_affine_keystream_is_solved_and_verified(self) -> None:
        # a = 5 (odd -> invertible mod 256), c = 0x37.
        ks = [0x19]
        for _ in range(12):
            ks.append((5 * ks[-1] + 0x37) & 0xFF)
        hdr = b"\x5d" + (0x800000).to_bytes(4, "little") + (0x1234).to_bytes(8, "little")
        wrapped = bytes(h ^ k for h, k in zip(hdr, ks)) + b"\x00" * 16
        res = T.probe_known_lzma_keystream(wrapped, 0x1234)
        self.assertTrue(
            any(h["model"] == "byte-affine-lcg" and h["a"] == 5 and h["c"] == 0x37 for h in res["hits"]),
            res,
        )

    def test_known_u32_lcg_keystream_is_detected(self) -> None:
        a, c, mod = 1664525, 1013904223, 1 << 32
        state = 0xCAFEBABE
        words = []
        for _ in range(3):
            state = (a * state + c) % mod
            words.append(state)
        ks = b"".join(w.to_bytes(4, "little") for w in words)[:13]
        hdr = b"\x5d" + (0x800000).to_bytes(4, "little") + (0x4000).to_bytes(8, "little")
        wrapped = bytes(h ^ k for h, k in zip(hdr, ks)) + b"\x00" * 16
        res = T.probe_known_lzma_keystream(wrapped, 0x4000)
        self.assertTrue(any("lcg" in h["model"] for h in res["hits"]), res)

    def test_random_noise_has_zero_hits_and_dynamic_counts(self) -> None:
        rng = random.Random(0xDEC0DE)
        noise = bytes(rng.getrandbits(8) for _ in range(4096))
        res = T.probe_known_lzma_keystream(noise, 0x5000)
        self.assertEqual(res["tested"], 36)
        self.assertEqual(res["model_evaluations"], 36 * 18)
        self.assertEqual(res["hits"], [])
        self.assertEqual(T.probe_known_lzma_keystream(b"\x00" * 8, 16)["tested"], 0)


class FeedbackProbeTests(unittest.TestCase):
    def _defs(self, length: int) -> list[object]:
        from types import SimpleNamespace

        return [
            SimpleNamespace(name=name, offset=0, end=length, unpacked=0x2000)
            for name in T.COMPRESSED_RATIO
        ]

    def test_periodic_data_collapses_under_lag_xor_and_is_flagged(self) -> None:
        chunk = bytes([0x11, 0x22, 0x33, 0x44]) * (T.FEEDBACK_SAMPLE // 4)
        rows = T.probe_feedback(chunk, self._defs(len(chunk)))  # type: ignore[arg-type]
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertTrue(row["feedback_anomalies"], row["segment"])

    def test_random_data_keeps_high_lag_entropy(self) -> None:
        rng = random.Random(0xFB04)
        chunk = bytes(rng.getrandbits(8) for _ in range(T.FEEDBACK_SAMPLE))
        rows = T.probe_feedback(chunk, self._defs(len(chunk)))  # type: ignore[arg-type]
        for row in rows:
            self.assertEqual(row["feedback_anomalies"], [], row["segment"])


# --------------------------------------------------------------------------- #
# Artifact: container integrity & ordering
# --------------------------------------------------------------------------- #


class ContainerIntegrityArtifactTests(_ArtifactBacked):
    def test_sphe15_region_crc_and_confirmed_length(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        reg = integ.get("sphe15-region-crc")
        assert reg is not None
        self.assertTrue(reg.verified)
        self.assertEqual(reg.stored, EXPECTED["sphe_region_crc"])
        self.assertEqual(reg.computed, EXPECTED["sphe_region_crc"])
        self.assertEqual((reg.span_start, reg.span_end), (0x80000, EXPECTED["sphe"]))
        self.assertEqual(reg.length_value, EXPECTED["sphe_region_len"])
        self.assertEqual(reg.stored_offset, EXPECTED["sphe"] + 0x08)
        self.assertTrue(reg.length_matches_span)
        self.assertEqual(reg.confidence, "confirmed")
        self.assertEqual(
            T.crc32_mpeg2(self.data[0x80000:EXPECTED["sphe"]]), EXPECTED["sphe_region_crc"]
        )

    def test_sphe15_table_crc_covers_fixed_table_and_region_fields(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        tbl = integ.get("sphe15-table-crc")
        assert tbl is not None
        self.assertTrue(tbl.verified)
        self.assertEqual(tbl.stored, EXPECTED["sphe_table_crc"])
        self.assertEqual(tbl.stored_offset, EXPECTED["sphe"] + 0xFC)
        self.assertEqual((tbl.span_start, tbl.span_end), (EXPECTED["sphe"], EXPECTED["sphe"] + 0xFC))
        # Independent bitwise cross-check on the 252-byte table.
        self.assertEqual(
            T.crc32_mpeg2_bitwise(self.data[EXPECTED["sphe"]:EXPECTED["sphe"] + 0xFC]),
            EXPECTED["sphe_table_crc"],
        )
        self.assertNotEqual(tbl.alternatives["zlib_crc32_le"], f"0x{tbl.stored:08X}")

    def test_loader_unaligned_crc_and_length_anchor_to_record_two(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        ldr = integ.get("loader-record-crc")
        assert ldr is not None
        self.assertTrue(ldr.verified)
        self.assertEqual(ldr.stored, EXPECTED["loader_crc"])
        self.assertEqual(ldr.stored_offset, EXPECTED["loader"] + 0x0E)
        self.assertEqual(ldr.stored_offset % 4, 2)  # genuinely unaligned
        self.assertEqual(ldr.length_offset, EXPECTED["loader"] + 0x12)
        self.assertEqual(ldr.length_value, EXPECTED["loader_len"])
        self.assertEqual((ldr.span_start, ldr.span_end), (0x26400, EXPECTED["loader"]))
        self.assertEqual(ldr.anchor, "descriptor-2@0x0026400")
        self.assertNotEqual(ldr.alternatives["stored_be"], f"0x{ldr.stored:08X}")

    def test_bcv_trailer_is_big_endian_zlib_crc(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        bcv = integ.get("bcv-trailer-crc")
        assert bcv is not None
        self.assertTrue(bcv.verified)
        self.assertEqual(bcv.stored_endian, "big")
        self.assertEqual(bcv.stored, EXPECTED["bcv_crc"])
        self.assertEqual(bcv.computed, zlib.crc32(self.data[:EXPECTED["trailer"]]) & 0xFFFFFFFF)
        self.assertEqual(self.data[EXPECTED["trailer"]:EXPECTED["trailer"] + 12], b"\x00" * 8 + b"!BCV")

    def test_spans_are_disjoint_ordered_and_nested_correctly(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        ldr = integ.get("loader-record-crc")
        reg = integ.get("sphe15-region-crc")
        bcv = integ.get("bcv-trailer-crc")
        assert ldr and reg and bcv
        self.assertEqual(
            (0, ldr.span_start, ldr.span_end, reg.span_start, reg.span_end, bcv.span_end),
            (0, 0x26400, 0x54A78, 0x80000, 0xCBA000, 0xCBC000),
        )
        self.assertLessEqual(ldr.span_end, reg.span_start)

    def test_descriptor_coverage_matches_span_geometry(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        cov = {row["record"]: row["integrity_layers"] for row in integ.coverage_of_descriptors}
        self.assertEqual(cov["0x0010000"], ["bcv-trailer-crc"])
        self.assertEqual(
            cov["0x0026400"],
            ["loader-record-crc (header + sub-entry table)", "bcv-trailer-crc"],
        )
        self.assertEqual(
            cov["0x0080000"],
            ["sphe15-region-crc (header + sub-entry table)", "bcv-trailer-crc"],
        )
        for region in self.analysis.regions:
            if region["segment"].startswith("descriptor-record@"):
                self.assertEqual(region["confidence"], "confirmed", region["segment"])
                self.assertIn("bcv-trailer-crc", region["validation"])

    def test_upgrade_strings_and_post_magic_word(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None and integ.sphe_strings is not None
        sb = integ.sphe_strings
        self.assertTrue(sb.valid)
        self.assertEqual(sb.declared_length, 0x004B)
        self.assertEqual(
            sb.strings,
            ["tftp://cdtftp01/user name/rom_net_upgrade.bin", "demo_1500", "demo_1500@sunmedia"],
        )
        self.assertTrue(integ.strings_identical)
        self.assertEqual(self.data[EXPECTED["sphe"] + 4:EXPECTED["sphe"] + 8], b"15\x80\x00")


# --------------------------------------------------------------------------- #
# Artifact: region classification, block layer & keyless negatives
# --------------------------------------------------------------------------- #


class RegionClassificationTests(_ArtifactBacked):
    def test_sixteen_regions_nine_protected_seven_plaintext(self) -> None:
        regions = self.analysis.regions
        self.assertEqual(len(regions), EXPECTED["regions"])
        protected = [r for r in regions if r["classification"] != "plaintext-container-structure"]
        plaintext = [r for r in regions if r["classification"] == "plaintext-container-structure"]
        self.assertEqual(len(protected), EXPECTED["protected"])
        self.assertEqual(len(plaintext), 7)
        for r in protected:
            self.assertEqual(r["decode_status"], "blocked", r["segment"])
            self.assertIsNone(r["decoded_output"], r["segment"])
            self.assertTrue(r["remaining_requirement"], r["segment"])
            self.assertTrue(r["acceptance_oracle"], r["segment"])
        for r in plaintext:
            self.assertEqual(r["decode_status"], "accessible-plaintext", r["segment"])
            self.assertEqual(r["confidence"], "confirmed", r["segment"])

    def test_seven_declared_payloads_five_nonzero_and_two_zero_digests(self) -> None:
        self.assertEqual(len(self.analysis.payloads), EXPECTED["payloads"])
        self.assertEqual(len(self.analysis.digest_probes), EXPECTED["payloads"])
        nonzero = [d for d in self.analysis.digest_probes if d["stored_digest"] != "0x00000000"]
        zero = [d for d in self.analysis.digest_probes if d["stored_digest"] == "0x00000000"]
        self.assertEqual(len(nonzero), EXPECTED["nonzero_digests"])
        self.assertEqual({d["name"] for d in zero}, {"pre-header", "sphe-header-area"})
        for probe in self.analysis.digest_probes:
            self.assertFalse(probe["verified"], probe["name"])
            self.assertEqual(probe["matches"], [], probe["name"])
            self.assertGreaterEqual(len(probe["candidates"]), 8, probe["name"])

    def test_stock_lzma_and_keyless_probes_are_all_negative(self) -> None:
        self.assertFalse(any(a.accepted for a in self.analysis.lzma_attempts))
        kps = [row["known_plaintext_keystream"] for row in self.analysis.feedback_probes]
        cases = sum(int(p["tested"]) for p in kps)
        evals = sum(int(p["model_evaluations"]) for p in kps)
        self.assertEqual(cases, EXPECTED["keystream_cases"])
        self.assertEqual(evals, 2592)
        self.assertFalse(any(p["hits"] for p in kps))
        self.assertEqual(len(self.analysis.feedback_probes), 4)
        for row in self.analysis.feedback_probes:
            self.assertEqual(row["feedback_anomalies"], [], row["segment"])


class BlockLayerArtifactTests(_ArtifactBacked):
    def test_cross_region_shared_blocks_and_collision_bound(self) -> None:
        ba = self.analysis.blocks
        self.assertEqual(ba["shared_blocks_total"], EXPECTED["shared_blocks"])
        self.assertEqual(ba["shared_blocks_non_pattern_a"], EXPECTED["shared_non_a"])
        self.assertLess(float(ba["random_collision_estimate"]), 1e-30)
        four_way = [b for b in ba["shared_blocks"] if len(b["regions"]) == 4]
        self.assertEqual([b["block"] for b in four_way], [T.PATTERN_A.hex()])

    def test_pre_header_zero_tail_anchor_and_extra_tail(self) -> None:
        ba = self.analysis.blocks
        self.assertEqual(ba["pattern_a_total"], EXPECTED["pattern_a_total"])
        pre = ba["pre_header_detail"]
        self.assertEqual(pre["pattern_a_runs"], [
            {"offset": "0x0CB9030", "blocks": EXPECTED["pre_header_a_blocks"], "end": "0x0CB9400"}
        ])
        self.assertEqual(pre["tail_offset"], "0x0CB9400")
        self.assertEqual(pre["tail_length"], "0x0000108")
        # Re-derive the run directly from image bytes.
        run = self.data[0xCB9030:0xCB9400]
        self.assertEqual(run, T.PATTERN_A * 61)
        self.assertEqual(self.data[0xCB9400:0xCB9408], b"\x00" * 8)

    def test_half_block_partners_zero_everywhere(self) -> None:
        for name, info in self.analysis.blocks["structured_regions"].items():
            hb = info["half_block_test"]
            self.assertEqual(hb["left_halves_multi_partner"], 0, name)
            self.assertEqual(hb["right_halves_multi_partner"], 0, name)

    def test_pattern_b_scope_and_payload1_head_repeats(self) -> None:
        ba = self.analysis.blocks
        self.assertEqual(ba["pattern_b_elsewhere"], [])
        hb2 = ba["structured_regions"]["head-block-2"]
        self.assertEqual(hb2["pattern_b_count"], 37)
        self.assertEqual(hb2["pattern_b_first_last"], ["0x0001340", "0x0001BE0"])
        self.assertEqual([h["count"] for h in ba["payload_1_head_repeats"]], [2, 2, 2])

    def test_compressed_ratio_class_geometry(self) -> None:
        by_name = {r["segment"]: r for r in self.analysis.regions}
        reps, mods = [], []
        for name in T.COMPRESSED_RATIO:
            length = int(by_name[name]["length"], 16)
            start = int(by_name[name]["offset"], 16)
            reps.append(T.repeated_16b(self.data[start:start + length])[0])
            mods.append(length % 16)
        self.assertEqual(reps, [0, 0, 0, 1])
        self.assertEqual(mods, [8, 8, 8, 8])


# --------------------------------------------------------------------------- #
# Artifact: blockers, checks, verified slices & no-writer guard
# --------------------------------------------------------------------------- #


class BlockerAndCheckTests(_ArtifactBacked):
    def test_all_sixteen_checks_pass(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["checks"])
        failed = [c for c in checks if not c["passed"]]
        self.assertEqual(failed, [], json.dumps(failed, indent=2))

    def test_blockers_cover_every_protected_region_and_global_unknowns(self) -> None:
        blockers = self.analysis.blockers
        self.assertEqual(len(blockers), EXPECTED["blockers"])
        for b in blockers:
            for field in ("region", "span", "category", "observed", "remaining_requirement", "acceptance_oracle"):
                self.assertTrue(str(b[field]).strip(), (b["region"], field))
            self.assertFalse(str(b["observed"]).endswith("+ "), b["region"])
        protected_names = {
            r["segment"] for r in self.analysis.regions
            if r["classification"] != "plaintext-container-structure"
        }
        blocker_regions = {b["region"] for b in blockers}
        for name in protected_names - {"pre-header"}:
            self.assertIn(name, blocker_regions)
        self.assertIn("pre-header[0:0x400]", blocker_regions)
        self.assertIn("pre-header-tail", blocker_regions)
        categories = " | ".join(str(b["category"]) for b in blockers)
        self.assertIn("per-entry digest", categories)
        self.assertIn("absent matching sample", categories)

    def test_v129_reference_blocker_has_url_and_local_unblock_command(self) -> None:
        ref = T.V129_REFERENCE
        self.assertIn("v1.2.9_2025-03-10.zip", str(ref["archive_url"]))
        self.assertTrue(ref["acquisition_blocker"])
        self.assertIsNone(ref["sha256"])  # never fabricated
        self.assertIn("--reference", str(ref["unblock_command"]))
        self.assertIn("--reference-kind same-board", str(ref["unblock_command"]))

    def test_evidence_ledger_is_complete_and_keeps_unresolved_items(self) -> None:
        ids = [e["id"] for e in self.analysis.evidence]
        self.assertEqual(ids, [f"T{i:02d}" for i in range(1, 12)])
        for entry in self.analysis.evidence:
            for key in ("offsets", "observation", "hypothesis", "confidence", "method", "reproduce"):
                self.assertTrue(entry[key], (entry["id"], key))
        self.assertTrue(any(e["confidence"].startswith("unresolved") for e in self.analysis.evidence))

    def test_no_image_writer_patcher_or_resealer_is_exported(self) -> None:
        forbidden = ("patch", "reseal", "re_seal", "flash", "write_image", "write_firmware", "forge")
        for name, obj in vars(T).items():
            lowered = name.lower()
            if inspect.isfunction(obj) or inspect.isclass(obj):
                self.assertFalse(any(word in lowered for word in forbidden), name)


class VerifiedSliceTests(_ArtifactBacked):
    def test_four_identity_slices_have_exact_bounds_and_hashes(self) -> None:
        slices = self.analysis.verified_slices()
        self.assertEqual(len(slices), EXPECTED["verified_slices"])
        self.assertEqual(sum(int(s["output_size"]) for s in slices), 252 + 75 + 128 + 16)
        for s in slices:
            start = int(str(s["input_offset"]), 16)
            length = int(str(s["input_length"]), 16)
            chunk = self.data[start:start + length]
            self.assertTrue(s["validation"]["passed"], s["name"])
            self.assertTrue(str(s["transform"]).startswith("slice (identity"), s["name"])
            self.assertEqual(int(s["output_size"]), length, s["name"])
            self.assertEqual(s["input_slice_sha256"], hashlib.sha256(chunk).hexdigest(), s["name"])
            self.assertEqual(s["output_sha256"], hashlib.sha256(chunk).hexdigest(), s["name"])
            self.assertEqual(s["output_md5"], hashlib.md5(chunk).hexdigest(), s["name"])

    def test_write_verified_slices_round_trips_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            written = T.write_verified_slices(self.analysis, Path(tmp))
            self.assertEqual(len(written), EXPECTED["verified_slices"])
            self.assertTrue(all(w["round_trip_ok"] for w in written))
            files = sorted(p.name for p in (Path(tmp) / "verified").iterdir())
            self.assertEqual(files, [
                "container-trailer.bin", "loader-record.bin",
                "sphe15-fixed-table.bin", "sphe15-upgrade-strings.bin",
            ])
            # Nothing outside verified/ is created.
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["verified"])

    def test_manifest_rows_separate_verified_slices_from_blocked_regions(self) -> None:
        rows = T.manifest_rows(self.analysis)
        verified = [r for r in rows if r["status"] == "verified"]
        blocked = [r for r in rows if r["status"] == "blocked"]
        self.assertEqual(len(verified), EXPECTED["verified_slices"])
        self.assertEqual(len(blocked), EXPECTED["protected"])
        for r in blocked:
            self.assertEqual(r["output"], "")
            self.assertEqual(r["output_sha256"], "")
            self.assertEqual(r["output_md5"], "")
            self.assertEqual(r["output_size"], 0)
            self.assertEqual(len(r["input_sha256"]), 64)


# --------------------------------------------------------------------------- #
# Reference comparison (synthetic only — no third-party bytes committed)
# --------------------------------------------------------------------------- #


class ReferenceComparisonTests(_ArtifactBacked):
    def test_synthetic_reference_validates_lzma_without_troy_name_leakage(self) -> None:
        ref_img = build_mini_image()
        integ = self.analysis.integrity
        assert integ is not None
        result = T.compare_with_reference(
            self.data, self.analysis.defs, self.analysis.payloads, integ,
            ref_img, ref_label="synthetic-sealed.bin", kind="same-board", keep_outputs=True,
        )
        self.assertEqual(result["sha256"], hashlib.sha256(ref_img).hexdigest())
        self.assertEqual(result["reference_lzma_accepted"], 1)
        self.assertTrue(all(c["verified"] for c in result["reference_integrity"] if c["present"]))
        accepted = [r for r in result["reference_payload_oracles"] if r["accepted"]]
        self.assertEqual(len(accepted), 1)
        # Offset 0x9000/len/LMA does not match any Troy payload: structural label only.
        self.assertEqual(accepted[0]["name"], "header@0x0008000")
        self.assertNotIn(accepted[0]["name"], {"payload-1", "payload-2", "payload-3", "mid-payload", "bulk-tail"})
        self.assertEqual(accepted[0]["output_sha256"], hashlib.sha256(SYNTH_PLAINTEXT).hexdigest())
        diff = result["aligned_16b_diff"]
        self.assertEqual(diff["tail_size_delta"], len(ref_img) - len(self.data))

    def test_unknown_reference_kind_is_rejected(self) -> None:
        integ = self.analysis.integrity
        assert integ is not None
        with self.assertRaises(ValueError):
            T.compare_with_reference(
                self.data, self.analysis.defs, self.analysis.payloads, integ,
                build_mini_image(), ref_label="x.bin", kind="not-a-kind",
            )


# --------------------------------------------------------------------------- #
# Committed products & reports
# --------------------------------------------------------------------------- #


class CommittedProductTests(_ArtifactBacked):
    def test_pipeline_json_regenerates_exactly(self) -> None:
        committed = json.loads((REPORTS / "transform-pipeline.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        self.assertEqual(committed, fresh)
        self.assertEqual(committed["schema"], "thdpl/transform-pipeline/v1")
        self.assertEqual(committed["artifact"]["sha256"], EXPECTED["sha256"])

    def test_pipeline_markdown_regenerates_exactly_and_has_balanced_tables(self) -> None:
        committed = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        fresh = T.render_markdown(self.analysis)
        self.assertEqual(committed, fresh)
        self.assertNotIn(str(REPO_ROOT), committed)
        self.assertNotIn(str(Path.home()), committed)
        block: list[tuple[int, int]] = []
        for lineno, line in enumerate(committed.splitlines() + [""], 1):
            if line.startswith("|"):
                block.append((lineno, line.count("|")))
            else:
                if block:
                    self.assertEqual(len({pipes for _, pipes in block}), 1, f"table near line {block[0][0]}")
                    block = []
        for needle in (
            "0x29644D21", "0xDB1E7B0A", "0x358E66DF", "0x53EF35DD",
            "disjoint", "unresolved", "PHASE 04 exit criteria", "--reference",
        ):
            self.assertIn(needle, committed)

    def test_decoded_manifest_csv_matches_fresh_rows(self) -> None:
        with open(DECODED / "manifest.csv", encoding="utf-8", newline="") as handle:
            committed = list(csv.DictReader(handle))
        fresh = T.manifest_rows(self.analysis)
        self.assertEqual(len(committed), len(fresh))
        for got, want in zip(committed, fresh):
            for key, value in want.items():
                self.assertEqual(got[key], str(value), (want["name"], key))

    def test_decoded_manifest_json_and_verified_files_on_disk(self) -> None:
        payload = json.loads((DECODED / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], "thdpl/decode-manifest/v1")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["counts"]["decoded_primary_payloads"], 0)
        self.assertEqual(payload["counts"]["verified_slices"], EXPECTED["verified_slices"])
        self.assertEqual(payload["counts"]["blocked_regions"], EXPECTED["protected"])
        for entry in payload["entries"]:
            path = REPO_ROOT / entry["output"]
            self.assertTrue(path.is_file(), path)
            raw = path.read_bytes()
            start = int(entry["input_offset"], 16)
            self.assertEqual(raw, self.data[start:start + len(raw)], path.name)
            self.assertEqual(len(raw), entry["output_size"], path.name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["output_sha256"], path.name)
            self.assertEqual(hashlib.md5(raw).hexdigest(), entry["output_md5"], path.name)
        on_disk = sorted(p.name for p in (DECODED / "verified").glob("*.bin"))
        listed = sorted(Path(str(e["output"])).name for e in payload["entries"])
        self.assertEqual(on_disk, listed)

    def test_phase01_container_report_carries_prefix_fix_and_phase04_supersession(self) -> None:
        text = (REPORTS / "container-format.md").read_text(encoding="utf-8")
        self.assertNotIn("0x7074", text)
        self.assertNotIn("28788", text)
        self.assertNotIn("0x6674004B", text)
        self.assertIn("0xDB1E7B0A", text)
        self.assertIn("PHASE 04 update", text)
        self.assertIn("transform-pipeline.md", text)


# --------------------------------------------------------------------------- #
# CLI: determinism, exit codes and reference zip handling
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(DECODER), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )

    def test_verify_json_passes_all_checks(self) -> None:
        done = self._run("verify", "--json")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        payload = json.loads(done.stdout)
        self.assertEqual((payload["passed"], payload["total"]), (EXPECTED["checks"], EXPECTED["checks"]))
        self.assertEqual(payload["sha256"], EXPECTED["sha256"])

    def test_summary_and_checksums_report_solved_contracts(self) -> None:
        summary = json.loads(self._run("summary").stdout)
        self.assertEqual(summary["container_crcs_verified"], 4)
        self.assertEqual(summary["decoded_payloads"], 0)
        self.assertEqual(summary["protected_regions_blocked"], EXPECTED["protected"])
        cks = self._run("checksums", "--json")
        self.assertEqual(cks.returncode, 0, cks.stdout + cks.stderr)
        rows = json.loads(cks.stdout)["integrity"]
        self.assertTrue(all(r["verified"] for r in rows))

    def test_scan_is_deterministic_and_matches_committed_products(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_a, out_b = Path(tmp) / "a", Path(tmp) / "b"
            for out in (out_a, out_b):
                done = self._run("scan", "--out-dir", str(out), "--no-log")
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertFalse((out / "analysis-log.jsonl").exists())
            files_a = sorted(p.relative_to(out_a) for p in out_a.rglob("*") if p.is_file())
            files_b = sorted(p.relative_to(out_b) for p in out_b.rglob("*") if p.is_file())
            self.assertEqual(files_a, files_b)
            for rel in files_a:
                self.assertEqual((out_a / rel).read_bytes(), (out_b / rel).read_bytes(), str(rel))
            self.assertEqual(
                (out_a / "transform-pipeline.md").read_bytes(),
                (REPORTS / "transform-pipeline.md").read_bytes(),
            )
            self.assertEqual(
                json.loads((out_a / "transform-pipeline.json").read_text(encoding="utf-8")),
                json.loads((REPORTS / "transform-pipeline.json").read_text(encoding="utf-8")),
            )
            self.assertEqual(
                (out_a / "decoded" / "manifest.csv").read_bytes(),
                (DECODED / "manifest.csv").read_bytes(),
            )
            self.assertNotIn(str(out_a), (out_a / "transform-pipeline.md").read_text(encoding="utf-8"))

    def test_diff_accepts_single_member_zip_and_writes_oracle_validated_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ref_zip = root / "mini.zip"
            ref_out = root / "ref-out"
            out_json = root / "diff.json"
            with zipfile.ZipFile(ref_zip, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("release/readme.txt", "synthetic fixture")
                zf.writestr("release/mini.bin", build_mini_image())
            done = self._run(
                "diff", "--reference", str(ref_zip), "--reference-kind", "same-board",
                "--reference-out", str(ref_out), "--out-json", str(out_json),
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("release/mini.bin", done.stdout)
            report_lines = "\n".join(ln for ln in done.stdout.splitlines() if not ln.startswith("wrote:"))
            self.assertNotIn(str(root), report_lines)
            manifest_text = (ref_out / "reference-decodes.json").read_text(encoding="utf-8")
            self.assertNotIn(str(root), manifest_text)
            manifest = json.loads(manifest_text)
            self.assertEqual(manifest["schema"], "thdpl/reference-decodes/v1")
            self.assertEqual(manifest["count"], 1)
            self.assertEqual(len(manifest["outputs"]), 1)
            self.assertEqual(manifest["outputs"][0]["output_sha256"], hashlib.sha256(SYNTH_PLAINTEXT).hexdigest())
            written = [p for p in ref_out.glob("*.unpacked.bin")]
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0].read_bytes(), SYNTH_PLAINTEXT)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], "thdpl/reference-diff/v1")
            self.assertEqual(payload["primary_sha256"], EXPECTED["sha256"])

    def test_missing_or_mismatched_primary_stops_with_exit_code_two(self) -> None:
        missing = self._run("verify", "--input", str(REPO_ROOT / "bin" / "absent.bin"))
        self.assertEqual(missing.returncode, 2)
        self.assertIn("ERROR", missing.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp) / "wrong.bin"
            wrong.write_bytes(bytearray(self.data[:0x1000]))
            mismatch = self._run("verify", "--input", str(wrong))
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn("sha256", mismatch.stdout)

    def test_bad_references_have_explicit_exit_codes(self) -> None:
        missing = self._run("diff", "--reference", str(REPO_ROOT / "work" / "no-such-ref.bin"))
        self.assertEqual(missing.returncode, 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            two = root / "two.zip"
            with zipfile.ZipFile(two, "w") as zf:
                zf.writestr("a.bin", build_mini_image())
                zf.writestr("b.bin", build_mini_image())
            ambiguous = self._run("diff", "--reference", str(two))
            self.assertEqual(ambiguous.returncode, 2)
            self.assertIn("--reference-member", ambiguous.stdout)
            # Single occurrence of the archive error (no double-wrapped message).
            self.assertEqual(ambiguous.stdout.count("reference archive"), 1)
            garbage = root / "garbage.bin"
            garbage.write_bytes(b"not a SPHE15 image")
            unverified = self._run("diff", "--reference", str(garbage))
            self.assertEqual(unverified.returncode, 1)


if __name__ == "__main__":
    unittest.main()
