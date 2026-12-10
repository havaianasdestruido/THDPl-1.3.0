"""PHASE 04 tests: cipher vectors, decoder oracles, sweeps, regimes, key hunt.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01/02/03 layering:

* **pure unit tests** over the PHASE 04 helpers -- CRC configurations against
  their published check values, the LZ4 block decoder against hand-built
  streams, the decoder-probe oracle (exact-size acceptance), the digest-range
  variants and sweep classification, and regime classification over synthetic
  buffers (plaintext / ECB-like / uniform / affine-transformed);
* **artifact tests** that re-derive every PHASE 04 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the 16 region verdicts, the digest
  and decoder-sweep negatives, the key-hunt negative with its positive
  control, the verified container CRC and the blocked-region requirements --
  so a re-baselined image cannot silently change the conclusions;
* **integration tests** that the committed ``reports/`` and ``decoded/``
  products regenerate byte-for-byte and still trace to the artifact digest.
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import ciphers  # noqa: E402
from thdpl import decode as D  # noqa: E402
from thdpl.carve import PATTERN_A, PATTERN_B  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

#: Canonical facts PHASE 04 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "segments": 16,
    "verdicts": {
        "none-plaintext": 7,
        "ecb-block-cipher": 4,
        "undetermined-encoded": 5,
    },
    "decoded": 0,
    "blocked": 9,
    "digest_trials": 496,
    "digest_strong_matches": 0,
    "decoder_probes": 5183,
    "decoder_hits": 0,
    "key_candidates": 6829,
    "key_hits": 0,
    "checks": 16,
    "trailer_stored": "0x53EF35DD",
    "pattern_a": "556db9bb92d37f2d9464a989b6ac7902",
    "pattern_b": "15cd6fdefe60ce92c0a58c2efabc9b3e",
    "regimes": {
        "head-block-1": "undetermined-encoded",
        "head-block-2": "ecb-block-cipher",
        "config-area": "ecb-block-cipher",
        "descriptor-record@0x0010000": "none-plaintext",
        "payload-1": "ecb-block-cipher",
        "descriptor-record@0x0026400": "none-plaintext",
        "payload-2": "undetermined-encoded",
        "mid-payload": "undetermined-encoded",
        "loader-record": "none-plaintext",
        "metadata-block-1": "none-plaintext",
        "descriptor-record@0x0080000": "none-plaintext",
        "payload-3": "undetermined-encoded",
        "bulk-tail": "undetermined-encoded",
        "pre-header": "ecb-block-cipher",
        "sphe-header-area": "none-plaintext",
        "container-trailer": "none-plaintext",
    },
    "ecb_pattern_a": {
        "head-block-2": 11,
        "config-area": 953,
        "payload-1": 39,
        "pre-header": 61,
    },
    "differential_entries": 10,
}

_ANALYSIS: D.DecodeAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> D.DecodeAnalysis:
    """One shared analysis instance (a full scan takes a while)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = D.DecodeAnalysis(
            data=_DATA, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _ANALYSIS


def _data() -> bytes:
    _analysis()
    assert _DATA is not None
    return _DATA


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()
        cls.data = _data()


# --------------------------------------------------------------------------- #
# Pure helpers: CRC configurations
# --------------------------------------------------------------------------- #


class CrcConfigTests(unittest.TestCase):
    """Every CRC configuration against its published '123456789' check value."""

    CHECK = b"123456789"

    def test_crc32_family_check_values(self) -> None:
        expected = {
            "crc32/iso-hdlc": 0xCBF43926,
            "crc32/mpeg2": 0x0376E6E7,
            "crc32/bzip2": 0xFC891918,
            "crc32/jamcrc": 0x340BC6D9,
            "crc32/posix": 0x765E7680,
            "crc32/iscsi": 0xE3069283,
            "crc32/autosar": 0x1697D06A,
        }
        for cfg in D.CRC32_CONFIGS:
            self.assertEqual(D.crc_calc(self.CHECK, cfg), expected[cfg.name], cfg.name)

    def test_crc16_family_check_values(self) -> None:
        expected = {
            "crc16/arc": 0xBB3D,
            "crc16/kermit": 0x2189,
            "crc16/ccitt-false": 0x29B1,
            "crc16/aug-ccitt": 0xE5CC,
            "crc16/modbus": 0x4B37,
            "crc16/xmodem": 0x31C3,
            "crc16/dnp": 0xEA82,
            "crc16/usb": 0xB4C8,
        }
        for cfg in D.CRC16_CONFIGS:
            self.assertEqual(D.crc_calc(self.CHECK, cfg), expected[cfg.name], cfg.name)

    def test_crc8_family_check_values(self) -> None:
        expected = {"crc8/7bit": 0xF4, "crc8/1-wire": 0xA1}
        for cfg in D.CRC8_CONFIGS:
            self.assertEqual(D.crc_calc(self.CHECK, cfg), expected[cfg.name], cfg.name)

    def test_iso_hdlc_matches_zlib(self) -> None:
        cfg = D.CRC32_CONFIGS[0]
        blob = bytes(range(256)) * 17
        self.assertEqual(D.crc_calc(blob, cfg), zlib.crc32(blob) & 0xFFFFFFFF)


# --------------------------------------------------------------------------- #
# Pure helpers: LZ4 block decoder
# --------------------------------------------------------------------------- #


class Lz4DecoderTests(unittest.TestCase):
    def test_literal_only_stream(self) -> None:
        self.assertEqual(D.lz4_block_decode(b"\x50hello"), b"hello")

    def test_literal_plus_match_stream(self) -> None:
        self.assertEqual(D.lz4_block_decode(b"\x40abcd\x04\x00"), b"abcdabcd")

    def test_extended_literal_length(self) -> None:
        stream = b"\xf0" + bytes([5]) + b"A" * 20
        self.assertEqual(D.lz4_block_decode(stream), b"A" * 20)

    def test_extended_match_length(self) -> None:
        # token 0x4F: 4 literals, match nibble 15 -> extended length byte 5,
        # match length = 15 + 5 + 4 = 24 at offset 4 -> 4 + 24 bytes.
        stream = b"\x4fabcd" + struct.pack("<H", 4) + bytes([5])
        out = D.lz4_block_decode(stream)
        self.assertEqual(out, (b"abcd" * 7)[:28])

    def test_bad_offset_raises(self) -> None:
        with self.assertRaises(ValueError):
            D.lz4_block_decode(b"\x40abcd\x00\x00")  # offset 0 is invalid

    def test_offset_beyond_output_raises(self) -> None:
        with self.assertRaises(ValueError):
            D.lz4_block_decode(b"\x40abcd\x20\x00")

    def test_truncated_literals_raise(self) -> None:
        with self.assertRaises(ValueError):
            D.lz4_block_decode(b"\xf0")  # extended length never terminates

    def test_self_vectors_helper(self) -> None:
        self.assertTrue(D._lz4_self_vectors())


# --------------------------------------------------------------------------- #
# Pure helpers: decoder probe oracle
# --------------------------------------------------------------------------- #


class ProbeStreamTests(unittest.TestCase):
    def test_zlib_exact_size_is_a_hit(self) -> None:
        payload = b"the quick brown fox " * 40
        verdict, produced, consumed = D._probe_stream("zlib", zlib.compress(payload), len(payload))
        self.assertEqual(verdict, "hit")
        self.assertEqual(produced, len(payload))
        self.assertEqual(consumed, len(zlib.compress(payload)))

    def test_zlib_wrong_size_is_a_size_mismatch(self) -> None:
        verdict, _, _ = D._probe_stream("zlib", zlib.compress(b"abc" * 100), 999)
        self.assertEqual(verdict, "size-mismatch")

    def test_gzip_and_raw_deflate_hit(self) -> None:
        payload = b"payload bytes " * 30
        gz = zlib.compressobj(9, zlib.DEFLATED, 31)
        gzip_bytes = gz.compress(payload) + gz.flush()
        verdict, _, _ = D._probe_stream("gzip", gzip_bytes, len(payload))
        self.assertEqual(verdict, "hit")
        raw = zlib.compressobj(9, zlib.DEFLATED, -15)
        raw_bytes = raw.compress(payload) + raw.flush()
        verdict, _, _ = D._probe_stream("raw-deflate", raw_bytes, len(payload))
        self.assertEqual(verdict, "hit")

    def test_bzip2_and_xz_hit(self) -> None:
        import bz2
        import lzma

        payload = b"structured payload " * 25
        verdict, _, _ = D._probe_stream("bzip2", bz2.compress(payload), len(payload))
        self.assertEqual(verdict, "hit")
        verdict, _, _ = D._probe_stream("xz", lzma.compress(payload), len(payload))
        self.assertEqual(verdict, "hit")

    def test_lz4_probe_hits_hand_built_stream(self) -> None:
        verdict, produced, _ = D._probe_stream("lz4-block", b"\x40abcd\x04\x00", 8)
        self.assertEqual(verdict, "hit")
        self.assertEqual(produced, 8)

    def test_lzma_alone_probe_hits_parsed_header(self) -> None:
        import lzma

        payload = b"lzma payload " * 40
        filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "lc": 3, "lp": 0, "pb": 2}]
        raw = lzma.compress(payload, format=lzma.FORMAT_RAW, filters=filters)
        header = bytes([0x5D]) + struct.pack("<I", 1 << 24)
        parsed = D._alone_filters(header)
        self.assertIsNotNone(parsed)
        verdict, produced, _ = D._probe_stream("lzma-alone", raw, len(payload), parsed)
        self.assertEqual(verdict, "hit")
        self.assertEqual(produced, len(payload))

    def test_alone_header_parser_rejects_impossible_props(self) -> None:
        self.assertIsNone(D._alone_filters(bytes([225]) + struct.pack("<I", 1 << 24)))
        # lc + lp > 4 is impossible (props encodes lc + 9*(lp + 5*pb)).
        self.assertIsNone(D._alone_filters(bytes([50]) + struct.pack("<I", 1 << 24)))
        self.assertIsNone(D._alone_filters(bytes([0x5D]) + struct.pack("<I", 0)))

    def test_random_data_is_never_a_hit(self) -> None:
        sample = bytes((i * 73 + 41) % 256 for i in range(4096))
        for decoder in ("zlib", "gzip", "raw-deflate", "bzip2", "xz", "lz4-block"):
            verdict, _, _ = D._probe_stream(decoder, sample, 1234)
            self.assertNotEqual(verdict, "hit", decoder)


# --------------------------------------------------------------------------- #
# Pure helpers: digest sweep
# --------------------------------------------------------------------------- #


class DigestSweepTests(unittest.TestCase):
    def test_digest_ranges_include_alignment_variant(self) -> None:
        data = b"\x00" * 0x20000
        ranges = D.digest_ranges(data, 0, 16 * 100 + 8)
        names = [name for name, _off, _ln in ranges]
        self.assertEqual(names[0], "full")
        self.assertIn("align16", names)  # 16n+8 length -> block-truncated variant
        self.assertEqual(ranges[1][2], 16 * 100)

    def test_small_payloads_get_footer_variants(self) -> None:
        # 77-byte payload with 0xFF pad to the next 1 KiB boundary.
        data = b"\xAA" * 77 + b"\xFF" * (1024 - 77)
        ranges = D.digest_ranges(data, 0, 77)
        names = [name for name, _off, _ln in ranges]
        self.assertIn("len-16", names)
        self.assertIn("pad-1kib", names)

    def test_planted_crc32_is_reported_as_a_signal(self) -> None:
        data = bytes(range(256)) * 8
        stored = zlib.crc32(data) & 0xFFFFFFFF
        result = D.run_digest_sweep(
            data, [{"field": "planted", "off": 0, "len": len(data), "stored": stored}]
        )
        strong = [m for m in result["matches"] if m["strength"] == "signal"]
        self.assertEqual(len(strong), 1)
        self.assertEqual(strong[0]["algorithm"], "crc32/iso-hdlc")
        self.assertEqual(result["strong_matches"], 1)

    def test_sub32_match_is_classified_chance_prone(self) -> None:
        data = bytes(range(256)) * 8
        stored = (D.crc_calc(data, D.CRC16_CONFIGS[0]) << 16) | 0x1234
        result = D.run_digest_sweep(
            data, [{"field": "half", "off": 0, "len": len(data), "stored": stored}]
        )
        crc16_hits = [m for m in result["matches"] if m["algorithm"].startswith("crc16")]
        self.assertTrue(crc16_hits)
        self.assertTrue(all(m["strength"] == "chance-prone" for m in crc16_hits))
        self.assertEqual(result["strong_matches"], 0)

    def test_unrelated_field_yields_no_matches(self) -> None:
        data = bytes((i * 17 + 3) % 256 for i in range(4096))
        result = D.run_digest_sweep(
            data, [{"field": "noise", "off": 0, "len": len(data), "stored": 0xDEADBEEF}]
        )
        self.assertEqual(result["matches"], [])


# --------------------------------------------------------------------------- #
# Pure helpers: regime classification
# --------------------------------------------------------------------------- #


class RegimeClassificationTests(unittest.TestCase):
    @staticmethod
    def _ecb_like() -> bytes:
        """PATTERN_A runs plus unique blocks: the PHASE 02 ECB signature."""
        import os

        chunks = [PATTERN_A] * 40
        chunks += [os.urandom(16) for _ in range(200)]
        return b"".join(chunks)

    @staticmethod
    def _affine_like() -> bytes:
        """Repeated structured plaintext under a constant XOR (y = x ^ c)."""
        base = (b"The quick brown fox jumps over the lazy dog! " * 40)[: 16 * 90]
        blocks = []
        for i in range(90):
            block = bytearray(base[i * 16 : (i + 1) * 16])
            block[0] = i  # make each block unique without touching positions 1..15
            blocks.append(bytes(block))
        return bytes(b ^ 0x5A for b in b"".join(blocks))

    def test_structure_kind_is_plaintext(self) -> None:
        verdict = D.classify_regime("loader-record", "structure", b"LOADER" + b"\x00" * 122, {})
        self.assertEqual(verdict["verdict"], D.VERDICT_PLAINTEXT)

    def test_pattern_a_runs_classify_as_block_cipher(self) -> None:
        from collections import Counter

        chunk = self._ecb_like()
        freq = Counter(chunk[i : i + 16] for i in range(0, len(chunk) - 15, 16))
        verdict = D.classify_regime("synthetic-ecb", "payload", chunk, freq)
        self.assertEqual(verdict["verdict"], D.VERDICT_ECB)
        self.assertGreaterEqual(verdict["pattern_a_blocks"], 8)
        self.assertTrue(verdict["affine_excluded"])

    def test_uniform_random_classifies_as_undetermined(self) -> None:
        import os
        from collections import Counter

        chunk = os.urandom(16 * 1024)
        freq = Counter(chunk[i : i + 16] for i in range(0, len(chunk) - 15, 16))
        verdict = D.classify_regime("synthetic-random", "payload", chunk, freq)
        self.assertEqual(verdict["verdict"], D.VERDICT_UNDETERMINED)

    def test_affine_transform_of_structure_is_not_affine_excluded(self) -> None:
        from collections import Counter

        chunk = self._affine_like()
        freq = Counter(chunk[i : i + 16] for i in range(0, len(chunk) - 15, 16))
        verdict = D.classify_regime("synthetic-xor", "payload", chunk, freq)
        # The repeats still read as block structure, but the per-position
        # bias survives: this is exactly what `affine_excluded` must catch.
        self.assertFalse(verdict["affine_excluded"])
        stats = verdict["singleton_stats"]
        self.assertGreater(stats["mean_pos_chi2"], D.AFFINE_MEAN_CHI2_MAX)


# --------------------------------------------------------------------------- #
# Pure helpers: ciphers and key-hunt control
# --------------------------------------------------------------------------- #


class CipherVectorTests(unittest.TestCase):
    def test_selftest_passes_all_vectors(self) -> None:
        results = ciphers.selftest()
        self.assertGreaterEqual(len(results), 7)
        self.assertTrue(all(value == "ok" for value in results.values()), results)

    def test_fips197_aes128_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(ciphers.aes_encrypt_block(key, plain), cipher)
        self.assertEqual(ciphers.aes_decrypt_block(key, cipher), plain)

    def test_gbt32907_sm4_vector(self) -> None:
        key = bytes.fromhex("0123456789abcdeffedcba9876543210")
        plain = bytes.fromhex("0123456789abcdeffedcba9876543210")
        cipher = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
        self.assertEqual(ciphers.sm4_encrypt_block(key, plain), cipher)
        self.assertEqual(ciphers.sm4_decrypt_block(key, cipher), plain)

    def test_sm4_sbox_is_the_published_permutation(self) -> None:
        # Matches the reference table byte for byte (gmssl's SM4_BOXES_TABLE);
        # the GB/T 32907 vector in selftest() pins its correctness.
        self.assertEqual(len(ciphers._SM4_SBOX), 256)
        self.assertEqual(len(set(ciphers._SM4_SBOX)), 256)
        self.assertEqual(ciphers._SM4_SBOX[0], 0xD6)
        self.assertEqual(ciphers._SM4_SBOX[255], 0x48)


class KeyHuntControlTests(unittest.TestCase):
    def test_positive_control_plants_and_recovers_a_key(self) -> None:
        control = D.key_hunt_positive_control()
        self.assertTrue(control["passed"], control)
        self.assertTrue(control["found"])
        self.assertTrue(control["confirmed"])
        self.assertTrue(control["wrong_key_rejected"])
        self.assertTrue(control["trid_pairs_confirmed"])
        self.assertTrue(control["sm4_roundtrip"])

    def test_candidate_keys_are_well_formed(self) -> None:
        data = _data()
        keys, by_source = D.build_candidate_keys(data[:0x10400])
        self.assertGreater(len(keys), 100)
        for key, source in keys:
            self.assertIn(len(key), (16, 32), source)
        self.assertTrue(by_source)

    def test_trid_front_block_differs_from_image_head(self) -> None:
        data = _data()
        self.assertNotEqual(data[: len(D.TRID_FRONT_BLOCK)], D.TRID_FRONT_BLOCK)
        self.assertEqual(len(D.TRID_FRONT_BLOCK), 416)


# --------------------------------------------------------------------------- #
# Artifact-backed: the PHASE 04 claims
# --------------------------------------------------------------------------- #


class RegionVerdictTests(_ArtifactBacked):
    def test_sixteen_regions_with_expected_verdicts(self) -> None:
        regimes = {str(r["segment"]): str(r["verdict"]) for r in self.analysis.regimes}
        self.assertEqual(regimes, EXPECTED["regimes"])

    def test_verdict_counts_match_the_handoff(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["plaintext_regions"], EXPECTED["verdicts"]["none-plaintext"])
        self.assertEqual(summary["ecb_regions"], EXPECTED["verdicts"]["ecb-block-cipher"])
        self.assertEqual(summary["undetermined_regions"], EXPECTED["verdicts"]["undetermined-encoded"])
        self.assertEqual(summary["decoded_regions"], EXPECTED["decoded"])
        self.assertEqual(summary["blocked_regions"], EXPECTED["blocked"])

    def test_pipeline_input_hashes_recompute(self) -> None:
        for row in self.analysis.pipeline:
            chunk = self.data[row.offset : row.offset + row.length]
            self.assertEqual(
                hashlib.sha256(chunk).hexdigest(), row.input_sha256, row.name
            )

    def test_every_blocked_region_has_blocker_and_requirement(self) -> None:
        blocked = [r for r in self.analysis.pipeline if r.decode_status == "blocked"]
        self.assertEqual(len(blocked), EXPECTED["blocked"])
        for row in blocked:
            self.assertTrue(row.blocker, row.name)
            self.assertTrue(row.requirement, row.name)
            if row.verdict == D.VERDICT_ECB:
                self.assertIn("key", row.requirement.lower(), row.name)
            else:
                self.assertIn("packer", row.requirement.lower(), row.name)

    def test_plaintext_regions_are_not_blocked(self) -> None:
        plaintext = [r for r in self.analysis.pipeline if r.verdict == D.VERDICT_PLAINTEXT]
        self.assertEqual(len(plaintext), EXPECTED["verdicts"]["none-plaintext"])
        for row in plaintext:
            self.assertEqual(row.decode_status, "not-applicable-plaintext", row.name)


class SweepResultTests(_ArtifactBacked):
    def test_trailer_crc_is_verified(self) -> None:
        trailer = self.analysis.trailer
        self.assertTrue(trailer["verified"])
        self.assertEqual(trailer["stored"], EXPECTED["trailer_stored"])
        self.assertEqual(trailer["computed"], EXPECTED["trailer_stored"])

    def test_digest_sweep_negative_at_expected_trial_count(self) -> None:
        sweep = self.analysis.digest_sweep
        self.assertEqual(sweep["trials"], EXPECTED["digest_trials"])
        self.assertEqual(sweep["strong_matches"], EXPECTED["digest_strong_matches"])
        self.assertEqual(sweep["consistent_sub32"], [])
        self.assertEqual(sweep["matches"], [])

    def test_digest_fields_cover_every_declared_payload(self) -> None:
        fields = self.analysis.digest_fields
        self.assertEqual(len(fields), 7)
        offsets = {int(f["off"]) for f in fields}
        for payload in (0x10400, 0x26800, 0x3BC00, 0x81000, 0x1FE000, 0xCB9000, 0xCBA000):
            self.assertIn(payload, offsets)

    def test_decoder_sweep_negative_at_expected_probe_count(self) -> None:
        sweep = self.analysis.decoder_sweep
        self.assertEqual(sweep["probes"], EXPECTED["decoder_probes"])
        self.assertEqual(sweep["hits"], [])
        self.assertEqual(len(sweep["segments"]), EXPECTED["segments"])

    def test_every_declared_unpacked_size_is_probed(self) -> None:
        declared = {
            name: info["declared_unpacked"]
            for name, info in self.analysis.decoder_sweep["segments"].items()
        }
        self.assertEqual(declared["payload-1"], "0x0015F90")
        self.assertEqual(declared["payload-2"], "0x002F460")
        self.assertEqual(declared["payload-3"], "0x03E5538")
        self.assertEqual(declared["bulk-tail"], "0x3EAB290")

    def test_ecb_regions_carry_pattern_a_and_uniform_singletons(self) -> None:
        regimes = {str(r["segment"]): r for r in self.analysis.regimes}
        with_stats = 0
        for name, count in EXPECTED["ecb_pattern_a"].items():
            regime = regimes[name]
            self.assertEqual(regime["pattern_a_blocks"], count, name)
            stats = regime["singleton_stats"]
            if stats["mean_pos_chi2"] is not None:
                # Enough singletons: the uniformity test runs and excludes
                # the affine family (pre-header has too few blocks for the
                # statistic -- reported as "too few blocks", not as a pass).
                with_stats += 1
                self.assertTrue(regime["affine_excluded"], name)
                self.assertLess(stats["mean_pos_chi2"], D.AFFINE_MEAN_CHI2_MAX, name)
        self.assertGreaterEqual(with_stats, 3)

    def test_uniform_regions_carry_no_pattern_a(self) -> None:
        regimes = {str(r["segment"]): r for r in self.analysis.regimes}
        for name, verdict in EXPECTED["regimes"].items():
            if verdict == D.VERDICT_UNDETERMINED:
                self.assertEqual(regimes[name]["pattern_a_blocks"], 0, name)


class KeyHuntTests(_ArtifactBacked):
    def test_key_hunt_is_negative_at_expected_candidate_count(self) -> None:
        hunt = self.analysis.key_hunt
        self.assertEqual(hunt["candidates"], EXPECTED["key_candidates"])
        self.assertEqual(hunt["hit_count"], EXPECTED["key_hits"])
        self.assertEqual(hunt["hits"], [])
        self.assertEqual(hunt["unconfirmed_oracle_passes"], [])

    def test_candidates_cover_every_documented_source_class(self) -> None:
        sources = set(self.analysis.key_hunt["by_source"])
        for required in ("head-block-1", "str-md5", "blob-sha256", "default"):
            self.assertIn(required, sources)

    def test_positive_control_is_part_of_the_analysis(self) -> None:
        self.assertTrue(self.analysis.key_control["passed"], self.analysis.key_control)

    def test_trid_sites_reference_real_segments(self) -> None:
        for seg_name, file_off, block_idx in D.TRID_SITES:
            self.assertGreaterEqual(file_off, 0)
            self.assertLess(file_off + 16, EXPECTED["size"])
            self.assertIn(seg_name, EXPECTED["regimes"])
            self.assertLess(block_idx * 16 + 16, len(D.TRID_FRONT_BLOCK))


class DifferentialLogTests(_ArtifactBacked):
    def test_search_log_is_recorded_with_a_blocker(self) -> None:
        entries = self.analysis.differential
        self.assertEqual(len(entries), EXPECTED["differential_entries"])
        kinds = {next(iter(e)) for e in entries}
        self.assertIn("blocked", kinds)
        blocked = next(e for e in entries if "blocked" in e)
        self.assertIn("v1.2.9", blocked["blocked"])
        for entry in entries:
            self.assertTrue(entry.get("result"), entry)


# --------------------------------------------------------------------------- #
# Integration: committed products
# --------------------------------------------------------------------------- #


class ReportProductTests(_ArtifactBacked):
    def test_markdown_states_every_exit_criterion(self) -> None:
        text = D.render_markdown(self.analysis)
        for needle in (
            "PHASE 04",
            "Verdict",
            "oracles",
            "checksum",
            "LZMA",
            "affine",
            "key",
            "Differential",
            "Blocked regions",
            "exit criteria",
            "PHASE 05",
            "decoded/manifest.json",
            "Confidence",
            "unresolved",
        ):
            self.assertIn(needle, text)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = D.render_markdown(self.analysis)
        self.assertNotIn(str(REPO_ROOT), text)
        self.assertNotIn(str(Path.home()), text)

    def test_markdown_is_deterministic(self) -> None:
        self.assertEqual(
            D.render_markdown(self.analysis), D.render_markdown(self.analysis)
        )

    def test_no_region_is_claimed_decoded(self) -> None:
        self.assertEqual(self.analysis.decoded, [])
        manifest = D.decoded_manifest(self.analysis)
        self.assertEqual(manifest["decoded"], [])
        self.assertEqual(len(manifest["blocked"]), EXPECTED["blocked"])
        self.assertEqual(len(manifest["plaintext_regions"]), EXPECTED["verdicts"]["none-plaintext"])
        self.assertTrue(manifest["verified_checksums"][0]["verified"])


class CommittedProductTests(_ArtifactBacked):
    """The committed products must still regenerate from the artifact."""

    def test_transform_pipeline_json_matches_a_fresh_analysis(self) -> None:
        committed = json.loads(
            (REPORTS / "transform-pipeline.json").read_text(encoding="utf-8")
        )
        fresh = self.analysis.as_dict()
        for key in ("artifact", "summary", "digest_sweep", "decoder_sweep",
                    "regimes", "key_hunt", "pipeline", "checks", "differential"):
            self.assertEqual(committed[key], fresh[key], key)

    def test_transform_pipeline_md_is_byte_identical(self) -> None:
        committed = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        self.assertEqual(committed, D.render_markdown(self.analysis))

    def test_decoded_manifest_is_byte_identical(self) -> None:
        from thdpl.container import write_json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            write_json(path, D.decoded_manifest(self.analysis))
            self.assertEqual(
                path.read_bytes(), (DECODED / "manifest.json").read_bytes()
            )

    def test_summary_counts_are_consistent(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["checks_passed"], summary["checks_total"])
        self.assertEqual(summary["checks_total"], EXPECTED["checks"])
        self.assertEqual(summary["segments"], EXPECTED["segments"])
        self.assertEqual(summary["decoder_hits"], 0)
        self.assertEqual(summary["key_hits"], 0)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True,
            text=True,
            timeout=600,
        )

    def test_verify_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_verify_json_is_machine_readable(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(check["passed"] for check in payload["checks"]))

    def test_scan_writes_every_product(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("transform-pipeline.json", "transform-pipeline.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)
            self.assertTrue((DECODED / "manifest.json").is_file())

    def test_summary_reports_counts(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["segments"], EXPECTED["segments"])
        self.assertEqual(payload["decoded_regions"], EXPECTED["decoded"])
        self.assertEqual(payload["checks_passed"], payload["checks_total"])

    def test_regions_lists_every_verdict(self) -> None:
        completed = self._run("regions", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload), EXPECTED["segments"])
        blocked = [r for r in payload if r["decode_status"] == "blocked"]
        self.assertEqual(len(blocked), EXPECTED["blocked"])
        self.assertTrue(all(r["blocker"] and r["requirement"] for r in blocked))

    def test_digests_reports_the_battery(self) -> None:
        completed = self._run("digests", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["sweep"]["trials"], EXPECTED["digest_trials"])
        self.assertEqual(payload["sweep"]["strong_matches"], 0)
        self.assertTrue(payload["trailer"]["verified"])

    def test_keys_reports_the_hunt(self) -> None:
        completed = self._run("keys", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["candidates"], EXPECTED["key_candidates"])
        self.assertEqual(payload["hit_count"], 0)
        self.assertTrue(payload["positive_control"]["passed"])

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
