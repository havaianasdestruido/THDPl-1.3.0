"""PHASE 04 tests: transform pipeline, batteries, blockers and products.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 00–03 layering:

* **pure unit tests** over the decode helpers (CRC catalogue check values,
  cipher primitives against published vectors, the MIPS/text acceptance
  oracles including their artefact guards, keyless candidate generation,
  the classification rules) using synthetic buffers;
* **artifact tests** that re-derive every PHASE 04 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the 16-region classification, the
  digest/cipher/keyless battery negatives with their positive controls, the
  PATTERN_A census, the positional chi-square bands and the blocker list --
  so a re-baselined image cannot silently change the conclusions;
* **integration tests** that the committed ``reports/transform-pipeline.*``
  and ``decoded/manifest.*`` products regenerate byte-for-byte and still
  trace to the artifact digest, plus CLI subprocess coverage.

The CLI subprocess tests deliberately run only the commands whose failure
modes matter (``verify --json``, ``scan``, ``manifest``, missing image);
the per-view commands (``regions``, ``keys``, ``summary``) share
``build_analysis`` with them and would each cost another full battery run.
"""

from __future__ import annotations

import csv
import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import decode as D  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

#: Canonical facts PHASE 04 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "regions": 16,
    "checks": 18,
    "digest_combos_min": 3000,
    "digest_hits": 0,
    "candidate_keys_min": 1500,
    "cipher_hits": 0,
    "keyless_candidates_min": 300,
    "keyless_hits": 0,
    "decoded_outputs": 0,
    "pattern_a_occurrences": 1064,
    "blockers": 12,
    "evidence_entries": 10,
    "classifications": {
        "head-block-1": D.CLASS_UNRESOLVED,
        "head-block-2": D.CLASS_BLOCKED_STRUCTURED,
        "config-area": D.CLASS_BLOCKED_STRUCTURED,
        "descriptor-record@0x0010000": D.CLASS_PLAINTEXT,
        "payload-1": D.CLASS_BLOCKED_STRUCTURED,
        "descriptor-record@0x0026400": D.CLASS_PLAINTEXT,
        "payload-2": D.CLASS_BLOCKED_UNIFORM,
        "mid-payload": D.CLASS_BLOCKED_UNIFORM,
        "loader-record": D.CLASS_PLAINTEXT,
        "metadata-block-1": D.CLASS_PLAINTEXT,
        "descriptor-record@0x0080000": D.CLASS_PLAINTEXT,
        "payload-3": D.CLASS_BLOCKED_UNIFORM,
        "bulk-tail": D.CLASS_BLOCKED_UNIFORM,
        "pre-header": D.CLASS_BLOCKED_STRUCTURED,
        "sphe-header-area": D.CLASS_PLAINTEXT,
        "container-trailer": D.CLASS_PLAINTEXT,
    },
    "block_split": {
        "head-block-2": 53,
        "config-area": 41,
        "payload-1": 250,
        "payload-2": 0,
        "mid-payload": 0,
        "payload-3": 0,
        "bulk-tail": 1,
        "pre-header": 1,
    },
    "blocker_ids": {
        "missing-key",
        "unknown-encoding",
        "unresolved-region",
        "digest-algorithm",
        "differential-sample",
        "vendor-updater-tool",
    },
    "missing_key_regions": {
        "head-block-2",
        "config-area",
        "payload-1",
        "pre-header",
    },
    "unknown_encoding_regions": {
        "payload-2",
        "mid-payload",
        "payload-3",
        "bulk-tail",
    },
    "check_names": [
        "trailer-crc-positive-control",
        "digest-battery-coverage",
        "digest-battery-negative",
        "cipher-primitives-self-test",
        "cipher-key-battery-coverage",
        "cipher-key-battery-negative",
        "known-key-structure-probe-negative",
        "keyless-battery-coverage",
        "keyless-battery-negative",
        "pattern-a-census",
        "pattern-a-not-affine-in-index",
        "block-split-cross-phase",
        "compression-probes-negative",
        "regions-classified",
        "blocked-regions-have-blockers",
        "plaintext-regions-show-content",
        "decoded-outputs-validated",
        "no-transform-accepted",
    ],
}

_ANALYSIS: D.DecodeAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> D.DecodeAnalysis:
    """One shared analysis instance (a full battery takes ~1 minute)."""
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
# Pure helpers: checksums
# --------------------------------------------------------------------------- #


class DigestPrimitiveTests(unittest.TestCase):
    """Catalogue CRCs must reproduce the published check values."""

    def test_crc32_zlib_check_value(self) -> None:
        self.assertEqual(D._crc32_family()["crc32_zlib"](b"123456789"), 0xCBF43926)

    def test_crc32_bzip2_check_value(self) -> None:
        self.assertEqual(D._crc32_family()["crc32_bzip2"](b"123456789"), 0xFC891918)

    def test_crc32_mpeg2_check_value(self) -> None:
        self.assertEqual(D._crc32_family()["crc32_mpeg2"](b"123456789"), 0x0376E6E7)

    def test_crc32c_castagnoli_check_value(self) -> None:
        self.assertEqual(D._crc32_family()["crc32c"](b"123456789"), 0xE3069283)

    def test_crc16_ccitt_false_check_value(self) -> None:
        self.assertEqual(D._crc16_family()["crc16_ccitt_false"](b"123456789"), 0x29B1)

    def test_crc16_modbus_check_value(self) -> None:
        self.assertEqual(D._crc16_family()["crc16_modbus"](b"123456789"), 0x4B37)

    def test_crc16_xmodem_check_value(self) -> None:
        self.assertEqual(D._crc16_family()["crc16_xmodem"](b"123456789"), 0x31C3)

    def test_algorithm_tiers_follow_input_size(self) -> None:
        small = D.digest_algorithms(1024)
        big = D.digest_algorithms(8 << 20)
        self.assertIn("fnv1a_32", small)
        self.assertNotIn("fnv1a_32", big)  # slow tier skipped above 1 MiB
        self.assertIn("crc32_zlib", big)  # fast tier always runs
        self.assertIn("md5_first4_le", big)

    def test_slow_tier_boundary(self) -> None:
        self.assertIn("xxhash32", D.digest_algorithms(D.DIGEST_SLOW_SIZE_LIMIT))
        self.assertNotIn("xxhash32", D.digest_algorithms(D.DIGEST_SLOW_SIZE_LIMIT + 1))


# --------------------------------------------------------------------------- #
# Pure helpers: cipher primitives and oracles
# --------------------------------------------------------------------------- #


class CipherPrimitiveTests(unittest.TestCase):
    def test_all_primitives_validate(self) -> None:
        results = D.primitive_self_tests()
        self.assertTrue(results["all_ok"], results)

    def test_aes128_fips_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(D.aes_decrypt_block(key, ct), pt)

    def test_aes256_fips_vector(self) -> None:
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        )
        ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(D.aes_decrypt_block(key, ct), pt)

    def test_tea_roundtrip(self) -> None:
        key = bytes(range(16))
        plain = b"ABCDEFGH"
        self.assertEqual(D.tea_decrypt(key, D.tea_encrypt(key, plain)), plain)

    def test_xtea_roundtrip(self) -> None:
        key = bytes(range(16))
        plain = b"ABCDEFGH"
        self.assertEqual(D.xtea_decrypt(key, D.xtea_encrypt(key, plain)), plain)

    def test_xxtea_roundtrip(self) -> None:
        key = bytes(range(16))
        plain = b"ABCDEFGH12345678"
        self.assertEqual(D.xxtea_decrypt(key, D.xxtea_encrypt(key, plain)), plain)

    def test_rc4_known_answer(self) -> None:
        stream = D.rc4_keystream(b"Key", len(b"Plaintext"))
        ciphertext = bytes(a ^ b for a, b in zip(stream, b"Plaintext"))
        self.assertEqual(ciphertext, bytes.fromhex("bbf316e8d940af0ad3"))


class OracleTests(unittest.TestCase):
    def test_mips_score_on_synthetic_code_is_high(self) -> None:
        score = D.mips_idiom_score(D.SYNTHETIC_MIPS, base=0, excluded=set())
        self.assertGreaterEqual(score, 0.5)

    def test_mips_score_on_zeros_is_zero(self) -> None:
        # Zero dwords must only dilute: the nop idiom is deliberately absent.
        self.assertEqual(D.mips_idiom_score(bytes(1024), base=0, excluded=set()), 0.0)

    def test_mips_score_on_random_stays_below_the_bar(self) -> None:
        rng = random.Random(0xC0FFEE)
        blob = bytes(rng.randrange(256) for _ in range(4096))
        score = D.mips_idiom_score(blob, base=0, excluded=set())
        self.assertLess(score, D.MIPS_ACCEPT_SCORE)
        self.assertLess(score, 0.25)

    def test_fill_runs_are_excluded(self) -> None:
        blob = D.PATTERN_A * 10 + bytes(range(64))
        excluded = D._fill_run_blocks(blob)
        self.assertEqual(excluded, set(range(0, 160, 16)))

    def test_isolated_repeats_are_not_excluded(self) -> None:
        blob = D.PATTERN_A * 2 + bytes(range(64)) + D.PATTERN_A * 2
        excluded = D._fill_run_blocks(blob)
        self.assertEqual(excluded, set())

    def test_scoring_windows_full_for_small_segments(self) -> None:
        self.assertEqual(D.scoring_windows(1000), [(0, 1000, "full")])

    def test_scoring_windows_sample_large_segments(self) -> None:
        size = 11_251_304
        windows = D.scoring_windows(size)
        self.assertEqual(len(windows), 3)
        self.assertEqual(windows[0], (0, D.SAMPLE_WINDOW, "start"))
        self.assertEqual(windows[2][1], size)
        self.assertEqual(windows[1][0] % 16, 0, "middle window 16-aligned")
        for start, end, _label in windows:
            self.assertLessEqual(end - start, D.SAMPLE_WINDOW)

    def test_score_decoded_accepts_revealed_text(self) -> None:
        message = b"The quick brown fox jumps over the lazy dog. " * 3
        encoded = bytes(byte ^ 0x5A for byte in message)
        windows = D.scoring_windows(len(encoded))
        result = D.score_decoded(message, encoded, 0, windows, set())
        self.assertGreaterEqual(result["text_run"], D.TEXT_ACCEPT_RUN)
        self.assertTrue(result["accepted"])

    def test_score_decoded_requires_a_usable_mips_sample(self) -> None:
        # 60 jal dwords: density 1.0 but below the minimum sample size.
        blob = b"".join(D.struct.pack("<I", 0x0C100000) for _ in range(60))
        windows = D.scoring_windows(len(blob))
        result = D.score_decoded(blob, blob, 0, windows, set())
        self.assertEqual(result["mips_idiom"], 1.0)
        self.assertFalse(result["accepted"])
        self.assertLess(result["mips_sample"], D.MIPS_MIN_DWORDS)


class KeylessCandidateTests(unittest.TestCase):
    def test_pattern_a_segments_get_the_affine_sweep(self) -> None:
        blob = D.PATTERN_A * 8 + bytes(112)
        candidates = D.keyless_candidates(blob, has_pattern_a=True)
        self.assertEqual(
            sum(1 for name in candidates if name.startswith("mulsub-")), 127
        )
        self.assertIn("sub-pattern-a", candidates)
        self.assertIn("xor-pattern-a-fill-41", candidates)
        self.assertNotIn("identity", candidates)

    def test_segments_without_pattern_a_skip_keyed_families(self) -> None:
        blob = bytes(range(256))
        candidates = D.keyless_candidates(blob, has_pattern_a=False)
        self.assertFalse(any(name.startswith(("xor-pattern", "mulsub")) for name in candidates))
        self.assertIn("not", candidates)
        self.assertIn("delta8", candidates)

    def test_delta_is_skipped_above_the_size_limit(self) -> None:
        blob = bytes(D.DELTA_SIZE_LIMIT + 1)
        candidates = D.keyless_candidates(blob, has_pattern_a=False)
        self.assertNotIn("delta8", candidates)
        self.assertNotIn("delta16", candidates)

    def test_candidate_transforms_are_bijections_where_claimed(self) -> None:
        blob = bytes(range(256)) * 4
        candidates = D.keyless_candidates(blob, has_pattern_a=True)
        for name in ("not", "nibble-swap", "bit-reverse", "xor-01", "swap16", "swap32"):
            decoded = candidates[name]
            self.assertEqual(len(decoded), len(blob), name)
            self.assertEqual(
                sorted(decoded), sorted(blob), f"{name} must permute the bytes"
            )


class ClassificationRuleTests(unittest.TestCase):
    def test_visible_tags_win(self) -> None:
        cls, confidence, _ = D.classify_region(
            "x", "payload", {"visible_tags": ["SPHE15"], "entropy": 7.99}
        )
        self.assertEqual(cls, D.CLASS_PLAINTEXT)
        self.assertEqual(confidence, "confirmed")

    def test_structure_kind_is_plaintext(self) -> None:
        cls, _, _ = D.classify_region("x", "structure", {"visible_tags": []})
        self.assertEqual(cls, D.CLASS_PLAINTEXT)

    def test_pattern_a_blocks_force_structured_block(self) -> None:
        cls, _, rationale = D.classify_region(
            "x", "payload", {"visible_tags": [], "pattern_a_blocks": 1, "entropy": 6.9}
        )
        self.assertEqual(cls, D.CLASS_BLOCKED_STRUCTURED)
        self.assertIn("ECB", rationale)

    def test_high_entropy_without_repeats_is_uniform_class(self) -> None:
        cls, _, _ = D.classify_region(
            "x",
            "payload",
            {"visible_tags": [], "pattern_a_blocks": 0, "entropy": 7.9978, "distinct_repeated": 0},
        )
        self.assertEqual(cls, D.CLASS_BLOCKED_UNIFORM)

    def test_low_entropy_structured_blob_is_unresolved(self) -> None:
        cls, confidence, _ = D.classify_region(
            "x",
            "payload",
            {"visible_tags": [], "pattern_a_blocks": 0, "entropy": 7.66, "distinct_repeated": 0},
        )
        self.assertEqual(cls, D.CLASS_UNRESOLVED)
        self.assertEqual(confidence, "hypothesis")


class AffineRefutationTests(unittest.TestCase):
    def test_pattern_a_is_not_affine_in_the_index(self) -> None:
        result = D.pattern_affine_index_test()
        self.assertTrue(result["refuted"])
        self.assertFalse(result["affine_in_index"])
        self.assertEqual(len(set(result["first_differences"])), D.BLOCK)


# --------------------------------------------------------------------------- #
# Artifact-backed: analysis
# --------------------------------------------------------------------------- #


class AnalysisBasicsTests(_ArtifactBacked):
    def test_schema_and_artifact_trace(self) -> None:
        payload = self.analysis.as_dict()
        self.assertEqual(payload["schema"], "thdpl/transform-pipeline/v1")
        self.assertEqual(payload["phase"], "04")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["artifact"]["size"], EXPECTED["size"])

    def test_every_region_classified_as_expected(self) -> None:
        observed = {
            region.definition.name: region.classification
            for region in self.analysis.regions
        }
        self.assertEqual(observed, EXPECTED["classifications"])

    def test_summary_counts(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["regions"], EXPECTED["regions"])
        self.assertEqual(summary["plaintext"], 7)
        self.assertEqual(summary["blocked_structured"], 4)
        self.assertEqual(summary["blocked_uniform"], 4)
        self.assertEqual(summary["unresolved"], 1)
        self.assertEqual(summary["decoded_outputs"], EXPECTED["decoded_outputs"])
        self.assertEqual(summary["blockers"], EXPECTED["blockers"])
        self.assertEqual(summary["digest_hits"], EXPECTED["digest_hits"])
        self.assertEqual(summary["cipher_hits"], EXPECTED["cipher_hits"])
        self.assertEqual(summary["keyless_hits"], EXPECTED["keyless_hits"])

    def test_classification_confidence_labels(self) -> None:
        for region in self.analysis.regions:
            self.assertIn(region.confidence, ("confirmed", "probable", "hypothesis"))
            self.assertTrue(region.rationale)


class CheckTests(_ArtifactBacked):
    def test_all_checks_pass(self) -> None:
        failed = [c["check"] for c in self.analysis.checks() if not c["passed"]]
        self.assertEqual(failed, [])

    def test_check_count_and_names_are_stable(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["checks"])
        self.assertEqual([c["check"] for c in checks], EXPECTED["check_names"])

    def test_positive_control_and_negatives_are_paired(self) -> None:
        by_name = {c["check"]: c for c in self.analysis.checks()}
        self.assertTrue(by_name["trailer-crc-positive-control"]["passed"])
        self.assertTrue(by_name["digest-battery-negative"]["passed"])
        self.assertTrue(by_name["cipher-key-battery-negative"]["passed"])
        self.assertTrue(by_name["keyless-battery-negative"]["passed"])
        self.assertTrue(by_name["no-transform-accepted"]["passed"])


class DigestBatteryTests(_ArtifactBacked):
    def test_coverage_and_negative_result(self) -> None:
        battery = self.analysis.digest
        self.assertGreaterEqual(battery["combos"], EXPECTED["digest_combos_min"])
        self.assertEqual(battery["hits"], [])
        self.assertEqual(battery["algorithm_count"], 63)
        self.assertGreaterEqual(len(battery["targets"]), 10)

    def test_positive_control_validates(self) -> None:
        control = self.analysis.digest["control"]
        self.assertTrue(control["validates"])
        self.assertEqual(control["stored"], "0x53EF35DD")
        self.assertEqual(control["stored"], control["computed"])

    def test_targets_cover_every_stored_digest_field(self) -> None:
        labels = [t["label"] for t in self.analysis.digest["targets"]]
        headers = [label for label in labels if label.startswith("header@")]
        subs = [label for label in labels if label.startswith("sub")]
        self.assertEqual(len(headers), 3)
        self.assertEqual(len(subs), 4)
        self.assertIn("pre-header+0x1C", labels)
        self.assertIn("pre-header+0x00", labels)
        self.assertIn("sphe+0x04", labels)


class CipherBatteryTests(_ArtifactBacked):
    def test_key_space_is_documented_and_large(self) -> None:
        battery = self.analysis.cipher
        self.assertGreaterEqual(battery["keys"]["count"], EXPECTED["candidate_keys_min"])
        sources = battery["keys"]["by_source"]
        self.assertGreaterEqual(
            sources["head-block-1/pre-header 256-byte blob windows"], 1000
        )
        self.assertGreaterEqual(sources["vendor string"], 20)
        self.assertIn("PATTERN_A block", sources)

    def test_oracle_is_negative_for_every_cipher(self) -> None:
        battery = self.analysis.cipher
        self.assertEqual(battery["aes"]["hits"], [])
        self.assertEqual(battery["tea_xtea"]["hits"], [])
        self.assertEqual(battery["xxtea"]["hits"], [])
        self.assertEqual(battery["rc4"]["hits"], [])
        self.assertGreater(battery["aes"]["probes"], 1500)
        self.assertGreater(battery["rc4"]["probes"], 500)

    def test_primitives_were_validated_before_use(self) -> None:
        primitives = self.analysis.cipher["primitives"]
        self.assertTrue(primitives["all_ok"], primitives)
        self.assertTrue(primitives["aes128_fips197"])
        self.assertTrue(primitives["aes256_fips197"])
        self.assertTrue(primitives["tea_roundtrip"])
        self.assertTrue(primitives["rc4_known_answer"])

    def test_known_key_structure_probe_is_negative_with_failing_controls(self) -> None:
        probe = self.analysis.cipher["known_key_structure"]
        self.assertEqual(probe["hits"], [])
        for name, control in probe["controls"].items():
            self.assertFalse(control["hit"], name)
        self.assertGreaterEqual(len(probe["regions"]), 4)


class KeylessBatteryTests(_ArtifactBacked):
    def test_no_transform_is_accepted_anywhere(self) -> None:
        total_candidates = 0
        for region in self.analysis.regions:
            battery = region.keyless
            self.assertEqual(battery["hits"], [], region.definition.name)
            self.assertFalse(battery["identity"]["accepted"], region.definition.name)
            total_candidates += battery["candidates"]
        self.assertGreaterEqual(total_candidates, EXPECTED["keyless_candidates_min"])

    def test_identity_oracles_sit_in_the_random_band(self) -> None:
        for region in self.analysis.regions:
            identity = region.keyless["identity"]
            self.assertEqual(identity["text_run"], 0, region.definition.name)
            self.assertLess(identity["mips_idiom"], D.MIPS_ACCEPT_SCORE, region.definition.name)

    def test_every_segment_was_scored(self) -> None:
        for region in self.analysis.regions:
            self.assertTrue(region.keyless["scored_on"], region.definition.name)
            self.assertGreater(region.keyless["candidates"], 0)


class StructureTests(_ArtifactBacked):
    def test_pattern_a_census_and_alignment(self) -> None:
        pa = self.analysis.structure["pattern_a_image"]
        self.assertEqual(pa["occurrences"], EXPECTED["pattern_a_occurrences"])
        self.assertTrue(pa["all_16_aligned"])
        self.assertGreaterEqual(pa["runs"], 2)

    def test_block_split_matches_phase03(self) -> None:
        observed = {
            region.definition.name: region.facts["distinct_repeated"]
            for region in self.analysis.regions
        }
        for name, expected in EXPECTED["block_split"].items():
            self.assertEqual(observed[name], expected, name)

    def test_positional_chi2_sits_in_the_random_band(self) -> None:
        profiles = self.analysis.structure["positional_chi2"]
        self.assertGreaterEqual(len(profiles), 8)
        for name, profile in profiles.items():
            self.assertLess(profile["mean"], 1000, name)
            controls = profile["controls"]
            self.assertGreater(controls["synthetic_mips"]["mean"], 1000, name)
            self.assertLess(
                profile["mean"], controls["synthetic_mips"]["mean"] / 5, name
            )

    def test_ecb_cbc_ambiguity_is_recorded(self) -> None:
        note = self.analysis.structure["ecb_cbc_ambiguity"]
        self.assertIn("CBC", note)
        self.assertIn("ECB", note)


class BlockerTests(_ArtifactBacked):
    def test_blocker_count_and_ids(self) -> None:
        ids = {b["id"] for b in self.analysis.blockers}
        self.assertEqual(ids, EXPECTED["blocker_ids"])
        self.assertEqual(len(self.analysis.blockers), EXPECTED["blockers"])

    def test_region_blockers_cover_every_blocked_region(self) -> None:
        blocked = {
            region.definition.name
            for region in self.analysis.regions
            if region.classification != D.CLASS_PLAINTEXT
        }
        covered = {b["region"] for b in self.analysis.blockers}
        self.assertTrue(blocked <= covered, blocked - covered)

    def test_missing_key_and_unknown_encoding_regions(self) -> None:
        by_id: dict[str, set[str]] = {}
        for blocker in self.analysis.blockers:
            by_id.setdefault(blocker["id"], set()).add(blocker["region"])
        self.assertEqual(by_id["missing-key"], EXPECTED["missing_key_regions"])
        self.assertEqual(by_id["unknown-encoding"], EXPECTED["unknown_encoding_regions"])
        self.assertEqual(by_id["unresolved-region"], {"head-block-1"})

    def test_every_requirement_is_precise(self) -> None:
        for blocker in self.analysis.blockers:
            requirement = blocker["requirement"]
            self.assertGreater(len(requirement), 60, blocker["id"])
            self.assertIn(" ", requirement)
        # The global blockers must name their concrete remedy.
        digest = next(b for b in self.analysis.blockers if b["id"] == "digest-algorithm")
        self.assertIn("trailer CRC positive control validates", digest["requirement"])
        diff = next(b for b in self.analysis.blockers if b["id"] == "differential-sample")
        self.assertIn("v1.2.9", diff["requirement"])
        tool = next(b for b in self.analysis.blockers if b["id"] == "vendor-updater-tool")
        self.assertIn("updater", tool["requirement"])


class EvidenceTests(_ArtifactBacked):
    def test_ledger_has_ten_complete_entries(self) -> None:
        self.assertEqual(len(self.analysis.evidence), EXPECTED["evidence_entries"])
        ids = [entry["id"] for entry in self.analysis.evidence]
        self.assertEqual(ids, [f"E{n:02d}" for n in range(1, 11)])
        for entry in self.analysis.evidence:
            for field in ("offsets", "observation", "reading", "confidence", "method"):
                self.assertTrue(str(entry[field]).strip(), f"{entry['id']}:{field}")

    def test_negative_findings_are_labelled_as_such(self) -> None:
        e02 = self.analysis.evidence[1]
        self.assertIn("confirmed (negative)", e02["confidence"])
        e03 = self.analysis.evidence[2]
        self.assertIn("confirmed (negative", e03["confidence"])


class ManifestTests(_ArtifactBacked):
    def test_every_region_has_a_manifest_row(self) -> None:
        rows = self.analysis.decoded_rows()
        self.assertEqual(len(rows), EXPECTED["regions"])
        plaintext = [r for r in rows if r["transform"] == "none"]
        blocked = [r for r in rows if r["transform"] == "blocked"]
        self.assertEqual(len(plaintext), 7)
        self.assertEqual(len(blocked), 9)

    def test_no_row_claims_a_decode_without_validation(self) -> None:
        for row in self.analysis.decoded_rows():
            if row["transform"] == "decoded":
                self.assertTrue(row["validation"])
                self.assertEqual(len(row["input_sha256"]), 64)
                self.assertEqual(len(row["output_sha256"]), 64)

    def test_plaintext_rows_point_at_the_carved_copy(self) -> None:
        for row in self.analysis.decoded_rows():
            if row["transform"] == "none":
                self.assertTrue(row["output"].startswith("segments/raw/"))
                self.assertEqual(row["input_sha256"], row["output_sha256"])
                path = REPO_ROOT / row["output"]
                if path.is_file():  # carved copies are regenerable (see .gitignore)
                    import hashlib

                    self.assertEqual(
                        hashlib.sha256(path.read_bytes()).hexdigest(),
                        row["input_sha256"],
                        row["segment"],
                    )

    def test_blocked_rows_carry_their_blocker(self) -> None:
        for row in self.analysis.decoded_rows():
            if row["transform"] == "blocked":
                self.assertIn(row["blocker"], EXPECTED["blocker_ids"])
                self.assertEqual(row["output"], "")
                self.assertFalse(row["output_sha256"])


# --------------------------------------------------------------------------- #
# Serialisation and report products
# --------------------------------------------------------------------------- #


class SerialisationTests(_ArtifactBacked):
    def test_json_is_self_describing(self) -> None:
        payload = self.analysis.as_dict()
        for key in (
            "schema",
            "phase",
            "artifact",
            "summary",
            "regions",
            "digest_battery",
            "cipher_battery",
            "structure",
            "blockers",
            "decoded_manifest",
            "evidence",
            "checks",
        ):
            self.assertIn(key, payload)
        self.assertEqual(len(payload["regions"]), EXPECTED["regions"])
        self.assertEqual(len(payload["checks"]), EXPECTED["checks"])


class ReportProductTests(_ArtifactBacked):
    def test_report_states_every_exit_criterion(self) -> None:
        report = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        for needle in (
            "PHASE 04 — Recover any compression, encryption, or obfuscation layer",
            "## 1. Verdict",
            "## 2. The digest battery",
            "## 3. The known-plaintext cipher battery",
            "## 4. The keyless transform battery",
            "## 8. Blockers",
            "## 9. Verification",
            "## 10. PHASE 04 exit criteria",
            "## 11. Handoff to PHASE 05",
            "No payload decodes",
            "BLOCKED (documented)",
        ):
            self.assertIn(needle, report)

    def test_report_lists_every_blocker_id(self) -> None:
        report = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        for blocker_id in EXPECTED["blocker_ids"]:
            self.assertIn(f"`{blocker_id}`", report)

    def test_report_has_no_machine_specific_paths(self) -> None:
        report = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        self.assertNotIn("/home/", report)
        self.assertNotIn(str(REPO_ROOT), report)

    def test_report_is_deterministic(self) -> None:
        committed = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        self.assertEqual(committed, D.render_markdown(self.analysis))


class CommittedProductTests(_ArtifactBacked):
    """The committed products must still regenerate from the artifact."""

    def test_transform_pipeline_json_matches_a_fresh_analysis(self) -> None:
        committed = json.loads(
            (REPORTS / "transform-pipeline.json").read_text(encoding="utf-8")
        )
        fresh = self.analysis.as_dict()
        for key in ("schema", "artifact", "summary", "blockers", "checks"):
            self.assertEqual(committed[key], fresh[key], key)
        self.assertEqual(
            [(c["check"], c["passed"]) for c in committed["checks"]],
            [(c["check"], c["passed"]) for c in fresh["checks"]],
        )
        self.assertEqual(
            [r["name"] for r in committed["regions"]],
            [r["name"] for r in fresh["regions"]],
        )

    def test_transform_pipeline_report_is_current(self) -> None:
        committed = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        self.assertEqual(committed, D.render_markdown(self.analysis))

    def test_manifest_csv_matches_a_fresh_analysis(self) -> None:
        with open(DECODED / "manifest.csv", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        fresh = self.analysis.decoded_rows()
        self.assertEqual(len(rows), len(fresh))
        self.assertEqual([r["segment"] for r in rows], [r["segment"] for r in fresh])
        self.assertEqual(
            [r["input_sha256"] for r in rows], [r["input_sha256"] for r in fresh]
        )
        self.assertEqual([r["blocker"] for r in rows], [r["blocker"] for r in fresh])

    def test_manifest_json_traces_to_the_artifact(self) -> None:
        payload = json.loads((DECODED / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], "thdpl/decoded-manifest/v1")
        self.assertEqual(payload["phase"], "04")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(payload["rows"]), EXPECTED["regions"])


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

    def test_verify_json_passes(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["schema"], "thdpl/phase04-verify/v1")
        self.assertEqual(payload["passed"], payload["total"])
        self.assertEqual(payload["total"], EXPECTED["checks"])
        self.assertTrue(all(check["passed"] for check in payload["checks"]))

    def test_scan_writes_every_product(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("transform-pipeline.json", "transform-pipeline.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)
            for name in ("manifest.csv", "manifest.json"):
                path = DECODED / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)
            self.assertIn("18/18 passed", completed.stdout)

    def test_manifest_json_lists_every_region(self) -> None:
        completed = self._run("manifest", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["rows"]), EXPECTED["regions"])
        self.assertEqual(
            sum(1 for row in payload["rows"] if row["transform"] == "decoded"), 0
        )

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run(
            "verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
