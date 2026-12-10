"""PHASE 04 tests: transform pipeline, validation oracles and products.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the earlier phases:

* **pure unit tests** over the new primitives (FIPS-197 AES vectors, XOR/swap
  helpers, checksum known-answer oracle, MIPS plausibility metric, block
  dictionary round trip, differential comparison) with positive controls so a
  negative result on the real image is meaningful;
* **artifact tests** that re-derive every PHASE 04 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the 16 classifications, 105 repeated
  blocks, 1,064 zero-block candidates, every failed oracle and the blocked
  ledger -- so a re-baselined image cannot silently change the conclusions;
* **integration tests** that the committed reports and ``decoded/`` products
  regenerate byte-for-byte, and that the CLI still verifies cleanly.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import aes, transform as T  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

#: Canonical facts PHASE 04 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "segments": 16,
    "decoded_structures": 7,
    "blocked_regions": 9,
    "codebook": 105,
    "repeated_occurrences": 1598,
    "pattern_a": 1064,
    "decoder_probes": 552,
    "simple_probes": 7002,
    "checksum_probes": 1820,
    "aes_encryptions": 1647,
    "outputs": 5,
    "checks": 19,
}

_ANALYSIS: T.TransformAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> T.TransformAnalysis:
    """One shared analysis instance (a full scan takes ~20 s)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = T.TransformAnalysis(
            data=_DATA, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _ANALYSIS


def _data() -> bytes:
    _analysis()
    assert _DATA is not None
    return _DATA


def _segment(name: str, offset: int, length: int, **extra: object) -> SimpleNamespace:
    values = {
        "name": name, "offset": offset, "length": length, "end": offset + length,
        "unpacked": None, "load_addr": None,
    }
    values.update(extra)
    return SimpleNamespace(**values)


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()
        cls.data = _data()


# --------------------------------------------------------------------------- #
# Pure primitives
# --------------------------------------------------------------------------- #


class AesPrimitiveTests(unittest.TestCase):
    def test_fips197_vectors(self) -> None:
        for key, plaintext, ciphertext in aes.nist_vectors():
            with self.subTest(bits=len(key) * 8):
                self.assertEqual(aes.encrypt_block(plaintext, key), ciphertext)

    def test_key_expansion_round_counts(self) -> None:
        for size, rounds in ((16, 10), (24, 12), (32, 14)):
            words, actual = aes.key_expansion(bytes(size))
            self.assertEqual(actual, rounds)
            self.assertEqual(len(words), 4 * (rounds + 1))
            self.assertTrue(all(len(word) == 4 for word in words))

    def test_invalid_lengths_raise(self) -> None:
        with self.assertRaises(ValueError):
            aes.encrypt_block(b"\x00" * 15, b"\x00" * 16)
        with self.assertRaises(ValueError):
            aes.encrypt_block(b"\x00" * 16, b"\x00" * 17)

    def test_key_probe_positive_control(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        target = aes.encrypt_block(b"\x00" * 16, key)
        matches, modes = T.aes_key_probe(
            [("known", key)], target, {"ecb/zero-iv": b"\x00" * 16}
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["key_hex"], key.hex())
        self.assertEqual(list(modes), ["ecb/zero-iv"])


class TransformHelperTests(unittest.TestCase):
    def test_xor_repeating_is_involutive_and_phase_aligned(self) -> None:
        blob = bytes(range(64))
        key = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        once = T.xor_repeating(blob, key)
        self.assertEqual(T.xor_repeating(once, key), blob)
        self.assertEqual(once[:16], bytes(a ^ b for a, b in zip(blob[:16], key)))
        self.assertEqual(once[16:32], bytes(a ^ b for a, b in zip(blob[16:32], key)))

    def test_swaps_are_involutive_and_preserve_odd_tails(self) -> None:
        blob = bytes(range(37))
        self.assertEqual(T.swap16(T.swap16(blob)), blob)
        self.assertEqual(T.swap32(T.swap32(blob)), blob)
        self.assertEqual(T.swap16(blob)[-1], blob[-1])
        self.assertEqual(T.swap32(blob)[-1], blob[-1])

    def test_transform_generator_counts(self) -> None:
        checksum = list(T.checksum_transforms(b""))
        simple = list(T.simple_transforms(b""))
        self.assertEqual(len(checksum), 260)
        self.assertEqual(len(simple), 778)
        self.assertEqual(checksum[0][0], "identity")
        self.assertEqual({row[0] for row in simple} >= {"xor8", "add8", "rotl8", "swap32"}, True)

    def test_digest_variants_known_values(self) -> None:
        values = T.digest_variants(b"123456789")
        self.assertEqual(values["crc32"], 0xCBF43926)
        self.assertEqual(values["adler32"], 0x091E01DE)
        self.assertEqual(values["sum32"], sum(b"123456789"))

    def test_checksum_oracle_positive_control(self) -> None:
        blob = bytes(range(256)) * 4
        key = 0x5A
        encoded = bytes(byte ^ key for byte in blob)
        target = zlib.crc32(encoded) & 0xFFFFFFFF
        result = T.checksum_oracle_scan(blob, [_segment("payload-1", 0, len(blob))], [target])
        self.assertTrue(
            any(
                match["algorithm"] == "crc32" and match["parameters"] == "0x5A"
                for match in result["matches"]
            ),
            "the oracle must recover a deliberately planted XOR key",
        )

    def test_mips_profile_distinguishes_code_from_random(self) -> None:
        code = (b"\xe8\xff\xbd\x27" + b"\x08\x00\xe0\x03") * 64
        randomish = bytes(range(256)) * 2
        code_profile = T._mips_profile(code)
        random_profile = T._mips_profile(randomish)
        self.assertGreater(code_profile["high_byte_lt_0x40"], 0.7)
        self.assertGreaterEqual(code_profile["prologues"], 4)
        self.assertLess(random_profile["high_byte_lt_0x40"], 0.4)

    def test_simple_probe_positive_control(self) -> None:
        text = b"The quick brown fox jumps over the lazy dog. " * 4
        blob = bytes(byte ^ 0x5A for byte in text)
        result = T.simple_transform_probes(blob, [_segment("head-block-1", 0, len(blob))])
        self.assertTrue(
            any(row["transform"] == "xor8" and row["parameters"] == "0x5A" for row in result["accepted"]),
            "the structural oracle must accept a real XOR-encoded text",
        )

    def test_decoder_probe_positive_control(self) -> None:
        text = b"PHASE04 validation oracle: a real zlib stream. " * 100
        blob = zlib.compress(text)
        result = T.standard_decoder_probes(
            blob, [_segment("payload-1", 0, len(blob), unpacked=len(text))]
        )
        self.assertTrue(any(row["decoder"] == "zlib" and row["accepted"] for row in result["accepted"]))

    def test_block_dictionary_round_trip_on_synthetic_buffer(self) -> None:
        # Distinct, non-periodic 16-byte blocks: a run of one block must not
        # also contain the same value at unaligned byte offsets.
        a, b, c = bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 48))
        blob = a * 5 + c + b * 3 + c * 2 + b"tail"
        segment = _segment("payload-1", 0, len(blob))
        layer = T.block_layer(blob, [segment])
        self.assertTrue(layer.roundtrip_ok)
        self.assertEqual(layer.total_blocks, 11)
        self.assertEqual(len(layer.codebook), 3)
        self.assertEqual(layer.unaligned_in_encoded, 0)
        self.assertEqual(layer.repeated_occurrences, 11)

    def test_zero_block_map_detects_unaligned_occurrences(self) -> None:
        blob = b"\x00" * 3 + T.PATTERN_A + b"\x00" * 16 + T.PATTERN_A
        result = T.zero_block_map(blob, [_segment("payload-1", 0, len(blob))])
        self.assertEqual(result["occurrences"], 2)
        self.assertFalse(result["all_16_byte_aligned"])

    def test_candidate_keys_are_valid_aes_lengths(self) -> None:
        keys = T.candidate_keys(b"\x00" * 0x100)
        self.assertTrue(keys)
        self.assertTrue(all(len(key) in (16, 24, 32) for _, key in keys))
        self.assertIn(b"\x00" * 16, [key for _, key in keys])

    def test_compare_images_positive_control(self) -> None:
        primary = bytes(range(256)) * 8
        reference = bytearray(primary)
        reference[100] ^= 0xFF
        reference[300] ^= 0xFF
        segments = [
            _segment("payload-1", 0, 1024),
            _segment("bulk-tail", 1024, 1024),
        ]
        report = T.compare_images(primary, bytes(reference), segments)
        self.assertEqual(int(str(report["common_prefix"]), 16), 100)
        self.assertFalse(report["per_segment"][0]["identical"])
        self.assertGreater(report["per_segment"][0]["changed_16byte_blocks"], 0)
        self.assertEqual(report["primary"]["size"], len(primary))
        self.assertEqual(report["reference"]["sha256"], hashlib.sha256(bytes(reference)).hexdigest())


# --------------------------------------------------------------------------- #
# Artifact-backed claims
# --------------------------------------------------------------------------- #


class ArtifactClassificationTests(_ArtifactBacked):
    def test_every_segment_is_classified(self) -> None:
        self.assertEqual(len(self.analysis.regions), EXPECTED["segments"])
        decoded = [r for r in self.analysis.regions if r.status.startswith("decoded")]
        blocked = [r for r in self.analysis.regions if r.status == "blocked"]
        self.assertEqual(len(decoded), EXPECTED["decoded_structures"])
        self.assertEqual(len(blocked), EXPECTED["blocked_regions"])
        self.assertEqual(
            {r.name for r in blocked}, set(T.ENCODED_SEGMENTS)
        )

    def test_plaintext_structures_validate(self) -> None:
        self.assertTrue(all(check["passed"] for check in self.analysis.validation.values()))
        self.assertEqual(len(self.analysis.validation), 5)
        trailer = self.analysis.structures["container_trailer"]
        self.assertTrue(trailer["verified"])
        metadata = self.analysis.structures["metadata_tlv_records"]
        self.assertEqual(len(metadata), 2)
        self.assertEqual(metadata[0]["body_sha256"], metadata[1]["body_sha256"])
        self.assertEqual(self.analysis.structures["loader_record"]["build_stamp_hex"],
                         self.analysis.structures["sphe15_header"]["build_stamp_hex"])

    def test_block_layer_census(self) -> None:
        layer = self.analysis.block_layer
        self.assertEqual(len(layer.codebook), EXPECTED["codebook"])
        self.assertEqual(layer.repeated_occurrences, EXPECTED["repeated_occurrences"])
        self.assertEqual(layer.unaligned_in_encoded, 0)
        self.assertTrue(layer.roundtrip_ok)
        self.assertLess(float(layer.random_expectation), 1e-20)
        self.assertTrue(all(row["aligned"] for row in layer.codebook))
        self.assertEqual(len(layer.symbol_rows), len(T.BLOCK_REGIONS))

    def test_zero_block_candidate_map(self) -> None:
        zero = self.analysis.zero_map
        self.assertEqual(zero["occurrences"], EXPECTED["pattern_a"])
        self.assertTrue(zero["all_16_byte_aligned"])
        self.assertEqual(set(zero["by_region"]), set(T.BLOCK_REGIONS))
        self.assertEqual(sum(zero["by_region"].values()), EXPECTED["pattern_a"])

    def test_standard_decoder_negative(self) -> None:
        probes = self.analysis.decoders
        self.assertEqual(probes["attempts"], EXPECTED["decoder_probes"])
        self.assertEqual(probes["accepted"], [])
        for row in probes["non_rejecting_probes"]:
            self.assertLess(row["output_size"], T.MIN_DECODED_BYTES)
            self.assertFalse(row["accepted"])

    def test_simple_transform_negative(self) -> None:
        probes = self.analysis.simple
        self.assertEqual(
            probes["transforms_per_segment"] * probes["segments_tested"], EXPECTED["simple_probes"]
        )
        self.assertEqual(probes["accepted"], [])
        # XOR with PATTERN_A inflates the MIPS high-byte ratio on pre-header by
        # zeroing the known blocks; the prologue guard must reject it.
        self.assertTrue(probes["notable_rejections"])
        self.assertTrue(all(row["prologues"] == 0 for row in probes["notable_rejections"]))

    def test_checksum_oracle_negative(self) -> None:
        oracle = self.analysis.checksum
        self.assertEqual(oracle["probes"], EXPECTED["checksum_probes"])
        self.assertEqual(oracle["matches"], [])
        self.assertEqual(oracle["payloads_tested"], len(T.PAYLOAD_SEGMENTS))
        self.assertEqual(oracle["transforms_per_payload"], 260)
        # Duplicate zero-valued empty-slot digests and the trailer CRC collapse
        # into one set of known-answer values.
        self.assertEqual(len(oracle["stored_digest_fields"]), 9)

    def test_aes_key_census_negative(self) -> None:
        census = self.analysis.aes
        self.assertEqual(census["encryptions"], EXPECTED["aes_encryptions"])
        self.assertEqual(census["matches"], [])
        self.assertEqual(census["key_lengths"], [16, 24, 32])
        self.assertIn("single known plaintext", census["limitation"])

    def test_blocked_regions_have_precise_requirement(self) -> None:
        blocked = self.analysis.blocked
        self.assertEqual(len(blocked), EXPECTED["blocked_regions"])
        for row in blocked:
            self.assertIn("block-cipher key", row["remaining_requirement"])
            self.assertIn("digest algorithm", row["remaining_requirement"])
            self.assertIn("probes_failed", row)

    def test_decoded_outputs_are_honest(self) -> None:
        outputs = self.analysis.outputs
        self.assertEqual(len(outputs), EXPECTED["outputs"])
        for row in outputs:
            self.assertEqual(row["input_sha256"], EXPECTED["sha256"])
            self.assertTrue(row["validation"])
            self.assertIn("not decryption", row["claim"])
            self.assertEqual(len(row["output_sha256"]), 64)

    def test_differential_attempt_is_documented(self) -> None:
        status = self.analysis.differential
        self.assertEqual(status["status"], "blocked")
        self.assertIn("v1.2.9", status["reference_version"])
        self.assertIn("vitordasani.com", status["reference_zip_url"])
        self.assertIn("--reference", status["tooling"])

    def test_evidence_ledger(self) -> None:
        self.assertEqual(len(self.analysis.evidence), 7)
        for row in self.analysis.evidence:
            self.assertTrue(row["offset"])
            self.assertTrue(row["observation"])
            self.assertTrue(row["hypothesis"])
            self.assertTrue(row["confidence"])
            self.assertTrue(row["reproduce"])

    def test_transform_attempt_table(self) -> None:
        self.assertEqual(len(self.analysis.attempts), 7)
        self.assertEqual(
            sum(1 for row in self.analysis.attempts if row["accepted"] == 0), 5
        )
        self.assertEqual(self.analysis.attempts[0]["accepted"], 7)

    def test_summary_and_checks(self) -> None:
        summary = self.analysis.summary()
        for key in ("segments", "blocked_regions", "distinct_repeated_blocks",
                    "pattern_a_occurrences", "decoder_probes", "checksum_oracle_probes",
                    "aes_key_encryptions"):
            self.assertIn(key, summary)
        self.assertEqual(summary["checks_passed"], summary["checks_total"])
        self.assertEqual(summary["checks_total"], EXPECTED["checks"])
        self.assertTrue(all(check["passed"] for check in self.analysis.checks()))

    def test_exit_criteria_all_pass(self) -> None:
        criteria = self.analysis.as_dict()["exit_criteria"]
        self.assertTrue(all(row["status"] == "PASS" for row in criteria.values()))


class ReportTests(_ArtifactBacked):
    def test_markdown_states_the_negative_verdict(self) -> None:
        text = T.render_markdown(self.analysis)
        for needle in (
            "PHASE 04",
            "No encrypted payload was converted to plaintext",
            "Verdict",
            "block dictionary",
            "Blocked regions",
            "differential",
            "known-answer",
            "AES weak-key census",
            "not a decryption",
            "PHASE 05",
        ):
            self.assertIn(needle, text)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = T.render_markdown(self.analysis)
        self.assertNotIn(str(REPO_ROOT), text)
        self.assertNotIn(str(Path.home()), text)

    def test_markdown_is_deterministic(self) -> None:
        self.assertEqual(T.render_markdown(self.analysis), T.render_markdown(self.analysis))

    def test_as_dict_is_json_serialisable(self) -> None:
        payload = self.analysis.as_dict()
        self.assertEqual(payload["schema"], T.SCHEMA)
        self.assertEqual(payload["phase"], "04")
        json.dumps(payload)


# --------------------------------------------------------------------------- #
# Committed products
# --------------------------------------------------------------------------- #


class CommittedProductTests(_ArtifactBacked):
    def test_pipeline_json_matches_a_fresh_scan(self) -> None:
        committed = json.loads((REPORTS / "transform-pipeline.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        for key in (
            "artifact", "summary", "regions", "structural_validation", "block_layer",
            "zero_block_map", "checksum_oracle", "decoder_probes", "simple_transform_probes",
            "aes_key_census", "differential", "transform_attempts", "decoded_outputs",
            "blocked_regions", "evidence", "checks", "exit_criteria",
        ):
            self.assertEqual(committed[key], fresh[key], key)

    def test_pipeline_report_is_current(self) -> None:
        committed = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        self.assertEqual(committed, T.render_markdown(self.analysis))

    def test_decoded_manifest_csv_matches_a_fresh_analysis(self) -> None:
        with open(DECODED / "manifest.csv", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), len(self.analysis.outputs))
        self.assertEqual([r["output"] for r in rows], [r["output"] for r in self.analysis.outputs])
        self.assertEqual([r["output_sha256"] for r in rows], [r["output_sha256"] for r in self.analysis.outputs])

    def test_decoded_manifest_json_traces_to_the_artifact(self) -> None:
        payload = json.loads((DECODED / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], "thdpl/decoded-manifest/v1")
        self.assertEqual(payload["phase"], "04")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(payload["outputs"]), EXPECTED["outputs"])

    def test_every_decoded_file_matches_its_manifest_hash(self) -> None:
        payload = json.loads((DECODED / "manifest.json").read_text(encoding="utf-8"))
        for record in payload["outputs"]:
            path = REPO_ROOT / record["output"]
            if not path.is_file():
                # block-unique.bin is a generated binary (see .gitignore); when
                # present it must still match the manifest exactly.
                continue
            data = path.read_bytes()
            self.assertEqual(len(data), int(record["output_size"]), path.name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), record["output_sha256"], path.name)
            self.assertEqual(data, self.analysis.decoded_files[record["output"]], path.name)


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
            report_dir = Path(tmp) / "reports"
            decoded_out = Path(tmp) / "decoded"
            completed = self._run(
                "scan", "--no-log", "--out-dir", str(report_dir), "--decoded-dir", str(decoded_out)
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("transform-pipeline.json", "transform-pipeline.md"):
                self.assertTrue((report_dir / name).is_file(), name)
            self.assertEqual(
                {p.name for p in decoded_out.iterdir()},
                {Path(name).name for name in self.analysis.decoded_files},
            )
            self.assertEqual(
                (report_dir / "transform-pipeline.md").read_text(encoding="utf-8"),
                T.render_markdown(self.analysis),
            )

    def test_blocked_lists_nine_regions(self) -> None:
        completed = self._run("blocked")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("bulk-tail", completed.stdout)
        self.assertIn("Remaining requirement", completed.stdout)

    def test_diff_accepts_a_supplied_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reference = Path(tmp) / "sibling.bin"
            small = bytearray(_data()[:4096])
            small[100] ^= 0xFF
            reference.write_bytes(small)
            out = Path(tmp) / "diff.json"
            completed = self._run("diff", "--reference", str(reference), "--out", str(out))
            self.assertEqual(completed.returncode, 0, completed.stderr)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["primary"]["sha256"], EXPECTED["sha256"])
            self.assertEqual(payload["reference"]["size"], 4096)
            self.assertEqual(int(payload["common_prefix"], 16), 100)
            self.assertEqual(payload["differential_status"]["status"], "blocked")

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
