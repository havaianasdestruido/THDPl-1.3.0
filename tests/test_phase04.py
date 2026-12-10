"""PHASE 04 tests: transform recovery, classification and the decoded ledger.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01/02/03 layering:

* **pure unit tests** over the transform helpers (entropy, block census, ECB
  anchor detection, XOR scan, permutation probes, generic CRC / digest hunt,
  printable-fraction metric) using synthetic buffers;
* **artifact tests** that re-derive every PHASE 04 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the 12 regions (7 descriptor-declared +
  5 context), the 4 ECB / 4 chained / 3 raw-structured classification, the
  cross-region PATTERN_A anchor, the descriptor-digest negatives and the
  ciphertext-only negatives -- so a re-baselined image cannot silently change
  the conclusions;
* **integration tests** that ``tools/decode_payloads scan`` regenerates
  ``reports/transform-pipeline.md`` and ``decoded/`` deterministically and that
  ``tools/decode_payloads verify`` exits zero.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import decode as D  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
DECODER = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

#: Canonical facts PHASE 04 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "regions_total": 12,
    "descriptor_declared": 7,
    "context_segments": 5,
    "ecb_regions": {"head-block-2", "config-area", "payload-1", "pre-header"},
    "chained_regions": {"payload-2", "mid-payload", "payload-3", "bulk-tail"},
    "raw_regions": {"loader-record", "metadata-block-1", "sphe-header-area"},
    "pattern_a": "556db9bb92d37f2d9464a989b6ac7902",
    "stored_digests": 7,
    "digest_standard_matches": 0,
    "fully_decrypted": 0,
}


class _ArtifactBacked(unittest.TestCase):
    """One shared analysis instance (a full scan takes a while)."""

    analysis = None
    data = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.data = ARTIFACT.read_bytes()
        cls.analysis = D.analyze(ARTIFACT)


# --------------------------------------------------------------------------- #
# Pure unit tests
# --------------------------------------------------------------------------- #

class EntropyAndCensusTests(unittest.TestCase):
    def test_entropy_of_constant_is_near_zero(self) -> None:
        self.assertLess(D.entropy(b"\x00" * 256), 1e-9)

    def test_entropy_of_uniform_random_is_near_eight(self) -> None:
        buf = bytes((i * 37 + 11) % 256 for i in range(4096))
        self.assertGreater(D.entropy(buf), 7.9)

    def test_block_census_counts_distinct_and_repeats(self) -> None:
        blk = b"ABCDEFGHIJKLMNOP" * 10 + b"Z" * 16
        c = D.block_census(blk, 16)
        self.assertEqual(c["blocks"], 11)
        self.assertEqual(c["distinct"], 2)
        self.assertEqual(c["repeated_blocks"], 1)
        self.assertEqual(c["max_repeat"], 10)

    def test_random_block_census_has_no_repeats(self) -> None:
        blk = os.urandom(8192)
        c = D.block_census(blk, 16)
        self.assertEqual(c["repeated_blocks"], 0)

    def test_find_block_offsets_find_all_occurrences(self) -> None:
        needle = b"\x01\x02\x03\x04"
        hay = needle + b"zz" + needle + b"yy" + needle
        # non-overlapping occurrences at 0, 6 and 12
        offs = D.find_block_offsets(hay, needle)
        self.assertEqual(offs, [0, 6, 12])


class EcbAnchorTests(unittest.TestCase):
    def test_anchor_spans_multiple_regions_when_blocks_repeat(self) -> None:
        block = b"0123456789ABCDEF"
        # blocks are 16-byte-aligned within each region so the aligned census catches them
        r1 = block * 3 + b"unique-data-padding-here-!" * 4
        r2 = block * 2 + b"suffix-data-fills-rest-of-this!!" * 3
        res = D.ecb_anchor({"a": r1, "b": r2})
        assert res is not None
        self.assertEqual(res["anchor_hex"], block.hex())
        self.assertEqual(res["total_occurrences"], 5)
        self.assertEqual(len(res["regions"]), 2)
        self.assertTrue(res["all_block_aligned"])

    def test_anchor_is_none_when_no_repeats(self) -> None:
        r1 = bytes((i * 7) % 256 for i in range(256))
        r2 = bytes((i * 13 + 3) % 256 for i in range(256))
        self.assertIsNone(D.ecb_anchor({"a": r1, "b": r2}))


class TransformBatteryUnitTests(unittest.TestCase):
    def test_xor_scan_finds_a_single_byte_keyed_message(self) -> None:
        msg = b"The quick brown fox jumps over the lazy dog. 1234567890"
        key = 0x2A
        encoded = bytes(b ^ key for b in msg)
        scan = D._xor_single_byte_scan(encoded)
        # the encoded message is recoverable as text under *some* single-byte key;
        # the scan must flag it (we do not require the exact key, only that a
        # non-zero transform reveals printable text).
        self.assertTrue(scan["decodes_to_text"])
        self.assertNotEqual(scan["best_key"], 0)

    def test_xor_scan_does_not_flag_random_noise(self) -> None:
        noise = os.urandom(4096)
        scan = D._xor_single_byte_scan(noise)
        self.assertFalse(scan["decodes_to_text"])

    def test_already_plaintext_is_not_a_transform_recovery(self) -> None:
        text = b"SPHE15 platform header and the TFTP upgrade URL live here."
        bat = D.transform_battery("unit", text)
        # plaintext has low entropy, so the high-entropy gate disables decode
        self.assertFalse(bat["any_transform_decoded"])

    def test_permutation_probes_leave_random_data_random(self) -> None:
        noise = bytes((i * 101 + 5) % 256 for i in range(8192))
        for probe in D._swap_probes(noise):
            self.assertFalse(probe.get("decodes"))


class DigestHuntUnitTests(unittest.TestCase):
    def test_generic_crc_reproduces_a_known_crc32(self) -> None:
        crc = D._make_crc(0x04C11DB7, 0xFFFFFFFF, True, True, 0xFFFFFFFF, 32)
        self.assertEqual(crc(b"123456789"), 0xCBF43926)

    def test_hunt_finds_a_standard_checksum_when_present(self) -> None:
        payload = b"some firmware payload bytes" * 8
        target = zlib.crc32(payload) & 0xFFFFFFFF
        res = D.hunt_digest(target, [("whole", payload)])
        self.assertEqual(res["verdict"], "MATCH")
        self.assertTrue(res["matches"])

    def test_hunt_reports_no_match_for_random_target(self) -> None:
        payload = b"fixed input bytes used for the candidate ranges" * 4
        res = D.hunt_digest(0xDEADBEEF, [("whole", payload)])
        self.assertEqual(res["verdict"], "no standard algorithm matched")
        self.assertEqual(res["matches"], [])


class PrintableFractionTests(unittest.TestCase):
    def test_high_for_ascii_text(self) -> None:
        self.assertGreaterEqual(D.printable_fraction(b"hello world 12345"), 0.9)

    def test_low_for_binary(self) -> None:
        self.assertLess(D.printable_fraction(bytes(range(256))), 0.5)


# --------------------------------------------------------------------------- #
# Artifact: region geometry and classification
# --------------------------------------------------------------------------- #

class RegionGeometryTests(_ArtifactBacked):
    def test_twelve_regions_total(self) -> None:
        self.assertEqual(len(self.analysis["regions"]), EXPECTED["regions_total"])

    def test_seven_descriptor_declared_payloads(self) -> None:
        decl = [
            r for r in self.analysis["regions"]
            if r["source"] in ("descriptor-header", "descriptor-subentry")
        ]
        self.assertEqual(len(decl), EXPECTED["descriptor_declared"])
        names = {r["name"] for r in decl}
        for n in ("payload-1", "payload-2", "payload-3", "mid-payload",
                  "bulk-tail", "pre-header", "sphe-header-area"):
            self.assertIn(n, names, n)

    def test_five_context_segments(self) -> None:
        ctx = [r for r in self.analysis["regions"] if r["source"] == "region-map"]
        self.assertEqual(len(ctx), EXPECTED["context_segments"])

    def test_regions_are_disjoint_and_in_file(self) -> None:
        spans = sorted((r["offset"], r["offset"] + r["length"]) for r in self.analysis["regions"])
        for (_, end), (start, _) in zip(spans, spans[1:]):
            self.assertLessEqual(end, start)
        self.assertGreaterEqual(spans[0][0], 0)
        self.assertLessEqual(spans[-1][1], EXPECTED["size"])


class ClassificationTests(_ArtifactBacked):
    def test_ecb_regions_are_correct(self) -> None:
        got = {
            name for name, c in self.analysis["classifications"].items()
            if c["transform_class"] == "encrypted-ECB"
        }
        self.assertEqual(got, EXPECTED["ecb_regions"])

    def test_chained_regions_are_correct(self) -> None:
        got = {
            name for name, c in self.analysis["classifications"].items()
            if c["transform_class"] == "encrypted-chained"
        }
        self.assertEqual(got, EXPECTED["chained_regions"])

    def test_raw_structured_regions_are_correct(self) -> None:
        got = {
            name for name, c in self.analysis["classifications"].items()
            if c["transform_class"] == "raw-structured"
        }
        self.assertEqual(got, EXPECTED["raw_regions"])

    def test_ecb_regions_all_contain_the_anchor(self) -> None:
        for name in EXPECTED["ecb_regions"]:
            cls = self.analysis["classifications"][name]
            self.assertTrue(cls["uses_global_anchor"], name)

    def test_chained_regions_have_no_structural_repeats(self) -> None:
        for name in EXPECTED["chained_regions"]:
            cls = self.analysis["classifications"][name]
            self.assertLessEqual(cls["block_census_16"]["max_repeat"], 3, name)

    def test_anchor_is_the_shared_pattern_a(self) -> None:
        anchor = self.analysis["anchor"]
        assert anchor is not None
        self.assertEqual(anchor["anchor_hex"], EXPECTED["pattern_a"])
        self.assertGreaterEqual(len(anchor["regions"]), 2)
        self.assertTrue(anchor["all_block_aligned"])


# --------------------------------------------------------------------------- #
# Artifact: the PHASE 04 negatives (evidence discipline)
# --------------------------------------------------------------------------- #

class TransformNegativeTests(_ArtifactBacked):
    def test_no_reversible_transform_decodes_any_payload(self) -> None:
        decoded = [
            name for name, bat in self.analysis["transform_batteries"].items()
            if bat["any_transform_decoded"]
        ]
        self.assertEqual(decoded, [], decoded)

    def test_no_standard_compressor_accepts_any_region(self) -> None:
        for name, bat in self.analysis["transform_batteries"].items():
            for d in bat["decompressors"]:
                self.assertFalse(d["accepted"], (name, d["transform"]))

    def test_standard_digest_hunt_finds_no_match(self) -> None:
        self.assertEqual(len(self.analysis["digest_hunt"]), EXPECTED["stored_digests"])
        for dh in self.analysis["digest_hunt"]:
            self.assertEqual(len(dh["matches"]), EXPECTED["digest_standard_matches"], dh["ref"])
            self.assertEqual(dh["verdict"], "no standard algorithm matched")

    def test_nothing_was_byte_decrypted_to_plaintext(self) -> None:
        self.assertEqual(self.analysis["summary"]["fully_decoded_regions"],
                         EXPECTED["fully_decrypted"])

    def test_structural_decode_is_recorded_for_ecb_regions(self) -> None:
        self.assertEqual(self.analysis["summary"]["structurally_decoded_regions"],
                         len(EXPECTED["ecb_regions"]))
        for name in EXPECTED["ecb_regions"]:
            self.assertIn(name, self.analysis["ecb_block_maps"])


class DeterminismTests(_ArtifactBacked):
    def test_analysis_is_reproducible(self) -> None:
        again = D.analyze(ARTIFACT)
        self.assertEqual(
            json.dumps(self.analysis["summary"], sort_keys=True),
            json.dumps(again["summary"], sort_keys=True),
        )


# --------------------------------------------------------------------------- #
# Integration: report + decoded products regenerate deterministically
# --------------------------------------------------------------------------- #

class ReportProductTests(unittest.TestCase):
    def test_scan_writes_the_decoded_ledger_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            proc = subprocess.run(
                [sys.executable, str(DECODER), "scan",
                 "--input", str(ARTIFACT), "--reports", str(out / "reports"),
                 "--decoded", str(out / "decoded")],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("scanned", proc.stdout)
            report = out / "reports" / "transform-pipeline.md"
            results = out / "decoded" / "transform-results.json"
            self.assertTrue(report.is_file())
            self.assertTrue(results.is_file())
            # ECB block maps present for every ECB region.
            for name in EXPECTED["ecb_regions"]:
                self.assertTrue((out / "decoded" / f"ecb-blockmap-{name}.json").is_file())
            # Digest hunt CSV present.
            self.assertTrue((out / "decoded" / "digest-hunt.csv").is_file())

    def test_scan_output_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a"
            b = Path(tmp) / "b"
            for d in (a, b):
                subprocess.run(
                    [sys.executable, str(DECODER), "scan",
                     "--input", str(ARTIFACT), "--reports", str(d / "reports"),
                     "--decoded", str(d / "decoded")],
                    capture_output=True, text=True, check=True,
                )
            ra = (a / "reports" / "transform-pipeline.md").read_text()
            rb = (b / "reports" / "transform-pipeline.md").read_text()
            self.assertEqual(ra, rb)
            ja = (a / "decoded" / "transform-results.json").read_text()
            jb = (b / "decoded" / "transform-results.json").read_text()
            self.assertEqual(ja, jb)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = REPORTS.joinpath("transform-pipeline.md").read_text()
        self.assertNotIn(str(REPO_ROOT), text)
        self.assertNotIn(str(Path.home()), text)

    def test_markdown_states_every_required_section(self) -> None:
        text = REPORTS.joinpath("transform-pipeline.md").read_text()
        for needle in (
            "PHASE 04",
            "Verdict",
            "PATTERN_A",
            "ECB",
            "descriptor",
            "digest",
            "blocked",
            "exit criteria",
        ):
            self.assertIn(needle, text, needle)

    def test_verify_subprocess_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(DECODER), "verify", "--input", str(ARTIFACT)],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PHASE 04 verification: PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
