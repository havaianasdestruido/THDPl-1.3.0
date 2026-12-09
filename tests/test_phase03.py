"""Regression tests for PHASE 03 signature fingerprinting and byte-preserving carves."""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "carve_segments"
IMAGE = ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
REPORT = ROOT / "reports" / "signature-scan.json"
MANIFEST = ROOT / "segments" / "manifest.csv"
RAW = ROOT / "segments" / "raw"


class Phase03Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads(REPORT.read_text(encoding="utf-8"))
        cls.data = IMAGE.read_bytes()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(TOOL), *args], cwd=ROOT,
                              text=True, capture_output=True, timeout=300)

    def test_report_traces_to_baselined_input_and_scans_full_image(self):
        self.assertEqual(self.result["schema"], "thdpl/signature-scan/v1")
        self.assertEqual(self.result["artifact"]["path"], "bin/TroyHDPlatinum_v1_3_0.bin")
        self.assertNotIn(str(ROOT), json.dumps(self.result))
        self.assertEqual(self.result["artifact"]["size"], len(self.data))
        self.assertEqual(self.result["artifact"]["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertTrue(self.result["coverage"]["whole_file_scanned"])
        self.assertEqual(self.result["coverage"]["source_bytes"], len(self.data))
        self.assertGreaterEqual(self.result["coverage"]["candidate_ranges_scanned"], 1)

    def test_signature_hits_are_validated_length_candidates_and_known_anchors(self):
        self.assertEqual(self.result["signatures"]["catalog_count"],
                         self.result["signatures"]["scanned_pattern_count"] +
                         len(self.result["signatures"]["excluded_short_patterns"]))
        self.assertTrue(all(len(bytes.fromhex(h["signature_hex"])) >= 4
                            for h in self.result["signatures"]["hits"]))
        anchors = {(h["signature"], h["offset"]) for h in self.result["signatures"]["hits"]}
        self.assertIn(("SPHE15", 0xCBA000), anchors)
        self.assertIn(("!BCV trailer marker", 0xCBC008), anchors)

    def test_entropy_is_windowed_and_explicitly_ambiguous(self):
        entropy = self.result["entropy"]
        self.assertEqual(entropy["window_bytes"], 4096)
        self.assertGreater(len(entropy["windows"]), 1000)
        self.assertIn("ambiguous", self.result["fingerprint_note"])

    def test_strings_and_analysis_dimensions_are_reported(self):
        self.assertIn("ascii_count", self.result["strings"])
        self.assertIn("utf16_count", self.result["strings"])
        notable = {item["text"] for item in self.result["strings"]["notable_firmware_strings"]}
        self.assertIn("tftp://cdtftp01/user name/rom_net_upgrade.bin", notable)
        self.assertIn("demo_1500@sunmedia", notable)
        self.assertEqual(set(self.result["alignment"]), {"16", "512", "4096", "65536"})
        self.assertGreaterEqual(len(self.result["pointer_heuristics"]), 1)
        self.assertGreaterEqual(len(self.result["repeated_16_byte_blocks"]), 1)
        self.assertEqual(self.result["known_layout_comparison"]["observed_descriptor_count"], 3)
        self.assertFalse(self.result["known_layout_comparison"]["known_good_same-board_comparison_sample"])

    def test_every_decoder_or_transform_attempt_is_explicit_and_unvalidated(self):
        trials = self.result["decoder_trials"]
        self.assertTrue(trials)
        self.assertTrue(all("decoder" in t and "result" in t and "reason" in t for t in trials))
        self.assertFalse(any(t["accepted"] for t in trials))
        names = {t["decoder"] for t in trials}
        for name in ("gzip", "zlib", "raw-deflate", "bzip2", "xz", "lzma-alone",
                     "lzma-auto", "lz4", "custom block compression", "byte-reversed", "swap-16-bit-byte-order",
                     "swap-32-bit-word-order", "xor-ff", "xor-aa", "xor-55"):
            self.assertIn(name, names)

    def test_manifest_carves_match_source_byte_for_byte(self):
        with MANIFEST.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        expected = [r for r in self.result["regions"]]
        self.assertEqual(len(rows), len(expected))
        self.assertGreater(sum(int(r["output_size"]) for r in rows), 1_000_000)
        for row in rows:
            start, length = int(row["source_offset_dec"]), int(row["source_length_dec"])
            blob = (ROOT / row["output_path"]).read_bytes()
            self.assertEqual(len(blob), length)
            self.assertEqual(blob, self.data[start:start + length], row["segment"])
            self.assertEqual(hashlib.sha256(blob).hexdigest(), row["output_sha256"])
            self.assertEqual(row["transform"], "identity")
            self.assertIn("unresolved", row["format_validation"])

    def test_verify_cli_passes(self):
        completed = self.run_cli("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_scan_regenerates_both_reports_deterministically(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            completed = self.run_cli("scan", "--out-dir", tmp)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("signature-scan.json", "signature-scan.md"):
                self.assertEqual((Path(tmp) / name).read_bytes(), (ROOT / "reports" / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
