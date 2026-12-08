"""PHASE 01 tests for byte scanning, candidate fields, and report coverage."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl.container import build_scan, render_csv, render_markdown  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "scan_image.py"


class ScannerUnitTests(unittest.TestCase):
    def test_marker_search_keeps_overlapping_matches(self) -> None:
        data = b"demo_1500@sunmedia"
        scan = build_scan(data, input_path="memory.bin", input_sha256=hashlib.sha256(data).hexdigest())
        hits = {(hit["name"], hit["offset"]) for hit in scan["markers"]}
        self.assertIn(("demo_token", 0), hits)
        self.assertIn(("sunmedia_identity", 0), hits)

    def test_long_fill_runs_obey_minimum_threshold(self) -> None:
        data = b"A" + b"\x00" * 63 + b"B" + b"\xff" * 64 + b"C"
        scan = build_scan(data, input_path="memory.bin", input_sha256="0" * 64)
        self.assertEqual([(run["start"], run["end"], run["byte"]) for run in scan["fill_runs"]], [(65, 129, "0xff")])

    def test_partition_is_gap_free_even_without_any_findings(self) -> None:
        data = b"ordinary bytes without any marker or long fill run"
        scan = build_scan(data, input_path="memory.bin", input_sha256="0" * 64)
        self.assertTrue(scan["coverage"]["gap_free"])
        self.assertEqual(scan["coverage"]["covered_bytes"], len(data))
        self.assertEqual(scan["regions"][0]["labels"], [])

    def test_header_candidate_uses_both_byte_orders_without_asserting_meaning(self) -> None:
        # Make a minimal marker/header fixture with a LE length that reaches it.
        offset = 0x80080
        data = bytearray(b"X" * (offset + 0x100))
        data[offset:offset + 6] = b"SPHE15"
        data[offset + 0x0c:offset + 0x10] = (offset - 0x80000).to_bytes(4, "little")
        scan = build_scan(bytes(data), input_path="fixture.bin", input_sha256="0" * 64)
        relation = scan["candidate_payload_relationship"]
        self.assertTrue(relation["little_endian_reaches_header"])
        self.assertFalse(relation["big_endian_reaches_header"])
        self.assertIn("hypotheses", relation["assessment"])
        self.assertEqual(scan["header"]["start"], offset)

    def test_csv_and_markdown_are_renderable(self) -> None:
        data = b"SPHE15" + b"\xff" * 80
        scan = build_scan(data, input_path="fixture.bin", input_sha256="0" * 64)
        self.assertIn("start,end_exclusive,length", render_csv(scan))
        self.assertIn("PHASE 01", render_markdown(scan))


class RealArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        data = ARTIFACT.read_bytes()
        cls.scan = build_scan(
            data,
            input_path="bin/TroyHDPlatinum_v1_3_0.bin",
            input_sha256=hashlib.sha256(data).hexdigest(),
        )

    def test_real_marker_offsets_and_occurrences(self) -> None:
        offsets: dict[str, list[int]] = {}
        for hit in self.scan["markers"]:
            offsets.setdefault(hit["name"], []).append(hit["offset"])
        self.assertEqual(offsets["sphe15"], [0xCBA000])
        self.assertEqual(offsets["upgrade_uri"], [0x7F01E, 0xCBA102])
        self.assertEqual(offsets["footer_ascii"], [0xCBC008])

    def test_candidate_length_arithmetic_and_metadata_copy(self) -> None:
        relation = self.scan["candidate_payload_relationship"]
        self.assertEqual(relation["little_endian_length_hex"], "0x00c3a000")
        self.assertTrue(relation["little_endian_reaches_header"])
        metadata = self.scan["metadata_comparison"]
        self.assertTrue(metadata["same_length"])
        self.assertTrue(metadata["byte_identical"])
        self.assertEqual(len(metadata["fields"]), 4)
        timestamp = self.scan["header"]["candidate_timestamp"]
        self.assertTrue(timestamp["calendar_fields_valid"])
        self.assertEqual(timestamp["candidate_fields"]["year"], 2025)
        self.assertFalse(self.scan["checksum_analysis"]["observed_words"]["header_plus_0x08"]["matches_tested_crc32"])
        self.assertIn("visual_map", self.scan)

    def test_real_image_partition_has_exact_contiguous_coverage(self) -> None:
        regions = self.scan["regions"]
        self.assertTrue(self.scan["coverage"]["gap_free"])
        self.assertEqual(regions[0]["start"], 0)
        self.assertEqual(regions[-1]["end"], self.scan["input"]["size_bytes"])
        for left, right in zip(regions, regions[1:]):
            self.assertEqual(left["end"], right["start"])
        self.assertGreaterEqual(len(self.scan["fill_runs"]), 1)

    def test_cli_fails_clearly_for_missing_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.bin"
            completed = subprocess.run(
                [sys.executable, str(SCANNER), "--input", str(missing), "--output-dir", tmp],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("not found", completed.stderr.lower())

    def test_cli_creates_three_reports_for_explicit_input_without_modifying_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "fixture.bin"
            source.write_bytes(b"SPHE15" + b"\x00" * 80)
            before = (hashlib.sha256(source.read_bytes()).hexdigest(), source.stat().st_mode)
            output = Path(tmp) / "out"
            completed = subprocess.run(
                [sys.executable, str(SCANNER), "--input", str(source), "--output-dir", str(output)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(set(path.name for path in output.iterdir()), {
                "region-map.json", "region-map.csv", "container-format.md"
            })
            document = json.loads((output / "region-map.json").read_text())
            self.assertEqual(document["input"]["size_bytes"], source.stat().st_size)
            after = (hashlib.sha256(source.read_bytes()).hexdigest(), source.stat().st_mode)
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
