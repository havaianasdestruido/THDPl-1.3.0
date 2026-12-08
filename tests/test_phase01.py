"""PHASE 01 tests: container parse / byte-accurate region map.

Run with standard library only:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import csv
import json
import pathlib
import struct
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import artifact as art
from thdpl.scan import scan_image
from thdpl.container import decode_sphe_header

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCAN_JSON = REPO_ROOT / "reports" / "scan.json"
REGION_JSON = REPO_ROOT / "reports" / "region-map.json"
REGION_CSV = REPO_ROOT / "reports" / "region-map.csv"
CONTAINER_MD = REPO_ROOT / "reports" / "container-format.md"
SCAN_CLI = REPO_ROOT / "tools" / "scan_image"


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARTIFACT.is_file():
            raise unittest.SkipTest("artifact missing")
        cls.data = ARTIFACT.read_bytes()
        cls.report = scan_image(ARTIFACT)

    def test_sphe15_marker_present_once_at_expected_offset(self):
        hits = [m for m in self.report.markers if m["name"] == "SPHE15"]
        # scan_image stores markers as dicts after conversion; in-memory report is dict
        # But ScanTests uses scan_image return which is ScanReport with dict markers
        # Adjust for both forms
        if hits and isinstance(hits[0], dict):
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["offset"], 0xCBA000)
            self.assertEqual(hits[0]["offset_hex"], "0xcba000")
        else:
            # dataclass form
            self.assertEqual(len(hits), 1)

    def test_upgrade_strings_found_twice(self):
        tftp = [m for m in self.report.markers if m["name"] == "tftp://"]
        # Should be 2 occurrences (one per metadata copy)
        self.assertEqual(len(tftp), 2)
        self.assertEqual(tftp[0]["offset"], 0x7F01E)
        self.assertEqual(tftp[1]["offset"], 0xCBA102)

    def test_demo_1500_variants(self):
        demo = [m for m in self.report.markers if m["name"] == "demo_1500"]
        # 4 hits: 2 per copy (demo_1500 appears twice per copy, but our marker list counts each occurrence)
        # Actually we have demo_1500 at 0x7F04c, 0x7F056, 0xCBA130, 0xCBA13A = 4
        self.assertEqual(len(demo), 4)
        demo_sun = [m for m in self.report.markers if m["name"] == "demo_1500@sunmedia"]
        self.assertEqual(len(demo_sun), 2)

    def test_ff_and_zero_runs_counts(self):
        # 12 FF runs >=16 as documented in container-format.md
        self.assertEqual(len(self.report.runs_ff), 12)
        # Check largest run
        largest = max(self.report.runs_ff, key=lambda r: r["length"] if isinstance(r, dict) else r.length)
        if isinstance(largest, dict):
            self.assertEqual(largest["offset"], 0x54AF8)
            self.assertEqual(largest["length"], 0x2A524)
            self.assertEqual(largest["end"], 0x7F01C)
        # At least 2 long zero runs
        long_zero = [r for r in self.report.runs_zero if (r["length"] if isinstance(r, dict) else r.length) >= 64]
        self.assertGreaterEqual(len(long_zero), 3)
        # Specific zero runs from PLAN.md
        zero_offsets = {r["offset"] if isinstance(r, dict) else r.offset for r in self.report.runs_zero}
        self.assertIn(0x000318, zero_offsets)
        self.assertIn(0x005CD0, zero_offsets)
        self.assertIn(0xCBA064, zero_offsets)

    def test_length_field_both_endian_tested(self):
        hdr = self.report.header_decode
        lh = hdr["length_hypothesis"]
        self.assertEqual(lh["le_value"], 0x00C3A000)
        self.assertEqual(lh["be_value"], 0x00A0C300)
        self.assertTrue(lh["le_matches_distance"])
        self.assertFalse(lh["be_matches_distance"])
        self.assertEqual(lh["confidence"], "confirmed")

    def test_trailer_crc_validated(self):
        hdr = self.report.header_decode
        crc = hdr["trailer_crc"]
        self.assertTrue(crc["matches_be"])
        self.assertFalse(crc["matches_le"])
        self.assertEqual(crc["confidence"], "confirmed")
        # Directly compute
        import binascii
        expected = binascii.crc32(self.data[0:0xCBC000]) & 0xFFFFFFFF
        self.assertEqual(expected, 0x53EF35DD)
        self.assertEqual(crc["crc32_file_without_trailer"], expected)

    def test_metadata_copies_field_by_field(self):
        copies = self.report.metadata_copies
        comp = self.report.metadata_comparison
        self.assertEqual(len(copies), 2)
        # Strings identical
        self.assertTrue(comp["tftp_identical"])
        self.assertTrue(comp["demo1_identical"])
        self.assertTrue(comp["demo2_identical"])
        self.assertTrue(comp["prefix_differs"])
        # Prefix lengths differ: 2 vs 6
        if isinstance(copies[0], dict):
            self.assertEqual(copies[0]["prefix_len"], 2)
            self.assertEqual(copies[1]["prefix_len"], 6)
            self.assertEqual(copies[0]["tftp_string"], "tftp://cdtftp01/user name/rom_net_upgrade.bin")
            self.assertEqual(copies[1]["tftp_string"], "tftp://cdtftp01/user name/rom_net_upgrade.bin")

    def test_region_map_covers_every_offset(self):
        regions = self.report.regions
        # Convert dict form if needed
        if regions and isinstance(regions[0], dict):
            starts = [r["start"] for r in regions]
            ends = [r["end"] for r in regions]
            sizes = [r["size"] for r in regions]
        else:
            starts = [r.start for r in regions]
            ends = [r.end for r in regions]
            sizes = [r.size for r in regions]
        self.assertEqual(len(regions), 30)
        self.assertEqual(starts[0], 0)
        self.assertEqual(ends[-1], len(self.data))
        self.assertEqual(sum(sizes), len(self.data))
        # No gaps
        for i in range(len(regions) - 1):
            self.assertEqual(ends[i], starts[i + 1], f"gap between {regions[i]} and {regions[i+1]}")
        # Uncovered 0
        self.assertEqual(self.report.coverage["uncovered"], 0)

    def test_no_label_decrypted_without_validation(self):
        # Ensure no region is labelled decrypted/decompressed without evidence
        for r in self.report.regions:
            desc = r["description"] if isinstance(r, dict) else r.description
            # Should not claim decrypted without checksum
            self.assertNotIn("decrypted", desc.lower())
            self.assertNotIn("decompressed", desc.lower())


class ReportArtifactTests(unittest.TestCase):
    def test_scan_json_present_and_valid(self):
        self.assertTrue(SCAN_JSON.is_file(), "run: python3 tools/scan_image")
        data = json.loads(SCAN_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "thdpl/scan/v1")
        self.assertEqual(data["coverage"]["uncovered"], 0)
        self.assertEqual(data["artifact"]["sha256"], art.digests(ARTIFACT)["sha256"])

    def test_region_map_json_present_and_parseable(self):
        self.assertTrue(REGION_JSON.is_file())
        data = json.loads(REGION_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "thdpl/region-map/v1")
        self.assertEqual(len(data["regions"]), 30)
        self.assertEqual(data["coverage"]["file_size"], len(ARTIFACT.read_bytes()))

    def test_region_map_csv_present_and_matches_json(self):
        self.assertTrue(REGION_CSV.is_file())
        with open(REGION_CSV, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 30)
        # CSV start_hex should match JSON
        jdata = json.loads(REGION_JSON.read_text(encoding="utf-8"))
        for csv_row, json_reg in zip(rows, jdata["regions"]):
            self.assertEqual(csv_row["start_hex"], json_reg["start_hex"])
            self.assertEqual(int(csv_row["size"]), json_reg["size"])

    def test_container_format_md_present_and_contains_required_sections(self):
        self.assertTrue(CONTAINER_MD.is_file())
        text = CONTAINER_MD.read_text(encoding="utf-8")
        for phrase in [
            "SPHE15",
            "0x00C3A000",
            "CRC32",
            "tftp://cdtftp01",
            "byte-accurate",
            "Exit criteria",
            "Visual region map",
        ]:
            self.assertIn(phrase, text)

    def test_reports_contain_no_absolute_paths(self):
        for path in [SCAN_JSON, REGION_JSON, CONTAINER_MD, REGION_CSV]:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(str(REPO_ROOT), text, f"absolute repo path leaked into {path.name}")
            self.assertNotIn("/home/", text, f"host path leaked into {path.name}")

    def test_cli_scan_succeeds_and_outputs_json(self):
        completed = subprocess.run(
            [sys.executable, str(SCAN_CLI), "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["schema"], "thdpl/scan/v1")
        self.assertEqual(payload["artifact"]["sha256"], art.digests(ARTIFACT)["sha256"])

    def test_cli_scan_fails_for_missing_image(self):
        completed = subprocess.run(
            [sys.executable, str(SCAN_CLI), "--input", "bin/does-not-exist.bin"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("not found", (completed.stdout + completed.stderr).lower())


class ContainerDecodeTests(unittest.TestCase):
    def test_decode_header_directly(self):
        data = ARTIFACT.read_bytes()
        hdr = decode_sphe_header(data, base=0xCBA000)
        self.assertEqual(hdr.offset, 0xCBA000)
        self.assertEqual(hdr.size, 0x64)
        self.assertEqual(hdr.length_hypothesis["le_value"], 0xC3A000)
        self.assertTrue(hdr.length_hypothesis["le_matches_distance"])
        self.assertTrue(hdr.trailer_crc["matches_be"])
        self.assertEqual(hdr.trailer_crc["marker_ascii"], "!BCV")
        self.assertTrue(hdr.trailer_crc["marker_is_BCV"])
        self.assertEqual(hdr.trailer_crc["marker"], "!BCV")
        self.assertTrue(hdr.trailer_crc["full_tail_ascii"].startswith("!BCVS"))
        self.assertEqual(hdr.trailer_crc["marker"], "!BCV")

    def test_header_fields_have_confidence(self):
        data = ARTIFACT.read_bytes()
        hdr = decode_sphe_header(data)
        for field in hdr.fields:
            self.assertIn(field.confidence, ("confirmed", "probable", "unresolved"))

    def test_timestamp_is_probable(self):
        data = ARTIFACT.read_bytes()
        hdr = decode_sphe_header(data)
        self.assertEqual(hdr.timestamp_guess["year_le"], 2025)
        self.assertEqual(hdr.timestamp_guess["confidence"], "probable")


if __name__ == "__main__":
    unittest.main(verbosity=2)
