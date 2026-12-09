"""PHASE 03 scanner and raw-carving tests (standard library only)."""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "carve_segments"
ARTIFACT = ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
REGION_MAP = ROOT / "reports" / "region-map.json"
sys.path.insert(0, str(ROOT / "tools"))

# The CLI is an executable script, so load its helper module without requiring a
# third-party package or changing the public command-line interface.
import importlib.machinery
import importlib.util
_loader = importlib.machinery.SourceFileLoader("carve_segments_module", str(TOOL))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
assert _spec is not None
scanner = importlib.util.module_from_spec(_spec)
_loader.exec_module(scanner)


class SignatureAndHelperTests(unittest.TestCase):
    def test_signature_sweep_finds_signatures_at_arbitrary_offsets(self) -> None:
        data = b"prefix" + b"\x7fELF" + b"gap" + b"\x89PNG\r\n\x1a\n"
        hits = scanner.find_hits(data, base=0x100)
        self.assertEqual([(h["name"], h["offset"]) for h in hits], [("ELF", 0x106), ("PNG", 0x10D)])

    def test_strings_extract_ascii_and_both_utf16_orders(self) -> None:
        data = b"plain text\x00Z" + "wide string".encode("utf-16le") + b"\x00\x00" + "BE text".encode("utf-16be")
        found = scanner.extract_strings(data, minimum=5)
        pairs = {(item["encoding"], item["text"]) for item in found}
        self.assertIn(("ascii", "plain text"), pairs)
        self.assertIn(("utf16le", "wide string"), pairs)
        self.assertIn(("utf16be", "BE text"), pairs)

    def test_entropy_census_known_values(self) -> None:
        self.assertEqual(scanner.entropy(b""), 0.0)
        self.assertEqual(scanner.entropy(b"A" * 128), 0.0)
        self.assertEqual(scanner.entropy(bytes(range(256))), 8.0)

    def test_decoder_probes_reject_plain_text_without_claiming_decode(self) -> None:
        results = scanner.compression_probes(b"not a compressed stream" * 10)
        self.assertEqual({p["decoder"] for p in results}, {"gzip", "zlib", "raw-deflate", "bzip2", "xz", "lzma-alone", "lz4-frame"})
        self.assertTrue(all("produced output" not in p["result"] for p in results))

    def test_probe_does_not_install_or_require_optional_lz4(self) -> None:
        probe = next(p for p in scanner.compression_probes(b"arbitrary") if p["decoder"] == "lz4-frame")
        self.assertIn("no optional decoder dependency", probe["result"])

    def test_decoder_probe_enforces_output_size_ceiling(self) -> None:
        import zlib
        bomb = zlib.compress(b"A" * (scanner.MAX_DECODED_PROBE_BYTES + 1))
        probes = scanner.compression_probes(bomb)
        zlib_probe = next(p for p in probes if p["decoder"] == "zlib")
        self.assertIn("safety cap", zlib_probe["result"])


class ArtifactBackedPhase03Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"firmware image missing: {ARTIFACT}")
        cls.data = ARTIFACT.read_bytes()
        cls.region_map = json.loads(REGION_MAP.read_text(encoding="utf-8"))

    def test_committed_report_traces_to_firmware_and_region_map(self) -> None:
        report_path = ROOT / "reports" / "signature-scan.json"
        if not report_path.is_file():
            self.skipTest("run make phase03 to materialize the reproducible report")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["artifact"]["size"], len(self.data))
        self.assertEqual(report["artifact"]["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(report["region_map"]["schema"], self.region_map["schema"])
        expected = [r for r in self.region_map["regions"] if r["kind"] == "payload"]
        self.assertEqual(len(report["candidate_regions"]), len(expected))
        self.assertEqual(sum(c["length"] for c in report["candidate_regions"]), sum(r["length_int"] for r in expected))

    def test_manifest_carves_are_byte_identical_to_declared_source_slices(self) -> None:
        manifest = ROOT / "segments" / "manifest.csv"
        if not manifest.is_file():
            self.skipTest("run make phase03 to materialize raw segments")
        with manifest.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        expected = [r for r in self.region_map["regions"] if r["kind"] == "payload"]
        self.assertEqual(len(rows), len(expected))
        for row, region in zip(rows, expected):
            start = int(region["offset_int"])
            length = int(region["length_int"])
            carved = (ROOT / row["output_path"]).read_bytes()
            source_slice = self.data[start:start + length]
            self.assertEqual(row["source_offset"], f"0x{start:08X}")
            self.assertEqual(len(carved), length)
            self.assertEqual(carved, source_slice)
            self.assertEqual(hashlib.sha256(carved).hexdigest(), row["output_sha256"])
            self.assertEqual(row["source_sha256"], row["output_sha256"])
            self.assertEqual(row["status"], "raw-unresolved")

    def test_cli_can_reproduce_products_in_isolated_output_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                [sys.executable, str(TOOL), "scan", "--input", str(ARTIFACT), "--region-map", str(REGION_MAP), "--output-root", temporary],
                cwd=ROOT, capture_output=True, text=True, check=False, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            root = Path(temporary)
            report = json.loads((root / "reports/signature-scan.json").read_text(encoding="utf-8"))
            self.assertEqual(report["artifact"]["sha256"], hashlib.sha256(self.data).hexdigest())
            with (root / "segments/manifest.csv").open(newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 7)
            for row in rows:
                self.assertEqual((root / row["output_path"]).stat().st_size, int(row["output_size"]))


if __name__ == "__main__":
    unittest.main()
