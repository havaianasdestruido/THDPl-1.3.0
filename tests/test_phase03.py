"""PHASE 03 signature survey, safe probing and raw-carve regression tests."""
from __future__ import annotations

import csv
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from thdpl.phase03 import SIGNATURES, _decoder_attempts, _find_all, _strings  # noqa: E402


class SignatureHelpers(unittest.TestCase):
    def test_find_all_includes_overlapping_hits(self) -> None:
        self.assertEqual(_find_all(b"aaaa", b"aa"), [0, 1, 2])

    def test_signature_inventory_covers_required_families(self) -> None:
        categories = {category for _, _, category in SIGNATURES}
        for required in ("executable", "archive", "filesystem", "compression", "image", "audio-video"):
            self.assertIn(required, categories)

    def test_utf16_ascii_strings_are_decoded_with_offsets(self) -> None:
        data = b"\x00\x00" + "HELLO firmware".encode("utf-16le") + b"\x00\x00"
        strings = _strings(data)
        self.assertEqual(strings["utf16le"], [{"offset": "0x0000002", "text": "HELLO firmware"}])
        self.assertEqual(strings["utf16be"], [])

    def test_decoder_probes_record_rejects_and_bound_expansion(self) -> None:
        attempts = _decoder_attempts(b"not a compressed stream" * 20)
        by_name = {attempt["decoder"]: attempt for attempt in attempts}
        self.assertEqual(by_name["zlib"]["status"], "rejected")
        self.assertEqual(by_name["LZ4"]["status"], "not-attempted")
        self.assertEqual(by_name["XOR / byte-word swaps / proprietary"]["status"], "not-decoded")
        self.assertIn("gzip", by_name)

    def test_valid_zlib_output_is_not_automatically_accepted(self) -> None:
        import zlib
        attempts = _decoder_attempts(zlib.compress(b"safe test payload"))
        zlib_attempt = next(a for a in attempts if a["decoder"] == "zlib")
        self.assertEqual(zlib_attempt["status"], "produced-output-unvalidated")
        self.assertIn("not accepted", zlib_attempt["validation"])


class GeneratedEvidenceTests(unittest.TestCase):
    def test_report_has_phase03_schema_and_all_probe_ranges(self) -> None:
        report_path = ROOT / "reports" / "signature-scan.json"
        self.assertTrue(report_path.is_file(), "run `make carve` to generate the PHASE 03 evidence")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "thdpl/phase03-signature-survey/v1")
        self.assertEqual(report["artifact"]["sha256"], "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258")
        self.assertEqual(len(report["signature_sweep"]["signatures"]), len(SIGNATURES))
        self.assertEqual(len(report["decoder_probes"]), 7)
        self.assertTrue(all(check["verified"] for check in report["checks"]))

    def test_manifest_raw_segments_are_exact_slices(self) -> None:
        artifact = (ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin").read_bytes()
        manifest_path = ROOT / "segments" / "manifest.csv"
        self.assertTrue(manifest_path.is_file(), "run `make carve` to generate the manifest")
        with manifest_path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["segment"] for r in rows], ["payload-1.bin", "payload-2.bin", "payload-3.bin"])
        for row in rows:
            start = int(row["source_offset"], 16)
            size = int(row["source_length"])
            payload = (ROOT / "segments" / "raw" / row["segment"]).read_bytes()
            self.assertEqual(payload, artifact[start:start + size])
            self.assertEqual(hashlib.sha256(payload).hexdigest(), row["output_sha256"])


if __name__ == "__main__":
    unittest.main()
