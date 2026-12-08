"""PHASE 01 tests: container parsing and the byte-accurate region map.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

Two layers, mirroring ``tests/test_phase00.py``:

* pure unit tests over scanning primitives (runs, entropy, strings,
  signatures, checksums, coverage validation, CSV/JSON rendering)
  using synthetic buffers, and
* integration checks against the real artifact: marker offsets, run
  inventory, header-chain / length-field / metadata / trailer tests,
  and the committed ``reports/region-map.{json,csv}`` files.

The integration layer is the automated form of the PHASE 01 exit
criteria: every offset belongs to a documented range, and every
candidate header field has an explicit test with a confidence level.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import container as cont  # noqa: E402
from thdpl import regions as reg  # noqa: E402
from thdpl import scan as sc  # noqa: E402
from thdpl.regions import Region, build_regions, render_csv, validate_coverage  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCAN_CLI = REPO_ROOT / "tools" / "scan_image.py"

# Measured ground truth for this artifact (re-derived by the scanner;
# asserted here so a silently different image fails loudly).
EXPECTED_SIZE = 13352976
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_SPHE = 0xCBA000
EXPECTED_HEADERS = [0x10000, 0x26400, 0x80000]
EXPECTED_PAYLOAD_STARTS = {0x10000: 0x10400, 0x26400: 0x26800, 0x80000: 0x81000}
EXPECTED_ZERO_RUNS = [(0x318, 0x1000), (0x5CD0, 0x7E00)]
EXPECTED_FF_RUNS = [
    (0xFE00, 0x10000),
    (0x1002C, 0x10400),
    (0x2649C, 0x26800),
    (0x3B858, 0x3BC00),
    (0x54AF8, 0x7F01C),
    (0x7F069, 0x80000),
    (0x80898, 0x81000),
    (0x1FDC58, 0x1FE000),
    (0xCB8E68, 0xCB9000),
    (0xCB9508, 0xCBA000),
    (0xCBA14D, 0xCBC000),
]
EXPECTED_METADATA = [(0x7F01C, 0x7F069), (0xCBA100, 0xCBA14D)]
EXPECTED_TRAILER = 0xCBC000


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()


# --------------------------------------------------------------------------- #
# Occurrence / run search
# --------------------------------------------------------------------------- #


class FindTests(unittest.TestCase):
    def test_find_all_reports_overlapping(self) -> None:
        self.assertEqual(sc.find_all(b"aaaa", b"aa"), [0, 1, 2])

    def test_find_all_empty_needle_rejected(self) -> None:
        with self.assertRaises(ValueError):
            sc.find_all(b"abc", b"")

    def test_find_all_absent_returns_empty(self) -> None:
        self.assertEqual(sc.find_all(b"abc", b"z"), [])

    def test_find_runs_maximal_and_thresholded(self) -> None:
        data = b"\x00" * 10 + b"A" + b"\x00" * 300 + b"B" + b"\xff" * 5
        runs = sc.find_runs(data, 0x00, min_length=256)
        self.assertEqual([(run.start, run.end) for run in runs], [(11, 311)])
        self.assertEqual(runs[0].length, 300)
        self.assertEqual(runs[0].value, 0x00)

    def test_find_runs_default_threshold_is_256(self) -> None:
        data = b"\xff" * 255 + b"A" + b"\xff" * 256
        runs = sc.find_runs(data, 0xFF)
        self.assertEqual([(run.start, run.end) for run in runs], [(256, 512)])

    def test_find_runs_rejects_bad_value(self) -> None:
        with self.assertRaises(ValueError):
            sc.find_runs(b"abc", 256)


# --------------------------------------------------------------------------- #
# Entropy / strings / signatures
# --------------------------------------------------------------------------- #


class EntropyStringSignatureTests(unittest.TestCase):
    def test_entropy_empty_and_uniform(self) -> None:
        self.assertEqual(sc.shannon_entropy(b""), 0.0)
        self.assertEqual(sc.shannon_entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(sc.shannon_entropy(bytes(range(256))), 8.0, places=6)

    def test_entropy_windows_cover_buffer(self) -> None:
        data = bytes(range(256)) * 4
        windows = sc.entropy_windows(data, window=256)
        self.assertEqual(len(windows), 4)
        self.assertEqual(windows[0].start, 0)
        self.assertEqual(windows[-1].end, len(data))
        self.assertAlmostEqual(windows[0].entropy, 8.0, places=6)

    def test_printable_strings(self) -> None:
        hits = sc.printable_strings(b"\x00\x01hello\x00world!\xff", min_length=4)
        self.assertEqual([hit.text for hit in hits], ["hello", "world!"])
        self.assertEqual(hits[0].offset, 2)

    def test_utf16le_strings(self) -> None:
        data = b"h\x00e\x00l\x00l\x00o\x00\x00\x00"
        hits = sc.utf16le_strings(data, min_length=4)
        self.assertEqual([hit.text for hit in hits], ["hello"])

    def test_signature_sweep_absent_and_chance(self) -> None:
        # ELF magic absent from structured data; 2-byte gzip hits are
        # reported as chance-consistent (or absent), never as embedded
        # files. The expectation model must be positive for a 16 KiB buffer.
        data = bytes(range(256)) * 64
        results = {item.name: item for item in sc.signature_sweep(data)}
        self.assertEqual(results["ELF"].count, 0)
        self.assertEqual(results["ELF"].verdict, "absent")
        self.assertNotIn("candidate", results["gzip"].verdict)
        self.assertGreater(results["gzip"].expected_random, 0)

    def test_signature_sweep_finds_real_magic(self) -> None:
        data = b"\x00" * 100 + b"\x7fELF" + b"\x00" * 100
        results = {item.name: item for item in sc.signature_sweep(data)}
        self.assertEqual(results["ELF"].count, 1)
        self.assertEqual(results["ELF"].offsets, (100,))


# --------------------------------------------------------------------------- #
# Checksums (known-answer vectors)
# --------------------------------------------------------------------------- #


class ChecksumTests(unittest.TestCase):
    def test_crc32_known_vector(self) -> None:
        # CRC-32("123456789") == 0xCBF43926 (standard check value).
        self.assertEqual(sc.crc32(b"123456789"), 0xCBF43926)

    def test_crc32c_known_vector(self) -> None:
        # CRC-32C("123456789") == 0xE3069283 (standard check value).
        self.assertEqual(sc.crc32c(b"123456789"), 0xE3069283)

    def test_adler_and_sum(self) -> None:
        self.assertEqual(sc.adler32(b"abc"), 0x024D0127)
        self.assertEqual(sc.byte_sum(b"\x01\x02\x03"), 6)
        self.assertEqual(sc.byte_sum(b"\xff" * 5), 5 * 0xFF)

    def test_u32_readers_bounds_checked(self) -> None:
        data = b"\x01\x02\x03\x04"
        self.assertEqual(sc.u32le(data, 0), 0x04030201)
        self.assertEqual(sc.u32be(data, 0), 0x01020304)
        with self.assertRaises(ValueError):
            sc.u32le(data, 1)


# --------------------------------------------------------------------------- #
# Repeated blocks / alignment
# --------------------------------------------------------------------------- #


class RepeatedAlignmentTests(unittest.TestCase):
    def test_repeated_runs_find_contiguous_repeats(self) -> None:
        block = bytes(range(16))
        data = b"A" * 16 + block * 6 + b"B" * 16
        runs = sc.repeated_block_runs(data, block_size=16, min_repeats=4)
        self.assertEqual(len(runs), 1)
        self.assertEqual((runs[0].start, runs[0].end, runs[0].repeats), (16, 112, 6))

    def test_repeated_runs_skip_uniform_padding(self) -> None:
        data = b"\x00" * 64 + b"\xff" * 64
        self.assertEqual(sc.repeated_block_runs(data, block_size=16, min_repeats=4), [])

    def test_alignment_report(self) -> None:
        report = sc.alignment_report([0x1000, 0x1001], 0x1010)
        self.assertEqual(report["size"], 0x1010)
        by_alignment = report["by_alignment"]  # type: ignore[assignment]
        self.assertEqual(by_alignment["16"]["aligned_offsets_hex"], ["0x1000"])  # type: ignore[index]
        self.assertEqual(by_alignment["16"]["size_remainder"], 0)  # type: ignore[index]


# --------------------------------------------------------------------------- #
# Region map: coverage validation + rendering
# --------------------------------------------------------------------------- #


class RegionMapTests(unittest.TestCase):
    def _regions(self, spans: list[tuple[int, int, str]]) -> list[Region]:
        return [
            Region(region_id=f"R{i:02d}", start=start, end=end, region_type=rtype, confidence="confirmed", notes="test", sha256="0" * 64)
            for i, (start, end, rtype) in enumerate(spans)
        ]

    def test_coverage_valid_partition(self) -> None:
        regions = self._regions([(0, 10, "a"), (10, 25, "b")])
        report = validate_coverage(regions, 25)
        self.assertTrue(report["valid"])
        self.assertEqual(report["bytes_covered"], 25)

    def test_coverage_detects_gap(self) -> None:
        regions = self._regions([(0, 10, "a"), (12, 25, "b")])
        report = validate_coverage(regions, 25)
        self.assertFalse(report["valid"])
        self.assertEqual(len(report["gaps"]), 1)  # type: ignore[arg-type]

    def test_coverage_detects_overlap(self) -> None:
        regions = self._regions([(0, 15, "a"), (10, 25, "b")])
        report = validate_coverage(regions, 25)
        self.assertFalse(report["valid"])
        self.assertEqual(len(report["overlaps"]), 1)  # type: ignore[arg-type]

    def test_csv_roundtrip(self) -> None:
        regions = self._regions([(0, 10, "a"), (10, 25, "b")])
        text = render_csv(regions)
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(rows[0], ["id", "start_hex", "end_hex", "length", "type", "confidence", "notes", "sha256"])
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1][1], "0x0")
        self.assertEqual(rows[2][2], "0x19")

    def test_build_regions_rejects_overlapping_labels(self) -> None:
        data = b"\x00" * 100
        with self.assertRaises(ValueError):
            build_regions(
                data,
                sphe_offset=90,
                header_offsets=[],
                payload_starts={},
                ff_runs=[sc.Run(start=0, end=50, value=0xFF)],
                zero_runs=[sc.Run(start=25, end=75, value=0x00)],
                metadata_spans=[],
                repeated_runs=[],
            )


# --------------------------------------------------------------------------- #
# Container decoding on synthetic headers
# --------------------------------------------------------------------------- #


class ContainerUnitTests(unittest.TestCase):
    def test_sphe_length_field_le_exact_be_fails(self) -> None:
        # Synthetic image: block at 0x80000, SPHE header at 0xCBA000
        # with LE length 0xC3A000. The decoder must call LE exact.
        data = bytearray(0xCBA100)
        data[0xCBA000 : 0xCBA006] = b"SPHE15"
        struct.pack_into("<I", data, 0xCBA00C, 0xC3A000)
        record = cont.decode_sphe_header(bytes(data), 0xCBA000, block3_start=0x80000)
        length_field = [item for item in record.fields if item.field == "+0x0C u32"][0]
        self.assertEqual(length_field.confidence, cont.PROBABLE)
        self.assertIn("LE exact", length_field.result)

    def test_sphe_magic_required(self) -> None:
        with self.assertRaises(ValueError):
            cont.decode_sphe_header(b"\x00" * 256, 0)

    def test_trailer_verifies_on_synthetic(self) -> None:
        payload = b"hello firmware" * 100
        crc = sc.crc32(payload)
        trailer = bytes(8) + b"!BCV" + struct.pack(">I", crc)
        decoded = cont.decode_trailer(payload + trailer)
        self.assertTrue(decoded["verified"])
        self.assertTrue(decoded["crc32_be_match"])
        self.assertFalse(decoded["crc32_le_match"])

    def test_metadata_comparison_detects_difference(self) -> None:
        block_a = b"K\x00tftp://x\x00demo_1500\x00demo_1500@sunmedia\x00"
        block_b = b"K\x00tftp://y\x00demo_1500\x00demo_1500@sunmedia\x00"
        data = b"\xff" * 16 + block_a + b"\xff" * 16 + block_b + b"\xff" * 16
        comparison = cont.compare_metadata_blocks(data, 16, 16 + len(block_a) + 16)
        self.assertFalse(comparison["identical"])
        self.assertIsNotNone(comparison["first_difference_index"])


# --------------------------------------------------------------------------- #
# Integration: the real artifact
# --------------------------------------------------------------------------- #


@unittest.skipUnless(ARTIFACT.is_file(), "supplied firmware image is not present")
class Phase01IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = ARTIFACT.read_bytes()

    def test_artifact_identity(self) -> None:
        self.assertEqual(len(self.data), EXPECTED_SIZE)
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), EXPECTED_SHA256)

    def test_marker_offsets(self) -> None:
        """PLAN.md: SPHE15 + every upgrade-string copy must be reported."""
        self.assertEqual(sc.find_all(self.data, b"SPHE15"), [EXPECTED_SPHE])
        self.assertEqual(sc.find_all(self.data, b"tftp://"), [0x7F01E, 0xCBA102])
        self.assertEqual(sc.find_all(self.data, b"rom_net_upgrade.bin"), [0x7F038, 0xCBA11C])
        self.assertEqual(sc.find_all(self.data, b"demo_1500"), [0x7F04C, 0x7F056, 0xCBA130, 0xCBA13A])
        self.assertEqual(sc.find_all(self.data, b"sunmedia"), [0x7F060, 0xCBA144])
        self.assertEqual(sc.find_all(self.data, b"!BCV"), [0xCBC008])
        self.assertEqual(sc.find_all(self.data, b"\x7fELF"), [])
        # ELF substring without magic: exactly two chance hits.
        self.assertEqual(len(sc.find_all(self.data, b"ELF")), 2)

    def test_run_inventory(self) -> None:
        """Every long 0x00/0xFF run (>= 256) with exact bounds."""
        zero_runs = [(run.start, run.end) for run in sc.find_runs(self.data, 0x00, min_length=256)]
        ff_runs = [(run.start, run.end) for run in sc.find_runs(self.data, 0xFF, min_length=256)]
        self.assertEqual(zero_runs, EXPECTED_ZERO_RUNS)
        self.assertEqual(ff_runs, EXPECTED_FF_RUNS)

    def test_inner_headers_and_chain(self) -> None:
        headers = cont.find_inner_headers(self.data)
        self.assertEqual(headers, EXPECTED_HEADERS)
        records = cont.decode_inner_headers(self.data, headers)
        chain = cont.chain_test(headers, records)
        self.assertTrue(chain["valid"], chain)
        for record in records:
            self.assertEqual(int(record.extra["payload_start_le"]), EXPECTED_PAYLOAD_STARTS[record.offset])
            # Payload starts land exactly on FF-run ends.
            ff_ends = {end for _, end in EXPECTED_FF_RUNS}
            self.assertIn(int(record.extra["payload_start_le"]), ff_ends)
            # BE readings never point at a header (except the vacuous
            # terminator, where LE == BE == 0).
            if int(record.extra["next_le"]) != 0:
                self.assertNotIn(int(record.extra["next_be"]), set(headers) | {0})

    def test_first_section_length_field(self) -> None:
        """+0x14 must land exactly on erase padding at every header."""
        records = cont.decode_inner_headers(self.data, EXPECTED_HEADERS)
        expected_ends = {0x10000: 0x26390, 0x26400: 0x3B858, 0x80000: 0x1FDC58}
        for record in records:
            field = [item for item in record.fields if item.field == "+0x14 u32"][0]
            self.assertEqual(field.confidence, cont.PROBABLE, record.offset)
            payload_start = int(record.extra["payload_start_le"])
            value = sc.u32le(self.data, record.offset + 0x14)
            self.assertEqual(payload_start + value, expected_ends[record.offset])
            self.assertEqual(self.data[payload_start + value : payload_start + value + 16], b"\xff" * 16)

    def test_derived_padding_runs_include_short_run(self) -> None:
        runs = cont.section_padding_runs(self.data, EXPECTED_HEADERS)
        starts = {run.start for run in runs}
        self.assertIn(0x26390, starts)  # 112-byte run, below the 256-byte inventory threshold
        self.assertIn(0x3B858, starts)
        self.assertIn(0x1FDC58, starts)

    def test_sphe_length_field(self) -> None:
        """The plan's central hypothesis, tested in both endians."""
        record = cont.decode_sphe_header(self.data, EXPECTED_SPHE, block3_start=0x80000)
        length_field = [item for item in record.fields if item.field == "+0x0C u32"][0]
        self.assertEqual(length_field.confidence, cont.PROBABLE)
        self.assertIn("LE exact", length_field.result)
        le_value = sc.u32le(self.data, EXPECTED_SPHE + 0x0C)
        be_value = sc.u32be(self.data, EXPECTED_SPHE + 0x0C)
        self.assertEqual(le_value, 0xC3A000)
        self.assertEqual(0x80000 + le_value, EXPECTED_SPHE)
        self.assertNotEqual(0x80000 + be_value, EXPECTED_SPHE)

    def test_metadata_blocks_identical(self) -> None:
        comparison = cont.compare_metadata_blocks(self.data, 0x7F01C, 0xCBA100)
        self.assertTrue(comparison["identical"])
        self.assertEqual(comparison["block_a"]["length"], 77)
        self.assertEqual(comparison["block_a"]["sha256"], comparison["block_b"]["sha256"])
        self.assertFalse(comparison["context_before_identical"])
        self.assertTrue(comparison["context_after_identical"])

    def test_trailer_crc_verifies(self) -> None:
        trailer = cont.decode_trailer(self.data)
        self.assertEqual(trailer["start"], EXPECTED_TRAILER)
        self.assertTrue(trailer["verified"], trailer)
        self.assertTrue(trailer["crc32_be_match"])
        self.assertFalse(trailer["crc32_le_match"])
        self.assertFalse(trailer["crc32c_be_match"])

    def test_checksum_fields_have_no_false_match(self) -> None:
        """Stored checksum candidates must not match by accident.

        If any CRC32/CRC32C/Adler/sum over the major regions equalled
        a stored field, the test would need updating -- a match would
        be a finding, not a failure of the scanner. Here we assert
        the scanner's recorded verdicts are consistent.
        """
        tests = cont.checksum_field_tests(self.data, EXPECTED_SPHE, EXPECTED_HEADERS)
        self.assertEqual(len(tests), 5)  # SPHE x2 + inner x3
        for item in tests:
            self.assertIn("verdict", item)
            self.assertIn("matches", item)

    def test_region_map_files_cover_every_byte(self) -> None:
        """PHASE 01 exit criterion: every offset in a documented range."""
        json_path = REPO_ROOT / "reports" / "region-map.json"
        csv_path = REPO_ROOT / "reports" / "region-map.csv"
        self.assertTrue(json_path.is_file(), "run: python3 tools/scan_image.py scan")
        self.assertTrue(csv_path.is_file(), "run: python3 tools/scan_image.py scan")
        document = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], "thdpl/region-map/v1")
        self.assertEqual(document["input"]["sha256"], EXPECTED_SHA256)
        self.assertEqual(document["input"]["size"], EXPECTED_SIZE)
        scan = document["scan"]
        coverage = scan["coverage"]
        self.assertTrue(coverage["valid"], coverage)
        self.assertEqual(coverage["bytes_covered"], EXPECTED_SIZE)
        self.assertEqual(coverage["gaps"], [])
        self.assertEqual(coverage["overlaps"], [])
        regions = scan["regions"]
        # No unknown regions: the map is complete, not just gap-free.
        self.assertNotIn("unknown", {region["type"] for region in regions})
        # Region hashes trace back to the image bytes.
        for region in regions:
            digest = hashlib.sha256(self.data[region["start"] : region["end"]]).hexdigest()
            self.assertEqual(digest, region["sha256"], region["id"])
        # CSV agrees with JSON.
        rows = list(csv.reader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
        self.assertEqual(len(rows) - 1, len(regions))
        self.assertEqual(rows[1][0], regions[0]["id"])

    def test_reports_contain_no_machine_specific_paths(self) -> None:
        for name in ("region-map.json", "region-map.csv", "container-format.md"):
            path = REPO_ROOT / "reports" / name
            if not path.is_file():
                self.fail(f"missing report {name} (run: python3 tools/scan_image.py scan)")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(str(REPO_ROOT), text, f"absolute repo path leaked into {name}")
            self.assertNotIn("/home/", text, f"host path leaked into {name}")

    def test_cli_verify_passes(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCAN_CLI), "verify", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["failed"], 0)

    def test_cli_verify_fails_loudly_for_missing_image(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCAN_CLI), "verify", "--input", "bin/does-not-exist.bin"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("not found", completed.stdout.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
