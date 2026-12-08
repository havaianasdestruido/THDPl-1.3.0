"""PHASE 02 tests: platform identification and executable architecture.

Structure mirrors ``test_phase01.py``: pure helper tests that need no
artifact, artifact-backed tests that pin the canonical PHASE 02 facts, a
committed-report round trip, and CLI subprocess tests.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import platform as P  # noqa: E402
from thdpl.artifact import resolve_input  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
PROBE = REPO_ROOT / "tools" / "platform_probe"
REPORTS = REPO_ROOT / "reports"

#: Canonical facts PHASE 02 establishes, asserted so drift fails loudly.
EXPECTED = {
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "header_offset": 0xCBA000,
    "header_region_length": 0x00C3A000,
    "date_block": "e907031811072f3223106200",
    "loader_offset": 0x54A78,
    "loader_length": 79,
    "loader_test_pattern_offset": 0x54AA3,
    "record_offsets": [0x10000, 0x26400, 0x80000],
    "table_entry_counts": [0, 5, 77],
    "populated_counts": [0, 1, 3],
    "primary_offsets": [0x10400, 0x26800, 0x81000],
    "primary_lengths": [0x15F90, 0x15058, 0x17CC58],
    "primary_addresses": ["0x8FF00000", "0x81600000", "0x80010000"],
    "secondary_ends": [None, 0x54A78, 0xCB8E68],
    "tail_segment": (0xCB9000, 0x508, 0x85D67400),
    "header_area_segment": (0xCBA000, 0x2000, 0x9E000000),
    "address_slots": [
        "0x80010000",
        "0x81600000",
        "0x816B8B40",
        "0x81EBC170",
        "0x85D67400",
        "0x8FF00000",
        "0x9E000000",
    ],
    "id_values": ["0x80000000", "0x80000001", "0x80000002"],
    "ambiguous_values": ["0x80EFD916", "0x969A46B2"],
    "payload_count": 5,
    "payload_chi2_ceiling": 1000,
    "reference_offset": 0x7E00,
    "reference_length": 32768,
    "reference_chi2_floor": 10000,
    "magic_block": "556db9bb92d37f2d9464a989b6ac7902",
    "magic_block_count": 1064,
    "candidate_count": 17,
    "check_count": 31,
}

_PROBE_CACHE: dict | None = None


def _probe_result() -> dict:
    """Probe the artifact once and reuse the result across test classes."""
    global _PROBE_CACHE
    if _PROBE_CACHE is None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        data = ARTIFACT.read_bytes()
        _PROBE_CACHE = P.probe(data, "bin/TroyHDPlatinum_v1_3_0.bin", EXPECTED["sha256"])
    return _PROBE_CACHE


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = _probe_result()


# --------------------------------------------------------------------------- #
# Pure helpers (no artifact required)
# --------------------------------------------------------------------------- #


class HelperTests(unittest.TestCase):
    def test_u32_reads_little_endian(self) -> None:
        self.assertEqual(P.u32(b"\x01\x02\x03\x04", 0), 0x04030201)

    def test_u16_reads_little_endian(self) -> None:
        self.assertEqual(P.u16(b"\x34\x12", 0), 0x1234)

    def test_address_window_is_mips_kseg0(self) -> None:
        self.assertTrue(P.in_address_window(0x80000000))
        self.assertTrue(P.in_address_window(0x9FFFFFFF))
        self.assertFalse(P.in_address_window(0x7FFFFFFF))
        self.assertFalse(P.in_address_window(0xA0000000))
        self.assertFalse(P.in_address_window(0x00000000))

    def test_what_follows_reports_full_padding_run(self) -> None:
        data = b"\xAA" + b"\xFF" * 408 + b"\xBB"
        self.assertEqual(P._what_follows(data, 1), "408 bytes of 0xFF padding")

    def test_what_follows_short_run_is_structured(self) -> None:
        data = b"\xAA" + b"\xFF" * 8 + b"\x01\x02"
        self.assertEqual(P._what_follows(data, 1), "structured bytes")

    def test_what_follows_at_end_of_image(self) -> None:
        self.assertEqual(P._what_follows(b"\xFF" * 32, 32), "end-of-image")

    def test_find_platform_header_locates_marker(self) -> None:
        data = b"\x00" * 100 + b"SPHE15" + b"\x00" * 64
        header = P.find_platform_header(data)
        self.assertIsNotNone(header)
        assert header is not None
        self.assertEqual(header["offset"], 100)
        self.assertTrue(header["marker_is_unique"])

    def test_find_platform_header_returns_none_when_absent(self) -> None:
        self.assertIsNone(P.find_platform_header(b"\x00" * 256))

    def test_find_loader_structure_cross_anchors_on_date_block(self) -> None:
        date = bytes.fromhex(EXPECTED["date_block"])
        buf = bytearray(0x100)
        buf[0:6] = b"LOADER"
        buf[6:0x33] = b"\x01" * (0x33 - 6)  # structure body, then a zero run
        buf[0x16 : 0x16 + 12] = date
        buf[0x2B : 0x2B + 8] = bytes.fromhex("1122334455667788")
        loader = P.find_loader_structure(bytes(buf), date.hex())
        self.assertIsNotNone(loader)
        assert loader is not None
        self.assertEqual(loader["length"], 0x33)  # ends at the first zero run
        self.assertTrue(loader["date_block_matches_header"])
        self.assertEqual(loader["test_pattern_offset"], 0x2B)

    def test_constant_data_is_far_from_uniform(self) -> None:
        self.assertGreater(P.chi_square_uniform(b"\x00" * 4096), 10000)

    def test_flat_histogram_is_near_uniform(self) -> None:
        self.assertLess(P.chi_square_uniform(bytes(range(256)) * 64), 1)

    def test_executable_signatures_detect_elf(self) -> None:
        data = b"\x7FELF" + b"\x00" * 128
        hits = {row["signature"] for row in P.executable_signatures(data)}
        self.assertIn("ELF", hits)

    def test_keyword_scan_flags_linux(self) -> None:
        result = P.keyword_scan(b"... the Linux kernel version 2.6 ..." + b"\x00" * 32)
        self.assertEqual(result["absent_keywords"]["Linux"], 1)
        self.assertFalse(result["all_absent"])


# --------------------------------------------------------------------------- #
# Artifact-backed canonical facts
# --------------------------------------------------------------------------- #


class PlatformHeaderTests(_ArtifactBacked):
    def test_marker_and_header_fields(self) -> None:
        header = self.result["platform_header"]
        self.assertEqual(header["offset"], EXPECTED["header_offset"])
        self.assertEqual(header["occurrences"], 1)
        self.assertTrue(header["marker_is_unique"])
        self.assertEqual(header["region_length_field"], EXPECTED["header_region_length"])
        self.assertEqual(header["date_block_hex"], EXPECTED["date_block"])
        self.assertIsNotNone(header["ff_marker_offset"])


class LoaderStructureTests(_ArtifactBacked):
    def test_loader_boundaries_and_cross_anchor(self) -> None:
        loader = self.result["loader_structure"]
        self.assertIsNotNone(loader)
        assert loader is not None
        self.assertEqual(loader["offset"], EXPECTED["loader_offset"])
        self.assertEqual(loader["occurrences"], 1)
        self.assertEqual(loader["length"], EXPECTED["loader_length"])
        self.assertEqual(loader["date_block_hex"], EXPECTED["date_block"])
        self.assertTrue(loader["date_block_matches_header"])
        self.assertEqual(
            loader["test_pattern_offset"], EXPECTED["loader_test_pattern_offset"]
        )


class SegmentRecordTests(_ArtifactBacked):
    def test_record_chain_and_table_sizes(self) -> None:
        records = self.result["segment_records"]
        self.assertEqual(
            [record["record_offset"] for record in records], EXPECTED["record_offsets"]
        )
        self.assertEqual(
            [len(record["table_entries"]) for record in records],
            EXPECTED["table_entry_counts"],
        )
        self.assertEqual(
            [len(record["populated_segments"]) for record in records],
            EXPECTED["populated_counts"],
        )

    def test_primary_segments_match_phase01(self) -> None:
        primaries = [record["primary"] for record in self.result["segment_records"]]
        self.assertEqual([p["offset"] for p in primaries], EXPECTED["primary_offsets"])
        self.assertEqual([p["length"] for p in primaries], EXPECTED["primary_lengths"])
        self.assertEqual(
            [p["address_field"] for p in primaries], EXPECTED["primary_addresses"]
        )

    def test_secondary_ends_are_exact(self) -> None:
        records = self.result["segment_records"]
        observed = [
            record["secondary"] and record["secondary"]["end"]
            for record in records
        ]
        self.assertEqual(observed, EXPECTED["secondary_ends"])
        rec2 = records[1]["secondary"]
        rec3 = records[2]["secondary"]
        assert rec2 is not None and rec3 is not None
        self.assertEqual(rec2["end_followed_by"], "structured bytes")
        self.assertEqual(rec3["end_followed_by"], "408 bytes of 0xFF padding")

    def test_tail_and_header_area_segments_match_phase01_regions(self) -> None:
        populated = self.result["segment_records"][2]["populated_segments"]
        tail, header_area = populated[1], populated[2]
        self.assertEqual(
            (tail["offset"], tail["length"], int(tail["address_field"], 16)),
            EXPECTED["tail_segment"],
        )
        self.assertEqual(
            (header_area["offset"], header_area["length"], int(header_area["address_field"], 16)),
            EXPECTED["header_area_segment"],
        )


class AddressFieldTests(_ArtifactBacked):
    def test_address_slot_values_are_pinned(self) -> None:
        addresses = self.result["address_fields"]
        self.assertEqual(addresses["distinct_structured_values"], EXPECTED["address_slots"])
        self.assertEqual(
            sorted({item["value"] for item in addresses["sequence_markers"]}),
            EXPECTED["id_values"],
        )
        self.assertEqual(
            addresses["distinct_ambiguous_values"], EXPECTED["ambiguous_values"]
        )

    def test_whole_image_histogram_is_chance_level(self) -> None:
        addresses = self.result["address_fields"]
        self.assertTrue(addresses["whole_file_is_chance_level"])
        ratio = addresses["whole_file_count"] / addresses["chance_expectation"]
        self.assertGreater(ratio, 0.85)
        self.assertLess(ratio, 1.15)


class PayloadUniformityTests(_ArtifactBacked):
    def test_five_payloads_all_uniform_like(self) -> None:
        rows = self.result["payload_uniformity"]
        self.assertEqual(len(rows), EXPECTED["payload_count"])
        for row in rows:
            self.assertTrue(row["uniform"], row)
            self.assertLess(row["chi2"], EXPECTED["payload_chi2_ceiling"])

    def test_structured_reference_is_far_from_uniform(self) -> None:
        reference = self.result["structured_reference"]
        self.assertIsNotNone(reference)
        assert reference is not None
        self.assertEqual(reference["offset_hex"], "0x0007E00")
        self.assertEqual(reference["length"], EXPECTED["reference_length"])
        self.assertGreater(reference["chi2"], EXPECTED["reference_chi2_floor"])


class RepeatedBlockTests(_ArtifactBacked):
    def test_leading_block_is_repeated_and_aligned(self) -> None:
        leading = self.result["repeated_blocks"]["leading_block"]
        self.assertEqual(leading["block_hex"], EXPECTED["magic_block"])
        self.assertEqual(leading["count"], EXPECTED["magic_block_count"])
        self.assertTrue(leading["all_16_aligned"])


class NegativeEvidenceTests(_ArtifactBacked):
    def test_no_executable_signatures(self) -> None:
        for row in self.result["signatures"]:
            self.assertEqual(row["occurrences"], 0, row)

    def test_no_os_or_isa_keywords(self) -> None:
        strings = self.result["strings"]
        self.assertTrue(strings["all_absent"], strings["absent_keywords"])
        self.assertEqual(
            [key for key, count in strings["absent_keywords"].items() if count], []
        )

    def test_instruction_control_is_at_chance(self) -> None:
        for row in self.result["instruction_control"]:
            self.assertTrue(row["at_chance_level"], row)


class CandidateTests(_ArtifactBacked):
    def test_candidate_count_and_confidence_levels(self) -> None:
        candidates = self.result["candidates"]
        self.assertEqual(len(candidates), EXPECTED["candidate_count"])
        for row in candidates:
            self.assertIn(row["confidence"], P.CONFIDENCE_LEVELS)
            self.assertTrue(row["evidence"])
            self.assertTrue(row["status"])

    def test_no_candidate_is_confirmed(self) -> None:
        # Exit criterion: nothing is confirmed without a decoded instruction
        # stream, and nothing rests on the SPHE15 marker alone.
        for row in self.result["candidates"]:
            self.assertNotEqual(row["confidence"], "confirmed", row)

    def test_required_dimensions_are_covered(self) -> None:
        dimensions = {row["dimension"] for row in self.result["candidates"]}
        for required in ("ISA", "endianness", "load address", "entry point", "OS/RTOS"):
            self.assertIn(required, dimensions)

    def test_mips_is_the_probable_isa_candidate(self) -> None:
        isa = [row for row in self.result["candidates"] if row["dimension"] == "ISA"]
        mips = next(row for row in isa if row["candidate"] == "MIPS32")
        self.assertEqual(mips["confidence"], "probable")
        self.assertIn("kseg0", mips["evidence"])


class ProbeChecksTests(_ArtifactBacked):
    def test_every_check_passes(self) -> None:
        checks = self.result["checks"]
        self.assertEqual(len(checks), EXPECTED["check_count"])
        failed = [check for check in checks if not check["verified"]]
        self.assertEqual(failed, [])

    def test_check_names_cover_exit_criteria(self) -> None:
        names = {check["test"] for check in self.result["checks"]}
        self.assertTrue(any("SPHE15" in name for name in names))
        self.assertTrue(any("LOADER" in name for name in names))
        self.assertTrue(
            any("SPHE15 marker alone" in name for name in names), names
        )
        self.assertTrue(any("chance level" in name for name in names))


# --------------------------------------------------------------------------- #
# Committed reports
# --------------------------------------------------------------------------- #


class CommittedReportTests(_ArtifactBacked):
    def test_candidates_json_matches_a_fresh_probe(self) -> None:
        committed_text = (REPORTS / "platform-candidates.json").read_text(encoding="utf-8")
        fresh_text = json.dumps(self.result, indent=2, ensure_ascii=False) + "\n"
        self.assertEqual(committed_text, fresh_text)

    def test_identification_report_matches_a_fresh_render(self) -> None:
        committed = (REPORTS / "platform-identification.md").read_text(encoding="utf-8")
        self.assertEqual(committed, P.render_markdown(self.result))

    def test_report_is_deterministic(self) -> None:
        self.assertEqual(P.render_markdown(self.result), P.render_markdown(self.result))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(PROBE), *args],
            capture_output=True,
            text=True,
            timeout=300,
        )

    def test_verify_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_verify_json_is_machine_readable(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(check["verified"] for check in payload["checks"]))

    def test_probe_writes_both_products(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("probe", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("platform-candidates.json", "platform-identification.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)

    def test_summary_reports_probe_facts(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["schema"], "thdpl/platform-probe/v1")
        self.assertEqual(payload["candidates"], EXPECTED["candidate_count"])
        self.assertEqual(payload["checks_passed"], EXPECTED["check_count"])
        self.assertEqual(payload["checks_total"], EXPECTED["check_count"])
        self.assertEqual(payload["address_fields"]["address_slots"], EXPECTED["address_slots"])

    def test_candidates_json_is_machine_readable(self) -> None:
        completed = self._run("candidates", "--json")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["candidates"]), EXPECTED["candidate_count"])


if __name__ == "__main__":
    unittest.main()
