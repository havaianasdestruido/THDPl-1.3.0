"""PHASE 01 tests: container parsing, region-map coverage and reproducibility.

Run with the standard library only (no third-party runner needed)::

    python3 -m unittest discover -s tests -v

The suite has three layers, matching the PHASE 01 exit criteria:

* **pure unit tests** over the container helpers (entropy, constant runs,
  checksum implementations, marker search) using synthetic buffers;
* **artifact tests** that re-derive the structural claims from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the descriptor chain, the CRC trailer, the
  region-length field and the metadata copies -- so a re-baselined image cannot
  silently change the map;
* **integration tests** that the committed ``reports/`` products regenerate
  byte-for-byte and still trace to the artifact digest.
"""

from __future__ import annotations

import copy
import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import container as C  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "scan_image"
REPORTS = REPO_ROOT / "reports"

#: Canonical facts PHASE 01 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "descriptor_offsets": [0x10000, 0x26400, 0x80000],
    "payload_offsets": [0x10400, 0x26800, 0x81000],
    "payload_lengths": [0x15F90, 0x15058, 0x17CC58],
    "header_offset": 0xCBA000,
    "trailer_offset": 0xCBC000,
    "trailer_crc": 0x53EF35DD,
    "region_length_field": 0x00C3A000,
}


def _artifact_bytes() -> bytes:
    return ARTIFACT.read_bytes()


class _ArtifactBacked(unittest.TestCase):
    """Builds the full map once per test class (the scan takes a few seconds)."""

    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.data = _artifact_bytes()
        cls.image_map = C.ImageMap(
            data=cls.data, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).scan()


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #


class HelperTests(unittest.TestCase):
    def test_entropy_extremes(self) -> None:
        self.assertEqual(C.entropy(b""), 0.0)
        self.assertEqual(C.entropy(b"\x00" * 64), 0.0)
        self.assertAlmostEqual(C.entropy(bytes(range(256))), 8.0, places=6)

    def test_chi_square_is_near_255_for_a_flat_histogram(self) -> None:
        flat = bytes(range(256)) * 4
        self.assertAlmostEqual(C.chi_square_uniform(flat), 0.0, places=6)
        self.assertGreater(C.chi_square_uniform(b"\x00" * 1024), 1000)

    def test_find_all_reports_every_occurrence(self) -> None:
        haystack = b"SPHE15....SPHE15"
        self.assertEqual(C.find_all(haystack, b"SPHE15"), [0, 10])
        self.assertEqual(C.find_all(haystack, b"missing"), [])
        self.assertEqual(C.find_all(haystack, b""), [])

    def test_constant_runs_only_reports_zero_and_ff(self) -> None:
        data = b"\xaa" * 32 + b"\x00" * 20 + b"\xff" * 4 + b"\x00" * 3
        runs = C.constant_runs(data, min_length=16)
        self.assertEqual(runs, [(32, 20, 0x00)])

    def test_constant_runs_respects_base_offset(self) -> None:
        runs = C.constant_runs(b"\xff" * 16, min_length=16, base=0x1000)
        self.assertEqual(runs, [(0x1000, 16, 0xFF)])

    def test_checksum_candidates_include_all_documented_algorithms(self) -> None:
        values = C.checksum_candidates(b"abc")
        for name in (
            "crc32_zlib", "adler32", "sum32", "sum16", "sum8",
            "xor8", "crc16_ibm", "crc16_ibm_xor",
        ):
            self.assertIn(name, values)
        # Known-answer checks so a refactor cannot quietly change a checksum.
        self.assertEqual(values["crc32_zlib"], 0x352441C2)
        self.assertEqual(values["adler32"], 0x024D0127)
        self.assertNotIn("dsum_le", values)  # requires >= 4 bytes
        self.assertIn("dsum_le", C.checksum_candidates(b"abcd"))

    def test_alignment_report_counts_grids(self) -> None:
        report = C.alignment_report([0x1000, 0x1400, 0x1234])
        self.assertEqual(report["4096"]["aligned"], 1)
        self.assertEqual(report["512"]["aligned"], 2)
        self.assertEqual(report["16"]["aligned"], 2)

    def test_hexs_is_report_stable(self) -> None:
        self.assertEqual(C.hexs(0xCBA000), "0x0CBA000")
        self.assertEqual(C.hexs(0), "0x0000000")


class TrailerChecksumTests(unittest.TestCase):
    def test_trailer_is_detected_and_byte_order_is_pinned(self) -> None:
        import zlib

        body = b"payload bytes" * 10
        crc = zlib.crc32(body) & 0xFFFFFFFF
        image = body + b"\x00" * 8 + b"!BCV" + crc.to_bytes(4, "big")
        evidence = C.trailer_checksum(image)
        self.assertTrue(evidence.verified)
        self.assertEqual(evidence.computed, crc)
        self.assertIn("big-endian", evidence.note)

    def test_little_endian_trailer_is_accepted_when_that_is_what_is_stored(self) -> None:
        import zlib

        body = b"other payload"
        crc = zlib.crc32(body) & 0xFFFFFFFF
        image = body + b"\x00" * 8 + b"!BCV" + crc.to_bytes(4, "little")
        evidence = C.trailer_checksum(image)
        self.assertTrue(evidence.verified)
        self.assertIn("little-endian", evidence.note)

    def test_wrong_trailer_is_not_verified(self) -> None:
        evidence = C.trailer_checksum(b"payload" + b"\x00" * 8 + b"!BCV\x00" + b"\xde\xad\xbe\xef")
        self.assertFalse(evidence.verified)
        self.assertIsNone(evidence.stored)


# --------------------------------------------------------------------------- #
# Artifact structure
# --------------------------------------------------------------------------- #


class DescriptorTests(_ArtifactBacked):
    def test_chain_is_found_without_hard_coded_offsets(self) -> None:
        offsets = [record.offset for record in self.image_map.descriptors]
        self.assertEqual(offsets, EXPECTED["descriptor_offsets"])

    def test_payload_extents_match_the_records(self) -> None:
        self.assertEqual(
            [record.data_offset for record in self.image_map.descriptors],
            EXPECTED["payload_offsets"],
        )
        self.assertEqual(
            [record.data_length for record in self.image_map.descriptors],
            EXPECTED["payload_lengths"],
        )

    def test_every_record_is_structurally_consistent(self) -> None:
        for record in self.image_map.descriptors:
            self.assertEqual(record.flags, 1)
            self.assertEqual(record.sentinel, C.DESC_SENTINEL_VALUE)
            self.assertIn(record.header_size, C.DESCRIPTOR_HEADER_GAPS)
            self.assertEqual(record.data_offset % 0x400, 0)
            # Payload must be followed by erased flash, as the search assumed.
            self.assertEqual(self.data[record.data_end], 0xFF)

    def test_chain_terminates_with_a_null_pointer(self) -> None:
        last = self.image_map.descriptors[-1]
        self.assertEqual(last.next_record, 0)
        for record, following in zip(
            self.image_map.descriptors, self.image_map.descriptors[1:]
        ):
            self.assertEqual(record.next_record, following.offset)

    def test_structural_checks_all_pass(self) -> None:
        checks = self.image_map.descriptor_structure_checks
        self.assertTrue(checks)
        failures = [check for check in checks if not check["verified"]]
        self.assertEqual(failures, [])

    def test_descriptor_search_requires_the_layout_rules(self) -> None:
        # A buffer that has the sentinel but no consistent fields must yield none.
        noise = b"\x00\x00\x00\x40" * 32
        self.assertEqual(C.find_descriptors(noise), [])


class TrailerTests(_ArtifactBacked):
    def test_trailer_crc_verifies_over_the_leading_image(self) -> None:
        evidence = next(
            item for item in self.image_map.checksums if item.name == "container-trailer"
        )
        self.assertTrue(evidence.verified)
        self.assertEqual(evidence.computed, EXPECTED["trailer_crc"])
        self.assertEqual(evidence.stored, EXPECTED["trailer_crc"])

    def test_trailer_layout_is_zero_pad_magic_crc(self) -> None:
        tail = self.data[-16:]
        self.assertEqual(tail[:8], b"\x00" * 8)
        # '!BCV' is the 4-byte ASCII magic...
        self.assertEqual(tail[8:12], b"!BCV")
        # ...and 'S' in the plan's "!BCVS" reading is the first CRC byte (0x53),
        # not part of the magic.
        self.assertEqual(tail[12], 0x53)
        self.assertEqual(tail[12:16], EXPECTED["trailer_crc"].to_bytes(4, "big"))

    def test_trailer_region_is_confirmed(self) -> None:
        trailer = [r for r in self.image_map.regions if r.region_type == "trailer"]
        self.assertEqual(len(trailer), 1)
        self.assertEqual(trailer[0].offset, EXPECTED["trailer_offset"])
        self.assertEqual(trailer[0].confidence, "confirmed")


class MetadataPrefixTests(_ArtifactBacked):
    """Regression guard for the [dword @ start-6][u16le len @ start-2] layout."""

    def test_string_block_prefixes_read_the_dword_before_the_u16_length(self) -> None:
        rows = [c for c in self.image_map.checksums if c.name == "metadata-string-block"]
        self.assertEqual(len(rows), 2)
        by_start = {row.offset: row for row in rows}
        copy1, copy2 = by_start[0x7F01E], by_start[0xCBA102]
        self.assertEqual(copy1.stored_offset, 0x7F018)
        self.assertEqual(copy1.stored, 0xFFFFFFFF)
        self.assertEqual(copy2.stored_offset, 0xCBA0FC)
        self.assertEqual(copy2.stored, 0xDB1E7B0A)
        for row in (copy1, copy2):
            self.assertFalse(row.verified)
            self.assertIn("0x004B (75 bytes)", row.note)
            self.assertNotIn("0x7074", row.note)
            self.assertNotIn("28788", row.note)
            self.assertNotIn("0x6674004B", row.note)
        self.assertIn("transform-pipeline.md", copy2.note)

    def test_sphe_plus_four_note_states_little_and_big_endian_accurately(self) -> None:
        row = next(c for c in self.image_map.checksums if c.name == "header-magic-is-not-a-checksum")
        self.assertEqual(self.data[row.stored_offset:row.stored_offset + 4], b"15\x80\x00")
        self.assertEqual(row.stored, 0x00803531)
        self.assertIn("0x00803531 little-endian", row.note)
        self.assertIn("0x31358000 big-endian", row.note)


class FieldTestClass(_ArtifactBacked):
    def test_region_length_field_places_the_end_on_the_header(self) -> None:
        test = next(
            item for item in self.image_map.field_tests
            if item.name == "region-length-before-header"
        )
        self.assertEqual(int(test.candidates["u32_little"], 16), EXPECTED["region_length_field"])
        self.assertEqual(test.offset, EXPECTED["header_offset"] + 0x0C)
        self.assertEqual(
            test.candidates["le_implied_end"], C.hexs(EXPECTED["header_offset"])
        )
        # Not hard-coded to "confirmed": the phase records it as probable.
        self.assertEqual(test.confidence, "probable")

    def test_build_date_candidate_is_only_a_hypothesis(self) -> None:
        test = next(
            item for item in self.image_map.field_tests if item.name == "build-date-candidate"
        )
        self.assertEqual(test.confidence, "hypothesis")
        self.assertIn("2025-03-26", test.verdict)

    def test_every_field_test_carries_a_confidence_level(self) -> None:
        for test in self.image_map.field_tests:
            self.assertIn(test.confidence, C.CONFIDENCE_LEVELS)


class MarkerTests(_ArtifactBacked):
    def test_required_anchors_are_found(self) -> None:
        names = {marker["name"] for marker in self.image_map.markers}
        for required in (
            "platform-marker", "upgrade-url", "account-token",
            "account-identity", "record-tag", "trailer-magic",
        ):
            self.assertIn(required, names)

    def test_platform_marker_sits_exactly_on_the_header(self) -> None:
        markers = [m for m in self.image_map.markers if m["name"] == "platform-marker"]
        self.assertEqual(len(markers), 1)
        self.assertEqual(int(markers[0]["offset_int"]), EXPECTED["header_offset"])

    def test_upgrade_strings_occur_twice(self) -> None:
        urls = [m for m in self.image_map.markers if m["name"] == "upgrade-url"]
        self.assertEqual(len(urls), 2)
        self.assertNotEqual(urls[0]["offset"], urls[1]["offset"])

    def test_standard_signature_sweep_has_no_structural_hits(self) -> None:
        # PHASE 01 records the negative result: no standard container at an
        # aligned, meaningful offset. Occurrences inside entropy are noise.
        for entry in self.image_map.signature_scan:
            if entry["signature"] in ("ELF", "uImage", "squashfs", "ubifs", "cramfs", "romfs"):
                self.assertEqual(
                    entry["occurrences"], 0,
                    f"{entry['signature']} unexpectedly present at {entry['offsets']}",
                )


class MetadataRegionTests(_ArtifactBacked):
    def test_two_metadata_copies_are_identical_but_not_byte_identical_records(self) -> None:
        comparison = next(
            item for item in self.image_map.metadata_regions if item.get("name") == "comparison"
        )
        self.assertTrue(comparison["string_block_identical"])
        self.assertFalse(comparison["prefixed_block_identical"])
        # The 2-byte length prefix sits at block_start - 2 (the preceding dword
        # shares the six bytes recorded as the prefix).
        self.assertEqual(comparison["length_prefix_1"], comparison["length_prefix_2"])
        self.assertEqual(comparison["length_prefix_1"], 75)

    def test_length_prefix_matches_the_block_length(self) -> None:
        copies = [
            item for item in self.image_map.metadata_regions
            if str(item.get("name", "")).startswith("upgrade-metadata-copy")
        ]
        self.assertEqual(len(copies), 2)
        for copy in copies:
            self.assertEqual(int(copy["length"], 16), 75)


# --------------------------------------------------------------------------- #
# Region map coverage (the PHASE 01 exit criterion)
# --------------------------------------------------------------------------- #


class RegionMapTests(_ArtifactBacked):
    def test_every_byte_belongs_to_exactly_one_region(self) -> None:
        checks = self.image_map.coverage_checks()
        coverage = next(
            check for check in checks if check["test"].startswith("every offset")
        )
        self.assertTrue(coverage["verified"], coverage["note"])

    def test_region_lengths_sum_to_the_image_size(self) -> None:
        self.assertEqual(
            sum(region.length for region in self.image_map.regions), EXPECTED["size"]
        )

    def test_regions_are_sorted_and_contiguous(self) -> None:
        cursor = 0
        for region in self.image_map.regions:
            self.assertEqual(region.offset, cursor)
            self.assertGreater(region.length, 0)
            cursor = region.end
        self.assertEqual(cursor, EXPECTED["size"])

    def test_all_confidence_levels_are_documented(self) -> None:
        levels = {region.confidence for region in self.image_map.regions}
        self.assertTrue(levels <= set(C.CONFIDENCE_LEVELS))

    def test_payloads_are_left_unresolved_on_purpose(self) -> None:
        # Descriptor payloads are 'probable' (extent known) but content unknown;
        # the large unclaimed high-entropy ranges are 'unresolved'.
        unresolved = [r for r in self.image_map.regions if r.confidence == "unresolved"]
        self.assertTrue(unresolved)
        for region in unresolved:
            self.assertNotEqual(region.region_type, "descriptor-payload")

    def test_coverage_checks_all_pass(self) -> None:
        for check in self.image_map.coverage_checks():
            self.assertTrue(check["verified"], f"{check['test']}: {check['note']}")

    def test_logical_groups_cover_the_same_bytes(self) -> None:
        self.assertEqual(
            sum(region.length for region in self.image_map.regions),
            sum(region.length for region in self.image_map.regions if region.parent),
        )
        parents = {region.parent for region in self.image_map.regions}
        self.assertIn("pre-descriptor-area", parents)
        self.assertIn("container-trailer", parents)


# --------------------------------------------------------------------------- #
# Report products
# --------------------------------------------------------------------------- #


class ReportProductTests(_ArtifactBacked):
    def test_json_is_self_describing_and_traces_to_the_artifact(self) -> None:
        payload = self.image_map.as_dict()
        self.assertEqual(payload["schema"], "thdpl/region-map/v1")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["artifact"]["size"], EXPECTED["size"])
        self.assertEqual(len(payload["regions"]), len(self.image_map.regions))

    def test_csv_rows_match_the_json_regions(self) -> None:
        rows = list(C.region_csv_rows(self.image_map))
        self.assertEqual(len(rows), len(self.image_map.regions))
        self.assertEqual(rows[0]["offset"], C.hexs(0))
        for row, region in zip(rows, self.image_map.regions):
            self.assertEqual(row["length_dec"], region.length)
            self.assertEqual(row["confidence"], region.confidence)

    def test_markdown_report_states_every_exit_criterion(self) -> None:
        text = C.render_markdown(self.image_map)
        for needle in (
            "PHASE 01 exit criteria",
            "byte-accurate region map",
            "0x00C3A000",
            "descriptor chain",
            "!BCV",
            "Every byte of the image is assigned to exactly one range",
        ):
            self.assertIn(needle, text)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = C.render_markdown(self.image_map)
        self.assertNotIn(str(REPO_ROOT), text)


class CommittedReportTests(_ArtifactBacked):
    """The committed reports must still regenerate from the artifact."""

    def test_region_map_json_matches_a_fresh_scan(self) -> None:
        committed = json.loads((REPORTS / "region-map.json").read_text(encoding="utf-8"))
        fresh = self.image_map.as_dict()
        self.assertEqual(committed["artifact"]["sha256"], fresh["artifact"]["sha256"])
        self.assertEqual(
            [(r["offset"], r["length"], r["kind"]) for r in committed["regions"]],
            [(r["offset"], r["length"], r["kind"]) for r in fresh["regions"]],
        )

    def test_region_map_csv_matches_a_fresh_scan(self) -> None:
        committed = list(csv.DictReader(io.StringIO((REPORTS / "region-map.csv").read_text())))
        fresh = list(C.region_csv_rows(self.image_map))
        self.assertEqual([row["offset"] for row in committed], [row["offset"] for row in fresh])
        self.assertEqual([row["kind"] for row in committed], [row["kind"] for row in fresh])

    def test_container_format_report_is_current(self) -> None:
        committed = (REPORTS / "container-format.md").read_text(encoding="utf-8")
        fresh = C.render_markdown(self.image_map)
        # The report is deterministic (no wall-clock timestamp), so it must match
        # the committed copy byte for byte.
        self.assertEqual(committed, fresh)

    def test_container_format_report_is_deterministic(self) -> None:
        self.assertEqual(
            C.render_markdown(self.image_map),
            C.render_markdown(self.image_map),
        )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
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

    def test_scan_writes_all_three_products(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("region-map.json", "region-map.csv", "container-format.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)

    def test_summary_reports_region_count(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["size"], EXPECTED["size"])
        self.assertEqual(payload["descriptor_records"], 3)
        self.assertGreater(payload["regions"], 10)


if __name__ == "__main__":
    unittest.main()
