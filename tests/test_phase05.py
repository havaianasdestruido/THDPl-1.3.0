"""PHASE 05 tests: executable-range inventory and disassembly project safety.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

Tests re-hash every carved source slice directly from the tracked image, require
PHASE 04 to classify every segment exactly once, and assert that encoded bytes
never become mapped/executable or produce fabricated instruction listings.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl.disassembly import (  # noqa: E402
    ExecutableInventoryError,
    build_executable_inventory,
    disassembly_manifest,
    generated_products,
    project_manifest,
    render_inventory_markdown,
    render_map_csv,
)

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "inventory_executables"
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_SIZE = 13_352_976


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.data = ARTIFACT.read_bytes()
        cls.segments = _read_json(REPO_ROOT / "segments" / "manifest.json")
        cls.decoded = _read_json(REPO_ROOT / "decoded" / "manifest.json")
        cls.platform = _read_json(REPO_ROOT / "reports" / "platform-evidence.json")
        cls.inventory = build_executable_inventory(
            artifact=cls.data,
            artifact_path="bin/TroyHDPlatinum_v1_3_0.bin",
            segment_manifest=cls.segments,
            decoded_manifest=cls.decoded,
            platform_evidence=cls.platform,
        )

    def rebuild(self, *, segments=None, decoded=None, platform=None, artifact=None):
        return build_executable_inventory(
            artifact=self.data if artifact is None else artifact,
            artifact_path="bin/TroyHDPlatinum_v1_3_0.bin",
            segment_manifest=self.segments if segments is None else segments,
            decoded_manifest=self.decoded if decoded is None else decoded,
            platform_evidence=self.platform if platform is None else platform,
        )


class InventoryFactsTests(_ArtifactBacked):
    def test_artifact_identity_is_preserved(self) -> None:
        record = self.inventory["artifact"]
        self.assertEqual(record["sha256"], EXPECTED_SHA256)
        self.assertEqual(record["size"], EXPECTED_SIZE)
        self.assertEqual(record["path"], "bin/TroyHDPlatinum_v1_3_0.bin")

    def test_phase04_partitions_every_carved_segment(self) -> None:
        summary = self.inventory["summary"]
        self.assertEqual(summary["carved_regions"], 16)
        self.assertEqual(summary["phase04_plaintext_regions"], 7)
        self.assertEqual(summary["phase04_blocked_regions"], 9)
        self.assertEqual(summary["phase04_decoded_regions"], 0)
        self.assertEqual(len(self.inventory["segments"]), 16)

    def test_payload_labels_are_not_counted_as_executable_code(self) -> None:
        summary = self.inventory["summary"]
        self.assertEqual(summary["payload_regions"], 9)
        self.assertEqual(summary["encoded_payload_candidates"], 8)
        self.assertEqual(summary["confirmed_executable_ranges"], 0)
        self.assertEqual(summary["mapped_memory_blocks"], 0)
        self.assertEqual(summary["instructions_emitted"], 0)

    def test_each_source_range_is_rehashed_from_the_original_image(self) -> None:
        manifest = {row["segment"]: row for row in self.segments["segments"]}
        for row in self.inventory["segments"]:
            offset = int(manifest[row["region"]]["offset"], 16)
            length = int(manifest[row["region"]]["length"], 16)
            self.assertEqual(row["sha256"], manifest[row["region"]]["sha256"])
            self.assertEqual(row["sha256"], hashlib.sha256(self.data[offset:offset + length]).hexdigest())

    def test_encoded_regions_are_blocked_not_disassembled(self) -> None:
        for row in self.inventory["segments"]:
            if row["phase04_status"] == "blocked":
                self.assertEqual(row["disassembly_status"], "blocked-encoded-input")
                self.assertTrue(row["blocker"])
                self.assertNotEqual(row["mapping_status"], "mapped-executable")

    def test_plaintext_known_structures_are_not_marked_as_code(self) -> None:
        for row in self.inventory["segments"]:
            if row["phase04_status"] == "plaintext":
                self.assertEqual(row["code_candidate"], "no-current-code-evidence")
                self.assertEqual(row["disassembly_status"], "not-code-identified-data")

    def test_address_model_is_inherited_from_phase02(self) -> None:
        architecture = self.inventory["architecture"]
        self.assertEqual(architecture["language_id"], "MIPS:LE:32:default")
        self.assertEqual(architecture["endianness"], "little")
        self.assertEqual(architecture["instruction_width_bytes"], 4)
        self.assertEqual(architecture["isa_confidence"], "probable")
        self.assertEqual(architecture["entry_point"], None)
        self.assertEqual(architecture["entry_point_status"], "unresolved")

    def test_seven_candidate_lma_windows_are_disjoint_and_unmapped(self) -> None:
        expected_addresses = {
            "payload-1": (0x8FF00000, 0x15F90),
            "payload-2": (0x81600000, 0x2F460),
            "mid-payload": (0x816B8B40, 0x3EE18),
            "payload-3": (0x80010000, 0x3E5538),
            "bulk-tail": (0x81EBC170, 0x3EAB290),
            "pre-header": (0x85D67400, 0x400),
            "sphe-header-area": (0x9E000000, 0x2000),
        }
        windows = self.inventory["candidate_load_windows"]
        self.assertEqual(len(windows), 7)
        self.assertEqual(
            {row["region"]: (int(row["load_address"], 16), int(row["memory_size"], 16)) for row in windows},
            expected_addresses,
        )
        self.assertTrue(all(row["mapped"] is False for row in windows))
        self.assertTrue(all(row["permissions"] == "not-assigned" for row in windows))

    def test_all_inventory_checks_pass(self) -> None:
        self.assertTrue(all(row["passed"] for row in self.inventory["checks"]))


class ProjectAndReportTests(_ArtifactBacked):
    def test_project_uses_raw_mips_little_endian_settings(self) -> None:
        project = project_manifest(self.inventory)
        self.assertEqual(project["loader"]["format"], "raw-binary")
        self.assertEqual(project["processor"]["language_id"], "MIPS:LE:32:default")
        self.assertEqual(project["processor"]["endianness"], "little")
        self.assertEqual(project["processor"]["instruction_width_bytes"], 4)
        self.assertIsNone(project["loader"]["default_image_base"])
        self.assertIsNone(project["loader"]["entry_point"])

    def test_project_has_no_mapped_or_executable_memory_blocks(self) -> None:
        project = project_manifest(self.inventory)
        self.assertEqual(project["memory_blocks"], [])
        self.assertFalse(project["mapping_policy"]["mark_any_range_executable"])
        self.assertFalse(project["mapping_policy"]["map_stored_encoded_payloads"])
        self.assertEqual(len(project["candidate_load_windows"]), 7)

    def test_empty_disassembly_manifest_is_explicit_and_has_blockers(self) -> None:
        manifest = disassembly_manifest(self.inventory)
        self.assertEqual(manifest["instruction_count"], 0)
        self.assertEqual(manifest["function_count"], 0)
        self.assertEqual(manifest["mapped_memory_blocks"], 0)
        self.assertEqual(manifest["listings"], [])
        self.assertEqual(len(manifest["blockers"]), 9)
        self.assertTrue(manifest["overall_blocker"])

    def test_csv_contains_all_regions_and_offset_address_mappings(self) -> None:
        rows = list(csv.DictReader(render_map_csv(self.inventory).splitlines()))
        self.assertEqual(len(rows), 16)
        self.assertEqual(rows[0]["region"], "head-block-1")
        payload3 = next(row for row in rows if row["region"] == "payload-3")
        self.assertEqual(payload3["file_offset"], "0x0081000")
        self.assertEqual(payload3["load_address"], "0x80010000")
        self.assertEqual(payload3["load_end_exclusive"], "0x803F5538")
        self.assertEqual(payload3["mapping_status"], "candidate-load-window; not-mapped")

    def test_report_documents_blocker_and_noncompletion(self) -> None:
        report = render_inventory_markdown(self.inventory)
        for text in (
            "disassembly blocked",
            "no decoded executable bytes",
            "not a negative claim that the firmware contains no code",
            "MIPS:LE:32:default",
            "candidate load windows",
            "PHASE 05 is not reported complete",
            "executable-map.csv",
        ):
            self.assertIn(text.lower(), report.lower())

    def test_generated_products_are_deterministic_and_repository_relative(self) -> None:
        first = generated_products(self.inventory)
        second = generated_products(self.inventory)
        self.assertEqual(first, second)
        for content in first.values():
            self.assertNotIn(str(REPO_ROOT).encode(), content)
        self.assertEqual(set(first), {
            "reports/executable-map.json",
            "reports/executable-map.csv",
            "reports/executable-inventory.md",
            "analysis/firmware-project.json",
            "disassembly/manifest.json",
        })


class RejectionTests(_ArtifactBacked):
    def test_artifact_mismatch_is_rejected(self) -> None:
        with self.assertRaisesRegex(ExecutableInventoryError, "refers to sha256"):
            self.rebuild(artifact=b"not the supplied firmware")

    def test_segment_hash_mismatch_is_rejected(self) -> None:
        segments = copy.deepcopy(self.segments)
        segments["segments"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ExecutableInventoryError, "sha256 mismatch"):
            self.rebuild(segments=segments)

    def test_phase04_missing_classification_is_rejected(self) -> None:
        decoded = copy.deepcopy(self.decoded)
        decoded["blocked"].pop()
        with self.assertRaisesRegex(ExecutableInventoryError, "does not classify every carved region"):
            self.rebuild(decoded=decoded)

    def test_phase04_duplicate_classification_is_rejected(self) -> None:
        decoded = copy.deepcopy(self.decoded)
        duplicate = copy.deepcopy(decoded["blocked"][0])
        decoded["plaintext_regions"].append(duplicate)
        with self.assertRaisesRegex(ExecutableInventoryError, "appears in multiple"):
            self.rebuild(decoded=decoded)

    def test_phase04_wrong_offsets_are_rejected(self) -> None:
        decoded = copy.deepcopy(self.decoded)
        decoded["blocked"][0]["offset"] = "0x0000001"
        with self.assertRaisesRegex(ExecutableInventoryError, "does not match"):
            self.rebuild(decoded=decoded)

    def test_overlapping_file_ranges_are_rejected(self) -> None:
        segments = copy.deepcopy(self.segments)
        first, second = segments["segments"][:2]
        second["offset"] = first["offset"]
        second["offset_dec"] = first["offset_dec"]
        second["length"] = first["length"]
        second["length_dec"] = first["length_dec"]
        second["output_size"] = first["output_size"]
        second["end"] = first["end"]
        second["sha256"] = first["sha256"]
        decoded = copy.deepcopy(self.decoded)
        second_block = next(row for row in decoded["blocked"] if row["region"] == second["segment"])
        second_block["offset"] = first["offset"]
        second_block["length"] = first["length"]
        with self.assertRaisesRegex(ExecutableInventoryError, "file ranges overlap"):
            self.rebuild(segments=segments, decoded=decoded)

    def test_overlapping_candidate_load_windows_are_rejected(self) -> None:
        segments = copy.deepcopy(self.segments)
        payload2 = next(row for row in segments["segments"] if row["segment"] == "payload-2")
        payload2["load_addr"] = "0x80020000"
        with self.assertRaisesRegex(ExecutableInventoryError, "candidate load windows overlap"):
            self.rebuild(segments=segments)

    def test_endianness_and_processor_language_must_agree(self) -> None:
        platform = copy.deepcopy(self.platform)
        target = next(row for row in platform["candidates"] if row["dimension"] == "disassembler target (Ghidra)")
        target["candidate"] = target["candidate"].replace("MIPS:LE:32:default", "MIPS:BE:32:default")
        with self.assertRaisesRegex(ExecutableInventoryError, "conflicts with PHASE 02 endianness"):
            self.rebuild(platform=platform)


class CommandIntegrationTests(unittest.TestCase):
    def test_verify_cli_accepts_committed_products(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCANNER), "verify", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["schema"], "thdpl/phase05-verify/v1")
        self.assertEqual(payload["passed"], payload["total"])

    def test_map_cli_prints_all_sixteen_ranges(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCANNER), "regions"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("head-block-1", result.stdout)
        self.assertIn("container-trailer", result.stdout)
        output_lines = result.stdout.splitlines()
        self.assertEqual(len(output_lines) - 2, 16)  # heading + underline + 16 region rows


if __name__ == "__main__":
    unittest.main()
