"""PHASE 02 tests: target-side hardware/ISA evidence and report reproducibility.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The tests intentionally keep family-level reference claims separate from
confirmed facts about the supplied firmware.
"""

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

from thdpl import artifact as art  # noqa: E402
from thdpl.platform import (  # noqa: E402
    MIPS_REFERENCE_LOAD_ADDRESS,
    REFERENCE_COMMIT,
    analyze_platform,
    render_json,
    render_markdown,
)
from thdpl.provenance import log_entry  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
ANALYZER = REPO_ROOT / "tools" / "identify_platform"
REPORTS = REPO_ROOT / "reports"
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_SIZE = 13_352_976


@unittest.skipUnless(ARTIFACT.is_file(), "supplied firmware image is not present")
class PlatformAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = ARTIFACT.read_bytes()
        cls.analysis = analyze_platform(
            cls.data,
            "bin/TroyHDPlatinum_v1_3_0.bin",
            expected_sha256=EXPECTED_SHA256,
            expected_size=EXPECTED_SIZE,
        )
        cls.markdown = render_markdown(cls.analysis)
        cls.machine_json = render_json(cls.analysis)

    def test_artifact_identity_is_the_phase00_baseline(self) -> None:
        self.assertEqual(len(self.data), EXPECTED_SIZE)
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), EXPECTED_SHA256)
        self.assertEqual(self.analysis["artifact"]["sha256"], EXPECTED_SHA256)
        self.assertEqual(self.analysis["artifact"]["size_hex"], "0xCBC010")

    def test_target_markers_are_direct_observations(self) -> None:
        observations = self.analysis["observations"]
        self.assertEqual(observations["platform_marker"]["offsets"], ["0x0CBA000"])
        self.assertEqual(len(observations["upgrade_metadata"]["url_offsets"]), 2)
        self.assertEqual(len(observations["upgrade_metadata"]["identity_offsets"]), 2)
        self.assertEqual(observations["platform_marker"]["presence_confidence"], "confirmed")
        self.assertEqual(observations["platform_marker"]["family_interpretation_confidence"], "probable")

    def test_header_length_candidate_matches_the_last_descriptor_only_probably(self) -> None:
        field = self.analysis["observations"]["header_region_length_candidate"]
        self.assertEqual(field["u32_little"], "0x00C3A000")
        self.assertEqual(field["u32_big"], "0x00A0C300")
        self.assertEqual(field["little_endian_implied_start"], "0x0080000")
        self.assertTrue(field["implied_start_matches_last_descriptor"])
        self.assertEqual(field["confidence"], "probable")

    def test_all_descriptor_field18_values_are_hypotheses_not_facts(self) -> None:
        candidates = self.analysis["descriptor_address_candidates"]
        self.assertEqual([item["field_value"] for item in candidates], [
            "0x8FF00000", "0x81600000", "0x80010000",
        ])
        self.assertTrue(all(item["in_mips32_kseg0_if_interpreted_as_virtual_address"] for item in candidates))
        self.assertTrue(all(item["semantic_confidence"] == "hypothesis" for item in candidates))

    def test_payload_entropy_is_not_used_as_architecture_evidence(self) -> None:
        candidates = self.analysis["descriptor_address_candidates"]
        self.assertTrue(all(item["payload_entropy_bits_per_byte"] > 7.99 for item in candidates))
        self.assertIn("ambiguous", self.markdown)
        self.assertIn("does not establish compression, encryption, or code", self.markdown)
        self.assertTrue(all(item["semantic_confidence"] == "hypothesis" for item in candidates))

    def test_family_level_isa_candidate_is_not_selected_for_disassembly(self) -> None:
        decision = self.analysis["disassembler_decision"]
        self.assertFalse(decision["selected"])
        self.assertIn("MIPS32 Release 2", decision["provisional_candidate"])
        self.assertIn("family level only", decision["confidence"])
        self.assertIn("no target payload has been validated", decision["reason"])
        self.assertIn("not selected for disassembly yet", self.markdown)

    def test_exact_soc_entrypoint_memory_and_runtime_stay_unresolved(self) -> None:
        candidate_by_topic = {
            item["topic"]: item for item in self.analysis["candidate_register"]
        }
        for topic in ("exact SoC / board revision", "entry point / memory map", "OS / runtime / ABI"):
            self.assertEqual(candidate_by_topic[topic]["candidate"], "unresolved")
            self.assertEqual(candidate_by_topic[topic]["confidence"], "unresolved")
        self.assertEqual(self.analysis["summary"]["disassembler_selected"], False)

    def test_reference_load_address_is_only_a_cross_reference(self) -> None:
        self.assertEqual(MIPS_REFERENCE_LOAD_ADDRESS, 0x80010000)
        matching = [
            item for item in self.analysis["descriptor_address_candidates"]
            if int(item["field_value"], 16) == MIPS_REFERENCE_LOAD_ADDRESS
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["semantic_confidence"], "hypothesis")
        self.assertIn("not an entry point", self.markdown)

    def test_family_references_are_pinned_and_explicitly_non_vendor(self) -> None:
        references = self.analysis["references"]
        self.assertGreaterEqual(len(references), 4)
        self.assertTrue(all(REFERENCE_COMMIT in item["url"] for item in references))
        self.assertIn("community Linux port, not a vendor-authored", self.markdown)
        self.assertIn("cannot be used to identify the exact SoC", self.markdown)

    def test_negative_os_and_executable_signatures_are_caveated(self) -> None:
        signatures = {
            item["name"]: item["occurrence_count"]
            for item in self.analysis["observations"]["signature_scan"]
        }
        self.assertEqual(signatures, {"ELF": 0, "uImage": 0, "squashfs": 0, "ubifs": 0})
        os_markers = self.analysis["observations"]["os_ascii_markers"]
        self.assertTrue(all(item["occurrence_count"] == 0 for item in os_markers))
        self.assertIn("absence is not proof", self.markdown)
        self.assertIn("raw/proprietary payloads remain possible", self.markdown)

    def test_all_evidence_checks_pass_without_closing_the_phase(self) -> None:
        checks = self.analysis["checks"]
        self.assertEqual(len(checks), self.analysis["summary"]["checks_total"])
        self.assertTrue(all(item["passed"] for item in checks))
        self.assertEqual(self.analysis["status"], "in_progress")
        self.assertIn("PHASE 02 remains **in progress**", self.markdown)

    def test_analysis_log_can_identify_the_phase02_tool(self) -> None:
        entry = log_entry(
            phase="02",
            action="platform-identification",
            command="python3 tools/identify_platform scan",
            input_record={"path": "bin/TroyHDPlatinum_v1_3_0.bin"},
            outputs=[],
            tool_name="tools/identify_platform",
            tool_version="0.1.0",
        )
        self.assertEqual(
            entry["tool"],
            {"name": "tools/identify_platform", "version": "0.1.0"},
        )

    def test_report_serialization_is_deterministic_and_machine_readable(self) -> None:
        self.assertEqual(render_markdown(self.analysis), self.markdown)
        self.assertEqual(render_json(self.analysis), self.machine_json)
        payload = json.loads(self.machine_json)
        self.assertEqual(payload["schema"], "thdpl/platform-identification/v1")
        self.assertEqual(payload["phase"], "02")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED_SHA256)

    def test_report_does_not_contain_host_paths(self) -> None:
        self.assertNotIn(str(REPO_ROOT), self.markdown)
        self.assertNotIn("/home/", self.markdown)
        self.assertNotIn(str(REPO_ROOT), self.machine_json)


class PlatformCliTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ANALYZER), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=180,
        )

    def test_scan_writes_both_products_from_the_baselined_file(self) -> None:
        before = art.digests(ARTIFACT)["sha256"]
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--no-log", "--out-dir", tmp)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            json_path = Path(tmp) / "platform-identification.json"
            markdown_path = Path(tmp) / "platform-identification.md"
            self.assertTrue(json_path.is_file())
            self.assertTrue(markdown_path.is_file())
            self.assertEqual(json.loads(json_path.read_text())["artifact"]["sha256"], EXPECTED_SHA256)
            self.assertIn("PHASE 02 — Platform and executable-architecture identification", markdown_path.read_text())
        self.assertEqual(art.digests(ARTIFACT)["sha256"], before)

    def test_verify_json_passes_for_committed_report_products(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["passed"], payload["total"])
        self.assertEqual(payload["phase_status"], "in_progress")

    def test_summary_reports_provisional_isa(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["exact_soc"], "unresolved")
        self.assertFalse(payload["disassembler_selected"])
        self.assertIn("MIPS32", payload["isa_candidate"])

    def test_missing_input_fails_without_fallback(self) -> None:
        completed = self._run("summary", "--input", "bin/does-not-exist.bin")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("not found", completed.stdout.lower())

    def test_different_input_fails_against_committed_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp) / "other.bin"
            other.write_bytes(b"not the supplied firmware")
            completed = self._run("summary", "--input", str(other))
            self.assertEqual(completed.returncode, 2)
            self.assertIn("does not match the committed PHASE 00 baseline", completed.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
