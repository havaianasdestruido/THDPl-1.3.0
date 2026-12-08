"""PHASE 02 tests: evidence-bounded platform and architecture candidates.

The tests verify the interpretation boundaries as well as the bytes: a MIPS32
little-endian hypothesis may be recorded, but the report must not mark it as a
selected disassembler configuration while payloads remain unidentified.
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

from thdpl.artifact import REPO_ROOT, digests  # noqa: E402
from thdpl.platform import (  # noqa: E402
    REPORT_SCHEMA,
    artifact_label,
    build_platform_analysis,
    file_output_records,
    find_all,
    mips32_physical_alias,
    mips32_segment,
    render_candidates_csv,
)
from thdpl.provenance import log_entry  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "platform_id"
REPORTS = REPO_ROOT / "reports"
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"


class Phase02ProvenanceTests(unittest.TestCase):
    def test_log_entry_names_the_phase02_tool(self) -> None:
        entry = log_entry(
            phase="02",
            action="platform-hardware-isa-identification",
            command="python3 tools/platform_id scan",
            input_record={"path": "bin/TroyHDPlatinum_v1_3_0.bin"},
            outputs=[],
            tool_name="tools/platform_id",
        )
        self.assertEqual(entry["tool"]["name"], "tools/platform_id")

    def test_output_records_use_repository_relative_paths(self) -> None:
        report = REPORTS / "platform-identification.md"
        records = file_output_records([report], REPO_ROOT)
        self.assertEqual(records[0]["path"], "reports/platform-identification.md")
        self.assertNotIn("/home/", str(records[0]["path"]))


class MipsAddressTests(unittest.TestCase):
    def test_classifies_classic_mips32_segments_at_boundaries(self) -> None:
        vectors = {
            0x00000000: "KUSEG",
            0x7FFFFFFF: "KUSEG",
            0x80000000: "KSEG0",
            0x9FFFFFFF: "KSEG0",
            0xA0000000: "KSEG1",
            0xBFFFFFFF: "KSEG1",
            0xC0000000: "KSEG2",
            0xDFFFFFFF: "KSEG2",
            0xE0000000: "KSEG3",
            0xFFFFFFFF: "KSEG3",
        }
        for address, segment in vectors.items():
            with self.subTest(address=f"{address:#010x}"):
                self.assertEqual(mips32_segment(address), segment)

    def test_rejects_values_outside_unsigned_32_bit_range(self) -> None:
        self.assertIsNone(mips32_segment(-1))
        self.assertIsNone(mips32_segment(0x100000000))

    def test_physical_alias_uses_mips_direct_segment_mask(self) -> None:
        self.assertEqual(mips32_physical_alias(0x8FF00000), 0x0FF00000)
        self.assertEqual(mips32_physical_alias(0x81600000), 0x01600000)
        self.assertEqual(mips32_physical_alias(0x80010000), 0x00010000)

    def test_find_all_includes_overlapping_matches(self) -> None:
        self.assertEqual(find_all(b"aaaa", b"aa"), [0, 1, 2])
        self.assertEqual(find_all(b"anything", b""), [])


@unittest.skipUnless(ARTIFACT.is_file(), "supplied firmware image is not present")
class PlatformAnalysisTests(unittest.TestCase):
    def test_artifact_label_is_stable_for_external_inputs(self) -> None:
        self.assertEqual(artifact_label(ARTIFACT), "bin/TroyHDPlatinum_v1_3_0.bin")
        self.assertEqual(
            artifact_label(Path("/tmp/firmware-copy.bin")),
            "external-input/firmware-copy.bin",
        )

    @classmethod
    def setUpClass(cls) -> None:
        cls.data = ARTIFACT.read_bytes()
        cls.digest = digests(ARTIFACT)["sha256"]
        cls.analysis = build_platform_analysis(
            cls.data,
            "bin/TroyHDPlatinum_v1_3_0.bin",
            cls.digest,
        )

    def test_artifact_is_the_committed_phase00_image(self) -> None:
        self.assertEqual(self.digest, EXPECTED_SHA256)
        self.assertEqual(self.analysis.size, 13_352_976)

    def test_markers_are_rederived_at_the_expected_offsets(self) -> None:
        evidence = {row["name"]: row for row in self.analysis.marker_evidence()}
        self.assertEqual(evidence["platform_marker"]["occurrences"], 1)
        self.assertEqual(evidence["platform_marker"]["offsets"], ["0x0CBA000"])
        self.assertEqual(evidence["upgrade_filename"]["offsets"], ["0x007F038", "0x0CBA11C"])
        self.assertEqual(evidence["package_identity"]["offsets"], ["0x007F056", "0x0CBA13A"])

    def test_descriptor_address_values_are_candidate_evidence_only(self) -> None:
        candidates = self.analysis.address_candidates()
        self.assertEqual(len(candidates), 3)
        self.assertEqual(
            [row["little_endian"] for row in candidates],
            ["0x8FF00000", "0x81600000", "0x80010000"],
        )
        self.assertEqual(
            [row["little_endian_segment_if_mips32"] for row in candidates],
            ["KSEG0", "KSEG0", "KSEG0"],
        )
        self.assertEqual(
            [row["physical_alias_if_mips32"] for row in candidates],
            ["0x0FF00000", "0x01600000", "0x00010000"],
        )
        self.assertTrue(all(row["confidence"] == "hypothesis" for row in candidates))
        self.assertTrue(all("unverified" in row["interpretation"] for row in candidates))

    def test_known_architecture_and_os_string_scan_is_negative(self) -> None:
        scans = {row["term"]: row for row in self.analysis.text_scans()}
        for term in (
            "MIPS",
            "MIPS32",
            "Linux",
            "Linux version",
            "eCos",
            "SPHE1506",
            "SPHE1512",
            "GCC version",
            "GNU C compiler",
            "Buildroot",
        ):
            with self.subTest(term=term):
                self.assertEqual(scans[term]["ascii_occurrences"], 0)
                self.assertEqual(scans[term]["utf16le_occurrences"], 0)

    def test_entropy_is_reported_without_classifying_transform(self) -> None:
        rows = self.analysis.payload_entropy()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(7.9 < row["entropy_bits_per_byte"] <= 8.0 for row in rows))
        self.assertTrue(all("unresolved" in row["classification"] for row in rows))

    def test_architecture_invariants_pass_but_result_stays_provisional(self) -> None:
        checks = self.analysis.architecture_checks()
        self.assertTrue(all(check["verified"] for check in checks))
        payload = self.analysis.as_dict()
        self.assertEqual(payload["schema"], REPORT_SCHEMA)
        self.assertEqual(payload["status"], "provisional")
        self.assertEqual(payload["decision"]["leading_isa_candidate"], "MIPS32 little-endian")
        self.assertFalse(payload["decision"]["selected_for_disassembly"])
        self.assertIsNone(payload["decision"]["exact_soc"])
        self.assertIsNone(payload["decision"]["os"])
        self.assertIsNone(payload["decision"]["abi"])
        self.assertIsNone(payload["decision"]["entry_point"])
        self.assertEqual(payload["exit_criteria"]["exact_soc_identified"], "not met")

    def test_candidate_table_preserves_confidence_and_limitations(self) -> None:
        rows = self.analysis.candidates()
        isa = next(row for row in rows if row["subject"] == "CPU ISA and endian")
        endian = next(row for row in rows if row["subject"] == "CPU endianness")
        exact_soc = next(row for row in rows if row["subject"] == "exact SoC / board revision")
        runtime = next(row for row in rows if row["subject"] == "OS / runtime")
        load_addresses = [row for row in rows if row["subject"].startswith("load-address candidate")]
        entry_point = next(row for row in rows if row["subject"] == "entry point")
        self.assertEqual(isa["confidence"], "probable")
        self.assertIn("not yet selected", isa["candidate"])
        self.assertEqual(endian["confidence"], "probable")
        self.assertIn("Little-endian", endian["candidate"])
        self.assertEqual(len(load_addresses), 3)
        self.assertTrue(all(row["confidence"] == "hypothesis" for row in load_addresses))
        self.assertEqual(entry_point["confidence"], "unresolved")
        self.assertEqual(exact_soc["confidence"], "unresolved")
        self.assertIn("unresolved", runtime["confidence"])
        csv_text = render_candidates_csv(self.analysis)
        self.assertIn("subject,candidate,confidence,evidence,limitations,source_refs", csv_text)
        self.assertIn("MIPS32 little-endian", csv_text)
        self.assertIn("load-address candidate (0x0010000)", csv_text)
        self.assertIn("0x8FF00000", csv_text)

    def test_markdown_does_not_leak_machine_paths_and_cites_sources(self) -> None:
        report = self.analysis.render_markdown()
        payload = json.dumps(self.analysis.as_dict())
        self.assertIn("Status:** provisional", report)
        self.assertIn("not selected for disassembly", report)
        self.assertIn("[R1]", report)
        self.assertIn("https://github.com/Team-Proton/linux-sunplus-15xx", report)
        self.assertNotIn(str(REPO_ROOT), report)
        self.assertNotIn("/home/", report)
        self.assertNotIn(str(REPO_ROOT), payload)
        self.assertNotIn("/home/", payload)

    def test_analysis_log_traces_latest_platform_reports(self) -> None:
        entries = [
            json.loads(line)
            for line in (REPORTS / "analysis-log.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        phase02 = [entry for entry in entries if entry.get("phase") == "02"]
        self.assertTrue(phase02, "no PHASE 02 analysis-log record")
        latest = phase02[-1]
        self.assertEqual(latest["tool"]["name"], "tools/platform_id")
        self.assertEqual(latest["input"]["sha256"], EXPECTED_SHA256)
        recorded = {row["path"]: row for row in latest["outputs"]}
        current = file_output_records(
            [
                REPORTS / "platform-identification.md",
                REPORTS / "platform-identification.json",
                REPORTS / "platform-candidates.csv",
            ],
            REPO_ROOT,
        )
        for output in current:
            self.assertEqual(recorded.get(output["path"]), output)

    def test_cli_scan_regenerates_tracked_reports_byte_for_byte(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCANNER),
                    "scan",
                    "--no-log",
                    "--out-dir",
                    temporary,
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in (
                "platform-identification.md",
                "platform-identification.json",
                "platform-candidates.csv",
            ):
                with self.subTest(name=name):
                    self.assertEqual(
                        (Path(temporary) / name).read_bytes(),
                        (REPORTS / name).read_bytes(),
                    )

    def test_verify_cli_passes_without_claiming_phase_complete(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCANNER), "verify", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertEqual(payload["analysis_status"], "provisional")

    def test_cli_refuses_a_different_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            other = Path(temporary) / "other.bin"
            other.write_bytes(b"not the baselined firmware")
            completed = subprocess.run(
                [sys.executable, str(SCANNER), "verify", "--input", str(other)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn("committed baseline expects", completed.stdout)


if __name__ == "__main__":
    unittest.main()
