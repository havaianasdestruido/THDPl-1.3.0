"""PHASE 02 tests: hardware/ISA identification and platform report.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

Layers:
* unit tests over platform helpers (entropy, string extraction, opcode heuristics);
* artifact tests that re-derive PHASE 02 structural claims from the real image;
* integration tests that the committed reports regenerate byte-for-byte.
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
from thdpl.report_platform import render_platform_markdown  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "identify_platform"
REPORTS = REPO_ROOT / "reports"

EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "sphe_offset": 0xCBA000,
    "header_offset": 0xCBA000,
    "trailer_crc": 0x53EF35DD,
    "descriptor_offsets": [0x10000, 0x26400, 0x80000],
}

def _artifact_bytes() -> bytes:
    return ARTIFACT.read_bytes()


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.data = _artifact_bytes()
        cls.ev = P.PlatformEvidence(data=cls.data, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]).scan()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

class HelperTests(unittest.TestCase):
    def test_entropy_known(self) -> None:
        self.assertEqual(P.entropy(b""), 0.0)
        self.assertAlmostEqual(P.entropy(bytes(range(256))), 8.0, places=6)
        self.assertEqual(P.entropy(b"\x00" * 32), 0.0)

    def test_find_all(self) -> None:
        self.assertEqual(P.find_all(b"aSPHE15bSPHE15", b"SPHE15"), [1, 8])
        self.assertEqual(P.find_all(b"xxx", b"yyy"), [])
        self.assertEqual(P.find_all(b"abc", b""), [])

    def test_extract_strings_simple(self) -> None:
        data = b"\x00hello\x00world\x00\xff"
        strings = P.extract_strings(data, min_len=4)
        texts = [s for _, s in strings]
        self.assertIn("hello", texts)
        self.assertIn("world", texts)

    def test_opcode_histogram_mips(self) -> None:
        # Synthetic LE word with opcode 0 (R-type)
        data = b"\x00\x00\x00\x00" * 10  # opcode 0
        hist = P.opcode_histogram_mips(data, be=False)
        self.assertEqual(hist[0], 10)

    def test_arm_condition_histogram(self) -> None:
        # Build words where cond = 0xE (AL)
        words = []
        for _ in range(5):
            word = (0xE << 28) | 0x00A00000
            words.append(word.to_bytes(4, "little"))
        data = b"".join(words)
        hist = P.arm_condition_histogram(data)
        self.assertEqual(hist[0xE], 5)

    def test_mips_score_returns_expected_keys(self) -> None:
        score = P.mips_score(b"\x00\x00\x00\x00" * 100)
        self.assertIn("opcode_le_uniform_chi2", score)
        self.assertIn("opcode_be_uniform_chi2", score)
        self.assertIn("patterns_le", score)


# --------------------------------------------------------------------------- #
# Artifact structure
# --------------------------------------------------------------------------- #

class PlatformMarkerTests(_ArtifactBacked):
    def test_sphe_marker_present_at_expected_offset(self) -> None:
        idx = self.data.find(b"SPHE15")
        self.assertEqual(idx, EXPECTED["sphe_offset"])
        markers = [m for m in self.ev.markers if m["name"] == "platform-marker"]
        self.assertEqual(len(markers), 1)
        self.assertEqual(int(markers[0]["offset_int"]), EXPECTED["sphe_offset"])

    def test_upgrade_strings_occur_twice(self) -> None:
        urls = [m for m in self.ev.markers if m["name"] == "upgrade-url"]
        self.assertEqual(len(urls), 2)

    def test_descriptor_records_found(self) -> None:
        offsets = [int(r["record_offset_int"]) for r in self.ev.descriptor_records]
        self.assertEqual(offsets, EXPECTED["descriptor_offsets"])

    def test_header_fields_parsed(self) -> None:
        self.assertGreaterEqual(len(self.ev.header_fields), 20)
        # Check SPHE length field at CBA00C
        f = next(x for x in self.ev.header_fields if x.offset == 0xCBA00C)
        self.assertEqual(f.le, 0x00C3A000)
        self.assertEqual(f.be, 0x00A0C300)
        self.assertEqual(f.confidence, "probable")

    def test_loader_record_detected(self) -> None:
        self.assertTrue(self.ev.heuristics["loader_record"]["present"])
        self.assertEqual(self.ev.heuristics["loader_record"]["offset"], "0x0054A78")

    def test_ecb_hint_present(self) -> None:
        ecb = self.ev.heuristics["ecb_hint"]
        self.assertGreater(ecb["occurrences"], 1000)
        self.assertEqual(ecb["block_hex"], "556db9bb92d37f2d9464a989b6ac7902")


class ISACandidateTests(_ArtifactBacked):
    def test_at_least_six_candidates(self) -> None:
        self.assertGreaterEqual(len(self.ev.isa_candidates), 6)

    def test_mips_le_is_probable(self) -> None:
        mips = next(c for c in self.ev.isa_candidates if "MIPS32 LE" in c.name)
        self.assertEqual(mips.confidence, "probable")
        self.assertTrue(mips.evidence)
        self.assertTrue(mips.counter_evidence)

    def test_every_candidate_has_confidence_and_ghidra_language(self) -> None:
        for c in self.ev.isa_candidates:
            self.assertIn(c.confidence, P.CONFIDENCE_LEVELS)
            self.assertTrue(c.ghidra_language)
            self.assertIsNotNone(c.notes)

    def test_no_exact_soc_confirmed_from_sphe15_alone(self) -> None:
        # Operating rule: no confirmed exact SoC from marker only
        confirmed_exact = [
            c for c in self.ev.isa_candidates
            if c.confidence == "confirmed" and "SPHE1506" in c.name and "SoC" in c.name
        ]
        self.assertEqual(confirmed_exact, [])

    def test_arm_candidate_is_hypothesis_not_probable(self) -> None:
        arm = next(c for c in self.ev.isa_candidates if c.name.startswith("ARM32"))
        self.assertEqual(arm.confidence, "hypothesis")

    def test_riscv_is_unresolved(self) -> None:
        riscv = next(c for c in self.ev.isa_candidates if "RISC-V" in c.name)
        self.assertEqual(riscv.confidence, "unresolved")


class MemoryCandidateTests(_ArtifactBacked):
    def test_at_least_five_memory_candidates(self) -> None:
        self.assertGreaterEqual(len(self.ev.memory_candidates), 5)

    def test_header_candidates_include_60000000_and_b0000268(self) -> None:
        addrs = [m.address for m in self.ev.memory_candidates]
        self.assertIn(0x60000000, addrs)
        self.assertIn(0xB0000268, addrs)
        # But they must be hypothesis, not confirmed
        for m in self.ev.memory_candidates:
            if m.address in (0x60000000, 0xB0000268):
                self.assertEqual(m.confidence, "hypothesis")

    def test_all_memory_candidates_have_evidence(self) -> None:
        for m in self.ev.memory_candidates:
            self.assertTrue(m.evidence)


class OSCandidateTests(_ArtifactBacked):
    def test_four_os_candidates(self) -> None:
        self.assertEqual(len(self.ev.os_candidates), 4)
        names = {o["name"] for o in self.ev.os_candidates}
        self.assertIn("bare-metal / proprietary RTOS", names)
        self.assertIn("eCos", names)
        self.assertIn("Linux (kernel + rootfs)", names)

    def test_bare_metal_is_probable(self) -> None:
        bare = next(o for o in self.ev.os_candidates if "bare-metal" in o["name"])
        self.assertEqual(bare["confidence"], "probable")

    def test_ecos_is_hypothesis(self) -> None:
        ecos = next(o for o in self.ev.os_candidates if o["name"] == "eCos")
        self.assertEqual(ecos["confidence"], "hypothesis")

    def test_linux_is_unresolved(self) -> None:
        linux = next(o for o in self.ev.os_candidates if o["name"].startswith("Linux"))
        self.assertEqual(linux["confidence"], "unresolved")


class EndiannessTests(_ArtifactBacked):
    def test_container_le_confirmed_via_header(self) -> None:
        # SPHE length field LE matches geometry => container LE confirmed
        f = next(x for x in self.ev.header_fields if x.offset == 0xCBA00C)
        self.assertEqual(f.le, 0x00C3A000)

    def test_code_endianness_unresolved(self) -> None:
        # At least one payload has uniform opcode distribution for both LE/BE
        payload_heur = self.ev.heuristics.get("payload@0x0010400", {})
        if payload_heur:
            self.assertLess(payload_heur["mips"]["opcode_le_uniform_chi2"], 1000)
            self.assertLess(payload_heur["mips"]["opcode_be_uniform_chi2"], 1000)


class ExternalEvidenceTests(_ArtifactBacked):
    def test_external_evidence_cited_in_report(self) -> None:
        text = render_platform_markdown(self.ev)
        for needle in ("mips-license-2003", "sphe1506-mips-product", "sphe-burn-file"):
            self.assertIn(needle, text)

    def test_every_isa_candidate_cites_external_or_internal(self) -> None:
        for c in self.ev.isa_candidates:
            self.assertTrue(c.evidence or c.counter_evidence)


# --------------------------------------------------------------------------- #
# Report products
# --------------------------------------------------------------------------- #

class ReportProductTests(_ArtifactBacked):
    def test_json_schema_and_digest(self) -> None:
        payload = self.ev.as_dict()
        self.assertEqual(payload["schema"], "thdpl/platform-evidence/v1")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["artifact"]["size"], EXPECTED["size"])

    def test_markdown_states_every_exit_criterion(self) -> None:
        text = render_platform_markdown(self.ev)
        for needle in (
            "PHASE 02 exit criteria",
            "No exact SoC asserted solely from SPHE15",
            "Every architecture decision has a cited reason and confidence rating",
            "ISA candidates",
            "Memory map",
        ):
            self.assertIn(needle, text)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = render_platform_markdown(self.ev)
        self.assertNotIn(str(REPO_ROOT), text)

    def test_markdown_is_deterministic(self) -> None:
        self.assertEqual(render_platform_markdown(self.ev), render_platform_markdown(self.ev))


class CommittedReportTests(_ArtifactBacked):
    def test_platform_evidence_json_matches_fresh_scan(self) -> None:
        committed = json.loads((REPORTS / "platform-evidence.json").read_text(encoding="utf-8"))
        fresh = self.ev.as_dict()
        self.assertEqual(committed["artifact"]["sha256"], fresh["artifact"]["sha256"])
        self.assertEqual(len(committed["isa_candidates"]), len(fresh["isa_candidates"]))

    def test_platform_identification_report_is_current(self) -> None:
        committed = (REPORTS / "platform-identification.md").read_text(encoding="utf-8")
        fresh = render_platform_markdown(self.ev)
        self.assertEqual(committed, fresh)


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
        self.assertTrue(all(c["verified"] for c in payload["checks"]))

    def test_scan_writes_both_products(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("platform-evidence.json", "platform-identification.md"):
                p = Path(tmp) / name
                self.assertTrue(p.is_file(), name)
                self.assertGreater(p.stat().st_size, 0)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)

    def test_summary_reports_isa_candidates(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["size"], EXPECTED["size"])
        self.assertGreater(payload["isa_candidates"], 3)


if __name__ == "__main__":
    unittest.main()
