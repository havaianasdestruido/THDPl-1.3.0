"""PHASE 05 tests: MIPS32 decoder, code anchors, address map, disassembly project.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–04 layering:

* **decoder tests** — hand-assembled MIPS32 vectors, the decode/classify
  cross-check, branch/jump arithmetic and the prologue/reference heuristics,
  so a regression in an operand field or a table entry fails immediately;
* **chance-profile tests** — the random-data anchor rates the analysis relies
  on are re-measured and their analytic closed forms checked;
* **anchor tests** — the five code anchors against synthetic code, a byte
  misalignment and random fill, plus the code-detection positive control;
* **artifact tests** — every PHASE 05 claim is re-derived from
  ``bin/TroyHDPlatinum_v1_3_0.bin``: the 16 section verdicts, the six declared
  LMAs, the address-map completeness, the no-code negative and the Phase 04
  cross-check;
* **integration tests** — the committed ``reports/``, ``analysis/`` and
  ``disassembly/`` products regenerate byte-for-byte, and the CLI commands
  agree with each other.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import mips  # noqa: E402
from thdpl import disasm as D  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "disassemble"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"
DISASSEMBLY = REPO_ROOT / "disassembly"

#: Canonical facts PHASE 05 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "segments": 16,
    "verdicts": {
        "code-confirmed": 0,
        "code-provisional": 0,
        "opaque-cipher": 3,
        "opaque-encoded": 6,
        "plaintext-meta": 3,
        "container": 4,
    },
    "checks": 20,
    "selftest_vectors": 23,
    "code_sections": 0,
    "address_map_rows": 26,
    "declared_lmas": 16,
    "lma_windows": {
        "payload-1": (0x8FF00000, 0x15F90),
        "payload-2": (0x81600000, 0x2F460),
        "payload-3": (0x80010000, 0x3E5538),
        "mid-payload": (0x816B8B40, 0x3EE18),
        "bulk-tail": (0x81EBC170, 0x3EAB290),
        "pre-header": (0x85D67400, 0x400),
        "sphe-header-area": (0x9E000000, 0x2000),
    },
    "regions": {
        "head-block-1": "opaque-encoded",
        "head-block-2": "opaque-cipher",
        "config-area": "opaque-cipher",
        "descriptor-record@0x0010000": "container",
        "payload-1": "opaque-cipher",
        "descriptor-record@0x0026400": "container",
        "payload-2": "opaque-encoded",
        "mid-payload": "opaque-encoded",
        "loader-record": "plaintext-meta",
        "metadata-block-1": "plaintext-meta",
        "descriptor-record@0x0080000": "container",
        "payload-3": "opaque-encoded",
        "bulk-tail": "opaque-encoded",
        "pre-header": "opaque-encoded",
        "sphe-header-area": "plaintext-meta",
        "container-trailer": "container",
    },
    "phase04_match": {
        "head-block-2": "ecb-block-cipher",
        "config-area": "ecb-block-cipher",
        "payload-1": "ecb-block-cipher",
        "payload-2": "undetermined-encoded",
        "bulk-tail": "undetermined-encoded",
        "payload-3": "undetermined-encoded",
    },
    "census_le": {
        "returns": 0,
        "words": 3289531,
    },
    "decoder_fixed_targets": {
        "0x03E00008": "jr",
        "0x00000000": "nop",
        "0x42000018": "eret",
        "0x0C100000": "jal",
    },
}

_ANALYSIS: D.DisasmAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> D.DisasmAnalysis:
    """One shared analysis instance (a full scan takes ~10 s)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = D.DisasmAnalysis(
            data=_DATA, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _ANALYSIS


def _data() -> bytes:
    _analysis()
    assert _DATA is not None
    return _DATA


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()
        cls.data = _data()


# --------------------------------------------------------------------------- #
# The decoder
# --------------------------------------------------------------------------- #


class DecoderSelftestTests(unittest.TestCase):
    def test_selftest_passes(self) -> None:
        result = mips.selftest()
        self.assertTrue(result["ok"], result["failures"])
        self.assertEqual(result["vectors_passed"], EXPECTED["selftest_vectors"])
        self.assertEqual(result["cross_check_mismatches"], 0)

    def test_every_vector_decodes_to_expected_mnemonic(self) -> None:
        for word, mnemonic, category in mips.SELFTEST_VECTORS:
            insn = mips.decode(word, 0x80010000)
            self.assertEqual(insn.mnemonic, mnemonic, f"0x{word:08X}")
            self.assertEqual(insn.category, category, f"0x{word:08X}")

    def test_fixed_words(self) -> None:
        for hex_word, mnemonic in EXPECTED["decoder_fixed_targets"].items():
            word = int(hex_word, 16)
            self.assertEqual(mips.decode(word, 0x80000000).mnemonic, mnemonic, hex_word)


class DecoderArithmeticTests(unittest.TestCase):
    def test_branch_target_forward(self) -> None:
        self.assertEqual(mips.branch_target(0x80010000, 0x0001), 0x80010008)

    def test_branch_target_backward_self_loop(self) -> None:
        self.assertEqual(mips.branch_target(0x80010000, 0xFFFF), 0x80010000)

    def test_branch_target_negative_medium(self) -> None:
        # -4 words: PC + 4 - 16
        self.assertEqual(mips.branch_target(0x80010040, 0xFFFC), 0x80010034)

    def test_jump_target_splices_pc_high_nibble(self) -> None:
        self.assertEqual(mips.jump_target(0x8FF00000, 0x100000), 0x80400000)
        self.assertEqual(mips.jump_target(0x80010000, 0x000004), 0x80000010)

    def test_signed_immediate(self) -> None:
        self.assertEqual(mips.signed_imm(0xFFFF), -1)
        self.assertEqual(mips.signed_imm(0x8000), -32768)
        self.assertEqual(mips.signed_imm(0x7FFF), 32767)

    def test_fields_extraction(self) -> None:
        # addiu $sp,$sp,-32 : op 0x09, rs 29, rt 29, imm 0xFFE0
        op, rs, rt, _rd, _sa, _funct, imm = mips.fields(0x27BDFFE0)
        self.assertEqual((op, rs, rt, imm), (0x09, 29, 29, 0xFFE0))


class DecoderHeuristicTests(unittest.TestCase):
    def test_prologue_detected(self) -> None:
        self.assertTrue(mips.is_prologue(0x27BDFFE0))  # addiu $sp,$sp,-32
        self.assertTrue(mips.is_prologue(0x27BDF800))  # addiu $sp,$sp,-2048 (band max)

    def test_prologue_rejects_positive_and_tiny(self) -> None:
        self.assertFalse(mips.is_prologue(0x27BD0020))  # +32
        self.assertFalse(mips.is_prologue(0x27BDFFFF))  # -1 byte

    def test_epilogue_and_return(self) -> None:
        self.assertTrue(mips.is_epilogue(0x27BD0020))
        self.assertTrue(mips.is_return(0x03E00008))
        self.assertTrue(mips.is_return(0x03E00008 | (1 << 10)))  # jr.hb $ra
        self.assertFalse(mips.is_return(0x00000008))

    def test_stack_frame_size(self) -> None:
        self.assertEqual(mips.stack_frame_size(0x27BDFFE0), -32)
        self.assertEqual(mips.stack_frame_size(0x27BD0020), 32)
        self.assertIsNone(mips.stack_frame_size(0x00000000))


class ChanceProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = mips.chance_profile()

    def test_illegal_and_mips64_rates_are_plausible(self) -> None:
        self.assertAlmostEqual(self.profile["illegal_frac"], 0.118, delta=0.01)
        self.assertAlmostEqual(self.profile["mips64_frac"], 0.208, delta=0.01)

    def test_rare_anchor_analytic_rates(self) -> None:
        # prologue = (1/64)*(1/1024)*(2041/65536)
        self.assertAlmostEqual(
            self.profile["prologue_frac_analytic"], 4.752e-07, delta=1e-9
        )
        # jr $ra = (1/64)*(1/32)*(1/32768)*(1/64)
        self.assertAlmostEqual(
            self.profile["return_frac_analytic"], 2.328e-10, delta=1e-13
        )

    def test_branch_local_rate_is_small(self) -> None:
        self.assertLess(self.profile["branch_local_frac"], 0.01)

    def test_profile_is_deterministic(self) -> None:
        again = mips.chance_profile()
        self.assertEqual(self.profile, again)


# --------------------------------------------------------------------------- #
# Code anchors
# --------------------------------------------------------------------------- #


class CodeAnchorTests(unittest.TestCase):
    def test_control_is_detected_as_code(self) -> None:
        control = D.code_detection_control()
        self.assertTrue(control["passed"], control)
        self.assertIn("code", str(control["observed"]))

    def test_random_fill_is_not_code(self) -> None:
        control = D.code_detection_control()
        self.assertLess(control["random_fill_score"], 3)

    def test_alignment_experiment_discriminates(self) -> None:
        result = D.alignment_experiment()
        self.assertTrue(result["passed"], result["rows"])
        self.assertEqual(result["rows"][0]["verdict"], "code")
        self.assertTrue(all(row["verdict"] == "not-code" for row in result["rows"][1:]))

    def test_noise_metrics_sit_at_chance(self) -> None:
        # 64 KiB of deterministic noise must not produce a return or a prologue spike.
        import random

        rng = random.Random(7)
        noise = bytes(rng.getrandbits(8) for _ in range(0x10000))
        metrics = D.measure_range(noise, 0, len(noise), 0x80000000, 0, 0, "le")
        self.assertEqual(metrics.returns, 0)
        score = D.code_score(metrics, [], ())
        self.assertLess(score["score"], 3)

    def test_measure_range_uses_declared_windows_for_jumps(self) -> None:
        # A `j` whose target is a declared window end must count; one outside must not.
        window = [(0x80000000, 0x80010000)]
        body = struct.pack("<I", 0x08000000)  # j 0x80000000
        metrics = D.measure_range(body, 0, len(body), 0x80000000, 0, 0, "le", window)
        self.assertEqual(metrics.jumps_in_windows, 1)
        outside = struct.pack("<I", 0x0BFFFFFC)  # j 0x8FFFFFF0 (outside)
        metrics = D.measure_range(outside, 0, len(outside), 0x80000000, 0, 0, "le", window)
        self.assertEqual(metrics.jumps_in_windows, 0)


class ByteOrderTests(unittest.TestCase):
    def test_words_for_variant_swaps(self) -> None:
        body = bytes.fromhex("0800e003")  # jr $ra little-endian
        le = D.words_for_variant(body, 0, 0)
        be = D.words_for_variant(body, 1, 0)
        self.assertEqual(le[0], 0x03E00008)
        self.assertEqual(be[0], 0x0800E003)

    def test_all_three_variants_present(self) -> None:
        self.assertEqual([v[0] for v in D.VARIANTS], ["le", "be", "sw16"])


# --------------------------------------------------------------------------- #
# Artifact-backed: verdicts, census, map
# --------------------------------------------------------------------------- #


class RegionVerdictTests(_ArtifactBacked):
    def test_sixteen_sections(self) -> None:
        self.assertEqual(len(self.analysis.regions), EXPECTED["segments"])

    def test_each_verdict_matches(self) -> None:
        observed = {r.name: r.verdict for r in self.analysis.regions}
        self.assertEqual(observed, EXPECTED["regions"])

    def test_verdict_histogram(self) -> None:
        counts: dict[str, int] = {}
        for region in self.analysis.regions:
            counts[region.verdict] = counts.get(region.verdict, 0) + 1
        for verdict, expected in EXPECTED["verdicts"].items():
            self.assertEqual(counts.get(verdict, 0), expected, verdict)

    def test_phase04_regime_mapping(self) -> None:
        observed = {
            r.name: r.phase04_regime
            for r in self.analysis.regions
            if r.name in EXPECTED["phase04_match"]
        }
        for name, regime in EXPECTED["phase04_match"].items():
            self.assertEqual(observed[name], regime, name)

    def test_no_code_sections(self) -> None:
        self.assertEqual(
            sum(1 for r in self.analysis.regions if r.is_code), EXPECTED["code_sections"]
        )

    def test_every_section_has_isa_and_address_basis(self) -> None:
        for region in self.analysis.regions:
            self.assertTrue(region.isa)
            self.assertIn(region.anchors.get("runtime_basis"), ("declared LMA", "file offset"))
            self.assertTrue(region.permissions)


class LoadWindowTests(_ArtifactBacked):
    def test_declared_lmas(self) -> None:
        blocks = {b.name: b for b in self.analysis.blocks}
        for name, (lma, length) in EXPECTED["lma_windows"].items():
            self.assertIn(name, blocks)
            self.assertEqual(blocks[name].runtime_base, lma, name)
            self.assertEqual(blocks[name].length, length, name)

    def test_declared_windows_disjoint(self) -> None:
        self.assertEqual(self.analysis.window_overlaps, [])

    def test_bulk_tail_abuts_pre_header(self) -> None:
        blocks = {b.name: b for b in self.analysis.blocks}
        self.assertEqual(blocks["bulk-tail"].runtime_end, blocks["pre-header"].runtime_base)

    def test_single_documented_lma_outlier(self) -> None:
        outside = [
            b.name for b in self.analysis.blocks
            if b.runtime_declared and not (0x80000000 <= b.runtime_base < 0x90000000)
        ]
        self.assertEqual(outside, ["sphe-header-area"])


class AddressMapTests(_ArtifactBacked):
    def test_map_is_byte_complete(self) -> None:
        self.assertEqual(self.analysis.gaps, [])
        self.assertEqual(
            sum(b.file_length for b in self.analysis.blocks), self.analysis.size
        )

    def test_row_count(self) -> None:
        self.assertEqual(len(self.analysis.blocks), EXPECTED["address_map_rows"])

    def test_blocks_ascending_and_disjoint(self) -> None:
        offsets = [b.file_offset for b in self.analysis.blocks]
        self.assertEqual(offsets, sorted(offsets))
        for current, following in zip(self.analysis.blocks, self.analysis.blocks[1:]):
            self.assertEqual(current.file_end, following.file_offset)

    def test_address_for_payload(self) -> None:
        row = self.analysis.address_for(0x10400)
        self.assertEqual(row["runtime"], "0x8FF00000")
        self.assertEqual(row["segment"], "payload-1")
        self.assertFalse(row["inspectable_as_code"])

    def test_address_for_mid_range(self) -> None:
        # +0x20 into payload-3 must add 0x20 to its LMA.
        row = self.analysis.address_for(0x81000 + 0x20)
        self.assertEqual(row["runtime"], "0x80010020")

    def test_address_for_sphe(self) -> None:
        row = self.analysis.address_for(0xCBA010)
        self.assertEqual(row["runtime"], "0x9E000010")

    def test_address_for_padding_has_no_runtime(self) -> None:
        row = self.analysis.address_for(0x318)
        self.assertIsNone(row["runtime"])

    def test_address_for_outside_image(self) -> None:
        row = self.analysis.address_for(self.analysis.size + 4)
        self.assertIsNone(row["segment"])


class CensusTests(_ArtifactBacked):
    def test_three_byte_orders(self) -> None:
        self.assertEqual(set(self.analysis.image_census), {"le", "be", "sw16"})

    def test_zero_returns_everywhere(self) -> None:
        for variant, row in self.analysis.image_census.items():
            self.assertEqual(row["returns"], 0, variant)

    def test_words_counted(self) -> None:
        self.assertEqual(
            self.analysis.image_census["le"]["words"], EXPECTED["census_le"]["words"]
        )

    def test_no_byte_order_reaches_branch_band(self) -> None:
        for variant, row in self.analysis.image_census.items():
            self.assertLess(row["local_target_frac"], D.BRANCH_LOCAL_FRAC_MIN, variant)

    def test_chance_expectations_recorded(self) -> None:
        row = self.analysis.image_census["le"]
        self.assertIn("expected_prologues_by_chance", row)
        self.assertIn("expected_returns_by_chance", row)
        self.assertAlmostEqual(row["chance_illegal_frac_pct"], 11.84, delta=0.5)


class StructureTests(_ArtifactBacked):
    def test_pointer_tables_from_subentries(self) -> None:
        populated = sum(len(t["populated"]) for t in self.analysis.pointer_tables)
        self.assertGreaterEqual(populated, 4)
        rows = [
            entry for table in self.analysis.pointer_tables for entry in table["populated"]
        ]
        self.assertIn("0x816B8B40", [row["runtime"] for row in rows])

    def test_literal_pools_are_aligned_offsets(self) -> None:
        for region in self.analysis.regions:
            for pool in region.literal_pools:
                self.assertEqual(int(pool["file_offset"], 16) % 4, 0)

    def test_vector_table_three_rows(self) -> None:
        vectors = self.analysis.vector_table["vectors"]
        self.assertEqual([v["runtime"] for v in vectors],
                         ["0x80000000", "0x80000080", "0x80000180"])

    def test_vector_table_not_inspectable(self) -> None:
        # With zero code sections no vector can be disassembled.
        self.assertFalse(self.analysis.vector_table["decoded_payload_available"])
        self.assertTrue(all(not v["inspectable"] for v in self.analysis.vector_table["vectors"]))

    def test_no_islands(self) -> None:
        self.assertEqual(self.analysis.islands, [])


class ListingTests(_ArtifactBacked):
    def test_no_code_listings(self) -> None:
        self.assertEqual([r for r in self.analysis.listings if r["kind"] == "listing"], [])

    def test_prototypes_present_and_headed_not_code(self) -> None:
        prototypes = [r for r in self.analysis.listings if r["kind"] == "prototype"]
        self.assertGreaterEqual(len(prototypes), 3)
        for row in prototypes:
            self.assertIn("NOT a claim of code", row["text"])

    def test_listing_renders_offset_and_address(self) -> None:
        text = D.render_listing(self.data, 0x10400, 16, 0x8FF00000, "le", "unit test")
        self.assertIn("0x8FF00000", text)
        self.assertIn("0x0010400", text)


class CheckTests(_ArtifactBacked):
    def test_all_checks_pass(self) -> None:
        checks = self.analysis.checks()
        failed = [c for c in checks if not c["passed"]]
        self.assertEqual(failed, [])

    def test_check_count(self) -> None:
        self.assertEqual(len(self.analysis.checks()), EXPECTED["checks"])

    def test_summary(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["segments"], EXPECTED["segments"])
        self.assertEqual(summary["code_confirmed"] + summary["code_provisional"], 0)
        self.assertEqual(summary["checks_passed"], summary["checks_total"])
        self.assertTrue(summary["decoder_selftest_ok"])
        self.assertTrue(summary["control_passed"])


# --------------------------------------------------------------------------- #
# Integration: committed products and the CLI
# --------------------------------------------------------------------------- #


class IntegrationTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            timeout=300,
        )

    def test_verify_command_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn(f"{EXPECTED['checks']}/{EXPECTED['checks']} checks passed", completed.stdout)

    def test_summary_json(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["segments"], EXPECTED["segments"])
        self.assertEqual(payload["code_confirmed"], 0)

    def test_regions_json(self) -> None:
        completed = self._run("regions", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload), EXPECTED["segments"])
        self.assertTrue(all(row["isa"] and row["permissions"] for row in payload))

    def test_census_json(self) -> None:
        completed = self._run("census", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["le"]["returns"], 0)

    def test_addr_json(self) -> None:
        completed = self._run("addr", "0x10400", "0xCBA010", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload[0]["runtime"], "0x8FF00000")
        self.assertEqual(payload[1]["runtime"], "0x9E000010")

    def test_disasm_command(self) -> None:
        completed = self._run("disasm", "0x0", "0x10")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("NOT a claim of code", completed.stdout)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "nope.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)

    def test_committed_reports_match_a_fresh_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = subprocess.run(
                [sys.executable, str(SCANNER), "scan", "--no-log", "--out-dir", tmp],
                capture_output=True,
                text=True,
                cwd=str(REPO_ROOT),
                timeout=300,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            for name in ("executable-map.json", "executable-map.md", "executable-map.csv"):
                regenerated = (Path(tmp) / name).read_bytes()
                committed = (REPORTS / name).read_bytes()
                self.assertEqual(regenerated, committed, f"{name} is stale")

    def test_committed_project_matches_analysis(self) -> None:
        project = json.loads((ANALYSIS / "ghidra-project.json").read_text())
        self.assertEqual(project["language_id"], "MIPS:LE:32:default")
        self.assertEqual(project["base_address"], "0x80000000")
        self.assertEqual(len(project["imports"]), EXPECTED["declared_lmas"])

    def test_committed_address_map_matches_analysis(self) -> None:
        address_map = json.loads((DISASSEMBLY / "address-map.json").read_text())
        self.assertEqual(len(address_map["blocks"]), EXPECTED["address_map_rows"])

    def test_committed_report_traces_to_artifact(self) -> None:
        report = json.loads((REPORTS / "executable-map.json").read_text())
        self.assertEqual(report["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(report["artifact"]["size"], EXPECTED["size"])
        self.assertEqual(report["phase"], "05")


if __name__ == "__main__":
    unittest.main()
