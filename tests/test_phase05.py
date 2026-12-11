"""PHASE 05 tests: gate, encoder round-trip, listings, map, project, products.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–04 layering:

* **pure unit tests** over the PHASE 05 helpers -- the encoder round-trip
  (hand-assembled MIPS words decoded back by capstone), the gate's rejection
  of uniform padding and dominant-block ciphertext, listing rendering with
  explicit file-offset/VA columns, and the engine-capability declarations;
* **artifact tests** that re-derive every PHASE 05 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- 32-row tiling, the 7 load windows,
  the 50/50 gate controls, the seeded random band, zero nominated code
  ranges, zero executable signatures, the whole-image front-block absence,
  and the PHASE 04 verdict reconciliation;
* **integration tests** that the committed ``reports/executable-map.*``,
  ``analysis/firmware-project.json`` and ``disassembly/*`` products
  regenerate byte-for-byte (one subprocess ``scan``).

The capstone engine is required for everything that scores bytes; without it
(``pip install -r requirements.txt``) those tests skip so the PHASE 00–04
workflows stay green, while the static product checks still run.
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import disasm as D  # noqa: E402
from thdpl import execmap as E  # noqa: E402

HAVE_CAPSTONE = D.HAVE_CAPSTONE
NEEDS_ENGINE = unittest.skipUnless(
    HAVE_CAPSTONE, "capstone not installed (pip install -r requirements.txt)"
)

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "inventory_code"
REPORTS = REPO_ROOT / "reports"
ANALYSIS_DIR = REPO_ROOT / "analysis"
DISASSEMBLY = REPO_ROOT / "disassembly"

#: Canonical facts PHASE 05 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "rows": 32,
    "segments": 16,
    "blocked": 9,
    "no_code_evidence": 8,
    "padding": 15,
    "load_windows": 7,
    "memory_blocks": 7,
    "entry_candidates": 7,
    "vectors": 4,
    "string_anchors": 4,
    "blockers": 3,
    "fallback_languages": 4,
    "engines": 5,
    "windows_scored": 25673,
    "fallback_rows": 6,
    "candidates": 0,
    "exemplars": 8,
    "controls": 50,
    "checks": 27,
    "signature_hits": 0,
    "front_block_bytes": 416,
    "front_block_longest": 0,
    "language": "MIPS:LE:32:default",
    "endian": "little",
    "instruction_width": 4,
    "gates": {
        "window": 1024,
        "stride": 512,
        "valid": 0.90,
        "in_window": 0.40,
        "branches": 6,
        "dominance": 0.50,
    },
    "capability_limitations": ["mips32-micro-le", "thumb-le"],
    "load_window_map": {
        "payload-1": 0x8FF00000,
        "payload-2": 0x81600000,
        "mid-payload": 0x816B8B40,
        "payload-3": 0x80010000,
        "bulk-tail": 0x81EBC170,
        "pre-header": 0x85D67400,
        "sphe-header-area": 0x9E000000,
    },
}

_ANALYSIS: E.ExecMapAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> E.ExecMapAnalysis:
    """One shared analysis instance (a full sweep takes minutes)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = E.ExecMapAnalysis(
            data=_DATA, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _ANALYSIS


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_CAPSTONE:
            raise unittest.SkipTest("capstone not installed")
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()


# --------------------------------------------------------------------------- #
# Pure unit tests: encoder, gate, rendering
# --------------------------------------------------------------------------- #


@NEEDS_ENGINE
class EncoderRoundTripTests(unittest.TestCase):
    """The hand assembler's words must decode back exactly."""

    def test_synthetic_function_round_trips(self) -> None:
        assembled = D.build_synthetic_function()
        score = D.score_window(
            "mips32-le", assembled, base=0, seg_lo=0, seg_hi=len(assembled)
        )
        for expected in ("addiu", "sw", "lw", "beqz", "bnez", "bne", "jal", "jr"):
            self.assertIn(expected, score.mnemonics, expected)
        self.assertEqual(score.valid_rate, 1.0)
        self.assertGreaterEqual(score.branches, D.GATE_MIN_BRANCHES)
        self.assertEqual(score.in_window_rate, 1.0)

    def test_gate_nominates_known_code_under_primary(self) -> None:
        assembled = D.build_synthetic_function()
        score = D.score_window(
            "mips32-le", assembled, base=0, seg_lo=0, seg_hi=len(assembled)
        )
        verdict, _reason = D.classify_window(score)
        self.assertEqual(verdict, "candidate")

    def test_gate_accepts_trid_front_block_under_primary(self) -> None:
        from thdpl.decode import TRID_FRONT_BLOCK

        score = D.score_window(
            "mips32-le", TRID_FRONT_BLOCK, base=0, seg_lo=0, seg_hi=len(TRID_FRONT_BLOCK)
        )
        verdict, _reason = D.classify_window(score)
        self.assertEqual(verdict, "candidate")
        self.assertGreaterEqual(score.branches, D.GATE_MIN_BRANCHES)


@NEEDS_ENGINE
class GateRejectionTests(unittest.TestCase):
    """The anchors that keep data from being labelled code."""

    def test_uniform_padding_is_rejected(self) -> None:
        for fill in (b"\x00", b"\xff"):
            chunk = fill * D.WINDOW_SIZE
            for engine in ("mips32-le", "arm-le"):
                score = D.score_window(engine, chunk, base=0, seg_lo=0, seg_hi=len(chunk))
                verdict, _reason = D.classify_window(score)
                self.assertNotEqual(verdict, "candidate", (fill, engine))

    def test_pattern_a_ciphertext_is_rejected(self) -> None:
        from thdpl.carve import PATTERN_A

        chunk = (PATTERN_A * (D.WINDOW_SIZE // len(PATTERN_A) + 1))[: D.WINDOW_SIZE]
        for engine in ("mips32-le", "arm-le"):
            score = D.score_window(engine, chunk, base=0, seg_lo=0, seg_hi=len(chunk))
            verdict, _reason = D.classify_window(score)
            self.assertNotEqual(verdict, "candidate", engine)
            # rejected even though raw validity can be 1.0 for such runs
            self.assertGreater(score.dominant_block, D.GATE_MAX_DOMINANT_BLOCK)

    def test_wrong_engines_reject_known_code(self) -> None:
        assembled = D.build_synthetic_function()
        for engine in ("mips32-be", "mips32-micro-le", "arm-le", "thumb-le"):
            score = D.score_window(
                engine, assembled, base=0, seg_lo=0, seg_hi=len(assembled)
            )
            verdict, _reason = D.classify_window(score)
            self.assertNotEqual(verdict, "candidate", engine)


@NEEDS_ENGINE
class ListingRenderTests(unittest.TestCase):

    def test_listing_has_offset_and_va_columns(self) -> None:
        assembled = D.build_synthetic_function()
        listing = D.render_listing(
            "mips32-le", assembled, file_offset=0x1000, va_base=0x8FF00000, source="x"
        )
        self.assertIn("file_offset", listing)
        self.assertIn("file range  : 0x0001000..", listing)
        self.assertIn("0x00001000", listing)   # first instruction's file offset
        self.assertIn("0x8FF00000", listing)   # first instruction's VA

    def test_listing_truncates_long_ranges(self) -> None:
        # ~1900 instructions worth of known-good encoding, capped at 16 lines
        chunk = D.build_synthetic_function() * 64
        listing = D.render_listing(
            "mips32-le", chunk, file_offset=0, va_base=None, source="x",
            max_instructions=16,
        )
        self.assertIn("listing truncated", listing)

    def test_listing_without_va_marks_dash(self) -> None:
        assembled = D.build_synthetic_function()
        listing = D.render_listing(
            "mips32-le", assembled, file_offset=0, va_base=None, source="x"
        )
        self.assertIn("no established runtime mapping", listing)


@NEEDS_ENGINE
class EngineCapabilityTests(unittest.TestCase):
    """The two incapable engines are declared, not silently dropped.

    ``ENGINE_SPECS`` is built from capstone's arch/mode constants, so the
    class needs the engine even though it only asserts declarations.
    """

    def test_five_engines_are_scored(self) -> None:
        self.assertEqual(len(D.ENGINE_SPECS), EXPECTED["engines"])

    def test_capability_limitations_are_documented(self) -> None:
        limited = sorted(name for name, cap in D.ENGINE_CAPABILITY.items() if cap)
        self.assertEqual(limited, sorted(EXPECTED["capability_limitations"]))
        for name in EXPECTED["capability_limitations"]:
            self.assertTrue(D.ENGINE_CAPABILITY[name])
            self.assertIn(name, D.ENGINE_SPECS)

    def test_primary_engines_can_nominate(self) -> None:
        for name in ("mips32-le", "mips32-be", "arm-le"):
            self.assertIsNone(D.ENGINE_CAPABILITY[name], name)

    def test_gate_thresholds_match_the_frozen_calibration(self) -> None:
        self.assertEqual(D.WINDOW_SIZE, EXPECTED["gates"]["window"])
        self.assertEqual(D.WINDOW_STRIDE, EXPECTED["gates"]["stride"])
        self.assertEqual(D.GATE_MIN_VALID_RATE, EXPECTED["gates"]["valid"])
        self.assertEqual(D.GATE_MIN_IN_WINDOW_RATE, EXPECTED["gates"]["in_window"])
        self.assertEqual(D.GATE_MIN_BRANCHES, EXPECTED["gates"]["branches"])
        self.assertEqual(D.GATE_MAX_DOMINANT_BLOCK, EXPECTED["gates"]["dominance"])


# --------------------------------------------------------------------------- #
# Static product tests (run without capstone too)
# --------------------------------------------------------------------------- #


class StaticProductTests(unittest.TestCase):
    """Committed products: structure and canonical facts, no re-analysis."""

    def _json(self) -> dict:
        return json.loads((REPORTS / "executable-map.json").read_text(encoding="utf-8"))

    def test_requirements_pins_capstone(self) -> None:
        text = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("capstone==", text)

    def test_committed_json_facts(self) -> None:
        payload = self._json()
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["artifact"]["size"], EXPECTED["size"])
        summary = payload["summary"]
        self.assertEqual(summary["rows"], EXPECTED["rows"])
        self.assertEqual(summary["candidates"], EXPECTED["candidates"])
        self.assertEqual(summary["controls_passed"], EXPECTED["controls"])
        self.assertEqual(summary["checks"], EXPECTED["checks"])
        self.assertEqual(summary["checks_failed"], 0)
        self.assertEqual(summary["load_windows"], EXPECTED["load_windows"])
        self.assertEqual(summary["signature_hits"], EXPECTED["signature_hits"])
        self.assertEqual(
            summary["front_block_longest_match"], EXPECTED["front_block_longest"]
        )
        self.assertEqual(payload["sweep"]["candidate_count"], EXPECTED["candidates"])
        self.assertEqual(payload["sweep"]["windows_scored"], EXPECTED["windows_scored"])
        self.assertEqual(
            payload["engine"]["gate"]["min_in_window_rate"], EXPECTED["gates"]["in_window"]
        )

    def test_committed_json_documents_capability_limitations(self) -> None:
        engine = self._json()["engine"]
        limited = sorted(
            name for name, cap in engine["capability_limitations"].items() if cap
        )
        self.assertEqual(limited, sorted(EXPECTED["capability_limitations"]))
        self.assertEqual(engine["name"], "capstone")

    def test_committed_csv_tiles_the_image(self) -> None:
        with (REPORTS / "executable-map.csv").open(encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), EXPECTED["rows"])
        cursor = 0
        for row in rows:
            self.assertEqual(int(row["file_offset_dec"]), cursor, row)
            cursor += int(row["length_dec"])
        self.assertEqual(cursor, EXPECTED["size"])

    def test_committed_project_geometry(self) -> None:
        project = json.loads(
            (ANALYSIS_DIR / "firmware-project.json").read_text(encoding="utf-8")
        )
        language = project["language"]
        self.assertEqual(language["ghidra_id"], EXPECTED["language"])
        self.assertEqual(language["endian"], EXPECTED["endian"])
        self.assertEqual(language["instruction_width"], EXPECTED["instruction_width"])
        self.assertEqual(len(project["fallback_languages"]), EXPECTED["fallback_languages"])
        self.assertEqual(len(project["memory_blocks"]), EXPECTED["memory_blocks"])
        self.assertEqual(len(project["entry_candidates"]), EXPECTED["entry_candidates"])
        self.assertEqual(len(project["vectors"]), EXPECTED["vectors"])
        self.assertEqual(len(project["string_anchors"]), EXPECTED["string_anchors"])
        self.assertEqual(len(project["blockers"]), EXPECTED["blockers"])
        self.assertEqual(project["confirmed_code_ranges"], [])
        for block in project["memory_blocks"]:
            self.assertIn("file_offset", block)
            self.assertIn("base_address", block)
            self.assertIn("permissions", block)
            self.assertIn("init_state", block)
        self.assertEqual(project["container_file_block"]["permissions"], "r--")

    def test_disassembly_products_exist(self) -> None:
        for rel in ("README.md", "address-map.csv", "scorecard.md",
                    "reference/trid-front-block.lst"):
            path = DISASSEMBLY / rel
            self.assertTrue(path.is_file(), rel)
            self.assertGreater(path.stat().st_size, 0, rel)
        rejected = sorted((DISASSEMBLY / "rejected").glob("*.lst"))
        self.assertGreaterEqual(len(rejected), 1)

    def test_reference_listing_is_known_code_and_positive(self) -> None:
        text = (DISASSEMBLY / "reference" / "trid-front-block.lst").read_text(
            encoding="utf-8"
        )
        self.assertIn("positive control", text)
        self.assertIn("EXTERNAL", text)
        self.assertIn("CANDIDATE", text)
        self.assertIn("mips32-le", text)
        self.assertIn("file_offset", text)

    def test_rejected_listings_all_carry_the_rejection_reason(self) -> None:
        listings = sorted((DISASSEMBLY / "rejected").glob("*.lst"))
        self.assertEqual(len(listings), EXPECTED["exemplars"])
        for path in listings:
            text = path.read_text(encoding="utf-8")
            self.assertIn("REJECTED", text, path.name)
            self.assertIn("file_offset", text, path.name)
            self.assertIn("near-miss window", text, path.name)

    def test_report_states_the_verdict_and_project(self) -> None:
        text = (REPORTS / "executable-map.md").read_text(encoding="utf-8")
        self.assertIn(EXPECTED["sha256"], text)
        self.assertIn(EXPECTED["language"], text)
        self.assertIn("analysis/firmware-project.json", text)
        self.assertIn("tools/inventory_code scan", text)
        self.assertIn("0 candidate ranges", text)


# --------------------------------------------------------------------------- #
# Artifact-backed tests (capstone required)
# --------------------------------------------------------------------------- #


@NEEDS_ENGINE
class InventoryTests(_ArtifactBacked):

    def test_rows_tile_every_byte(self) -> None:
        cursor = 0
        for row in self.analysis.rows:
            self.assertEqual(row.offset, cursor, row.row_id)
            cursor = row.end
        self.assertEqual(cursor, EXPECTED["size"])
        self.assertEqual(len(self.analysis.rows), EXPECTED["rows"])

    def test_status_counts(self) -> None:
        summary = self.analysis.summary()
        statuses = summary["by_code_status"]
        self.assertEqual(statuses["blocked-pending-decode"], EXPECTED["blocked"])
        self.assertEqual(statuses["no-code-evidence"], EXPECTED["no_code_evidence"])
        self.assertEqual(statuses["not-code-padding"], EXPECTED["padding"])

    def test_load_windows_are_re_derived(self) -> None:
        windows = {name: lo for lo, _hi, name in self.analysis.load_windows()}
        self.assertEqual(windows, EXPECTED["load_window_map"])

    def test_every_payload_row_is_blocked_not_code(self) -> None:
        for row in self.analysis.rows:
            if row.classification.startswith("encoded-"):
                self.assertEqual(row.code_status, "blocked-pending-decode", row.source)
                self.assertTrue(row.isa, row.source)
                self.assertIn("PHASE 04", row.evidence, row.source)

    def test_no_row_claims_confirmed_code(self) -> None:
        self.assertEqual(len(self.analysis.candidates), EXPECTED["candidates"])
        self.assertTrue(
            all(r.code_status != "code-candidate" for r in self.analysis.rows)
        )

    def test_controls_all_pass(self) -> None:
        controls = self.analysis.controls
        self.assertEqual(controls["passed"], EXPECTED["controls"])
        self.assertEqual(controls["total"], EXPECTED["controls"])
        self.assertTrue(all(c["passed"] for c in controls["controls"]))

    def test_known_code_is_candidate_and_wrong_engines_reject(self) -> None:
        by_key = {
            (c["control"], c["engine"]): c["observed"]
            for c in self.analysis.controls["controls"]
        }
        self.assertEqual(by_key[("trid-front-block", "mips32-le")], "candidate")
        self.assertEqual(by_key[("synthetic-mips-function", "mips32-le")], "candidate")
        for control in ("trid-front-block", "synthetic-mips-function"):
            for engine in ("mips32-be", "mips32-micro-le", "arm-le", "thumb-le"):
                self.assertEqual(
                    by_key[(control, engine)], "rejected", (control, engine)
                )

    def test_random_band_rejects_every_window(self) -> None:
        band = self.analysis.random_bands
        self.assertTrue(band["all_rejected"])
        for engine, stats in band["engines"].items():
            self.assertEqual(stats["gate_passes"], 0, engine)

    def test_sweep_covers_every_content_row(self) -> None:
        for row in self.analysis.rows:
            if row.code_status != E.STATUS_PADDING:
                self.assertGreaterEqual(row.windows, 1, row.source)

    def test_executable_signature_rescan_is_negative(self) -> None:
        rescan = self.analysis.signature_rescan
        self.assertEqual(rescan["hits_total"], EXPECTED["signature_hits"])
        self.assertGreaterEqual(rescan["slices"], EXPECTED["segments"])

    def test_front_block_absent_whole_image(self) -> None:
        scan = self.analysis.front_block_scan
        self.assertIsNone(scan["whole_block_offset"])
        self.assertEqual(len(scan["block16_hits"]), 0)
        self.assertEqual(scan["longest_raw_match"], EXPECTED["front_block_longest"])
        self.assertTrue(scan["byteswap32_head_absent"])

    def test_every_check_passes(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["checks"])
        failed = [c["check"] for c in checks if not c["passed"]]
        self.assertEqual(failed, [])

    def test_exemplars_are_gated_near_misses(self) -> None:
        exemplars = self.analysis.exemplars
        self.assertEqual(len(exemplars), EXPECTED["exemplars"])
        engines = {ex["engine"] for ex in exemplars}
        self.assertGreaterEqual(len(engines), 4)
        for ex in exemplars:
            self.assertGreaterEqual(ex["anchors_passed"], 3)

    def test_project_blocks_match_load_windows(self) -> None:
        blocks = self.analysis.project["memory_blocks"]
        self.assertEqual(len(blocks), EXPECTED["memory_blocks"])
        for block in blocks:
            self.assertIn(
                block["init_state"],
                ("encoded-no-bytes", "plaintext-bytes-available"),
            )
            self.assertTrue(str(block["permissions"]).startswith("r"))
            if block["init_state"] == "encoded-no-bytes":
                self.assertTrue(block.get("blocker"), block["name"])
            else:
                self.assertTrue(block.get("va_basis"), block["name"])

    def test_verdicts_match_committed_phase04(self) -> None:
        committed = json.loads(
            (REPORTS / "transform-pipeline.json").read_text(encoding="utf-8")
        )
        expected = {
            str(r["segment"]): str(r["verdict"]) for r in committed["regimes"]
        }
        observed = {
            name: str(regime["verdict"]) for name, regime in self.analysis.regimes.items()
        }
        self.assertEqual(observed, expected)


@NEEDS_ENGINE
class CommittedProductTests(_ArtifactBacked):
    """The committed products must still regenerate from the artifact."""

    def test_executable_map_json_matches_a_fresh_analysis(self) -> None:
        committed = json.loads(
            (REPORTS / "executable-map.json").read_text(encoding="utf-8")
        )
        fresh = self.analysis.as_dict()
        for key in ("schema", "phase", "artifact", "summary", "rows", "sweep",
                    "candidates", "exemplars", "controls", "random_bands",
                    "signature_rescan", "front_block_scan", "anchors", "project",
                    "checks", "engine"):
            self.assertEqual(committed[key], fresh[key], key)

    def test_report_md_is_byte_identical(self) -> None:
        committed = (REPORTS / "executable-map.md").read_text(encoding="utf-8")
        self.assertEqual(committed, E.render_report(self.analysis))

    def test_report_csv_is_byte_identical(self) -> None:
        committed = (REPORTS / "executable-map.csv").read_bytes()
        self.assertEqual(committed, E.render_map_csv(self.analysis).encode("utf-8"))

    def test_project_json_is_byte_identical(self) -> None:
        from thdpl.container import write_json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "firmware-project.json"
            write_json(path, self.analysis.project)
            self.assertEqual(
                path.read_bytes(),
                (ANALYSIS_DIR / "firmware-project.json").read_bytes(),
            )

    def test_scorecard_is_byte_identical(self) -> None:
        committed = (DISASSEMBLY / "scorecard.md").read_text(encoding="utf-8")
        self.assertEqual(committed, E.render_scorecard(self.analysis))

    def test_address_map_is_byte_identical(self) -> None:
        committed = (DISASSEMBLY / "address-map.csv").read_bytes()
        self.assertEqual(
            committed, E.render_address_map_csv(self.analysis).encode("utf-8")
        )

    def test_readme_is_byte_identical(self) -> None:
        committed = (DISASSEMBLY / "README.md").read_text(encoding="utf-8")
        self.assertEqual(committed, E.render_disassembly_readme(self.analysis))

    def test_summary_counts_are_consistent(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["checks_failed"], 0)
        self.assertEqual(summary["checks"], EXPECTED["checks"])
        self.assertEqual(summary["rows"], EXPECTED["rows"])
        self.assertEqual(summary["candidates"], EXPECTED["candidates"])
        self.assertEqual(summary["controls_passed"], EXPECTED["controls"])


# --------------------------------------------------------------------------- #
# CLI + one subprocess regeneration
# --------------------------------------------------------------------------- #


@NEEDS_ENGINE
class CliTests(_ArtifactBacked):

    def _run(self, *args: str, timeout: int = 600) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def test_verify_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_map_lists_every_row(self) -> None:
        completed = self._run("map", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload), EXPECTED["rows"])
        blocked = [r for r in payload if r["code_status"] == "blocked-pending-decode"]
        self.assertEqual(len(blocked), EXPECTED["blocked"])
        self.assertTrue(all(r["isa"] for r in payload))

    def test_disasm_renders_a_range(self) -> None:
        completed = self._run("disasm", "--offset", "0x10400", "--length", "64")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("file_offset", completed.stdout)
        self.assertIn("mips32-le", completed.stdout)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run(
            "verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)

    def test_scan_regenerates_every_product_byte_for_byte(self) -> None:
        """The one full subprocess regeneration (takes a few minutes)."""
        snapshot = {
            path: path.read_bytes()
            for path in (
                REPORTS / "executable-map.json",
                REPORTS / "executable-map.csv",
                REPORTS / "executable-map.md",
                ANALYSIS_DIR / "firmware-project.json",
                DISASSEMBLY / "scorecard.md",
                DISASSEMBLY / "address-map.csv",
                DISASSEMBLY / "README.md",
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(
                completed.returncode, 0, completed.stdout + completed.stderr
            )
            for name in ("executable-map.json", "executable-map.csv",
                         "executable-map.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertEqual(
                    path.read_bytes(),
                    (REPORTS / name).read_bytes(),
                    f"{name} regenerated differently",
                )
        # the in-place products (project + disassembly/) are stable too
        for path, before in snapshot.items():
            self.assertEqual(
                path.read_bytes(), before,
                f"{path.name} was rewritten differently",
            )


if __name__ == "__main__":
    unittest.main()
