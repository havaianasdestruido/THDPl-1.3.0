"""PHASE 06 tests: boot-flow stages, structural references, module map.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–05 layering:

* **pure unit tests** over the stage model, the category ledger, the
  module-row table, the load-window arithmetic and the pointer/string
  extractor controls (planted references must be found, deterministic
  noise must yield none);
* **artifact tests** that re-derive every PHASE 06 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` — the descriptor chain, the seven
  load windows and their exact tiling, the metadata copies, the anchor
  counts, the 20 attributed pointer references, the 23 graph edges and
  the empty-by-evidence code graph — so a re-baselined image cannot
  silently change the conclusions;
* **integration tests** that the committed ``reports/`` and ``analysis/``
  products regenerate byte-for-byte and still trace to the artifact
  digest;
* a **deep test** that the PHASE 04 verdicts the scan consumes are the
  ones PHASE 04 derives from these bytes now (key hunt stubbed, exactly
  as in ``tests/test_phase05.py``), plus CLI tests including the full
  ``verify`` (which re-runs PHASE 04 + PHASE 05 for real).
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

from thdpl import bootflow as BF  # noqa: E402
from thdpl import disassembly as DS  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "map_bootflow"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"

#: Canonical facts PHASE 06 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "regions": 16,
    "stages": 7,
    "stages_established": 4,
    "stages_partial": 2,
    "stages_unresolved": 1,
    "descriptor_records": 3,
    "subentry_slots": 82,
    "subentries_populated": 4,
    "addressed_payloads": 7,
    "load_windows": 7,
    "load_windows_in_dram": 6,
    "edges": 23,
    "required_edges": 22,
    "pointer_xrefs": 20,
    "module_rows": 16,
    "categories": 14,
    "checks": 27,
    "long_runs": 4,
    "anchor_counts": {
        "upgrade-url": 2,
        "account-identity": 2,
        "account-token": 4,
        "platform-marker": 1,
        "loader-tag": 1,
        "trailer-magic": 1,
    },
    "tiling_pair": ("bulk-tail", "pre-header", 0x85D67400),
    "sphe_lma": 0x9E000000,
    "sphe_physical": 0x1E000000,
}

_PRODUCTS = (
    "boot-flow.json",
    "boot-flow.md",
    "module-map.json",
    "module-map.csv",
    "module-map.md",
    "call-graph.json",
    "xrefs.json",
    "boot-memory-map.json",
)

_ANALYSIS: BF.BootFlowAnalysis | None = None
_DATA: bytes | None = None


def _stub_key_hunt() -> dict[str, object]:
    """A shape-compatible stand-in for PHASE 04's key hunt (see test_phase05)."""
    return {
        "candidates": 6829,
        "by_source": {},
        "oracles": [],
        "ciphers": [],
        "verify_blocks": [],
        "hit_count": 0,
        "hits": [],
        "unconfirmed_oracle_passes": [],
    }


def _data() -> bytes:
    global _DATA
    if _DATA is None:
        with open(ARTIFACT, "rb") as handle:
            _DATA = handle.read()
    return _DATA


def _analysis() -> BF.BootFlowAnalysis:
    """One shared analysis instance (PHASE 04 + 05 + 06 take about a minute)."""
    global _ANALYSIS
    if _ANALYSIS is None:
        data = _data()
        phase05 = DS.DisassemblyAnalysis(
            data=data,
            path="bin/TroyHDPlatinum_v1_3_0.bin",
            sha256=EXPECTED["sha256"],
        ).analyze()
        _ANALYSIS = BF.BootFlowAnalysis(
            data=data,
            path="bin/TroyHDPlatinum_v1_3_0.bin",
            sha256=EXPECTED["sha256"],
            phase05=phase05,
        ).analyze()
    return _ANALYSIS


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()


# --------------------------------------------------------------------------- #
# Unit tests: the model itself
# --------------------------------------------------------------------------- #


class StageModelTests(unittest.TestCase):
    def test_seven_stages_with_unique_ids(self) -> None:
        ids = [stage["id"] for stage in BF.STAGES]
        self.assertEqual(len(ids), EXPECTED["stages"])
        self.assertEqual(len(set(ids)), EXPECTED["stages"])

    def test_stage_statuses_and_confidence(self) -> None:
        statuses = [stage["status"] for stage in BF.STAGES]
        self.assertEqual(statuses.count("established"), EXPECTED["stages_established"])
        self.assertEqual(statuses.count("partial"), EXPECTED["stages_partial"])
        self.assertEqual(statuses.count("unresolved"), EXPECTED["stages_unresolved"])
        for stage in BF.STAGES:
            self.assertIn(stage["status"], ("established", "partial", "unresolved"))
            self.assertTrue(stage["confidence"], stage["id"])
            self.assertTrue(stage["evidence"], stage["id"])
            self.assertTrue(stage["open_questions"], stage["id"])

    def test_every_stage_names_only_known_checks(self) -> None:
        # The evidence fields must reference check names the analysis runs.
        known = {
            "trailer-crc-verifies", "sphe15-marker-unique",
            "sphe15-region-length-field", "build-stamp-shared",
            "descriptor-chain-three-records", "descriptor-chain-verified",
            "subentry-tables-parse", "descriptor-addressed-payloads",
            "loader-record-pointer-fields", "pointer-xrefs-all-attributed",
            "load-windows-seven", "load-windows-non-overlapping",
            "load-windows-bulk-tail-tiles-pre-header", "load-windows-dram-fit",
            "code-xrefs-zero", "long-string-census", "metadata-copies-identical",
            "anchor-occurrence-counts",
        }
        for stage in BF.STAGES:
            for check in stage["evidence"]:
                self.assertIn(check, known, f"{stage['id']}: {check}")


class ModuleMapModelTests(unittest.TestCase):
    EXPECTED_REGIONS = {
        "head-block-1", "head-block-2", "config-area",
        "descriptor-record@0x0010000", "payload-1",
        "descriptor-record@0x0026400", "payload-2", "mid-payload",
        "loader-record", "metadata-block-1",
        "descriptor-record@0x0080000", "payload-3", "bulk-tail",
        "pre-header", "sphe-header-area", "container-trailer",
    }

    def test_rows_cover_exactly_the_sixteen_regions(self) -> None:
        self.assertEqual(set(BF.MODULE_ROWS), self.EXPECTED_REGIONS)

    def test_every_row_carries_role_category_confidence_evidence_requirement(self) -> None:
        for name, row in BF.MODULE_ROWS.items():
            for key in ("role", "category", "confidence", "evidence", "requirement"):
                self.assertTrue(row.get(key), f"{name}.{key}")
            self.assertIn(
                row["confidence"], ("confirmed", "probable", "hypothesis", "unresolved"),
                name,
            )

    def test_ledger_covers_every_plan_category(self) -> None:
        required = {
            "tuner / demodulator control",
            "transport-stream processing",
            "audio / video",
            "user interface",
            "remote control",
            "storage",
            "networking",
            "update / recovery",
            "configuration",
        }
        categories = {row["category"] for row in BF.CATEGORY_LEDGER}
        self.assertTrue(required <= categories, required - categories)
        self.assertEqual(len(BF.CATEGORY_LEDGER), EXPECTED["categories"])

    def test_every_ledger_row_has_status_evidence_requirement(self) -> None:
        for row in BF.CATEGORY_LEDGER:
            for key in ("status", "confidence", "evidence", "requirement", "candidates"):
                self.assertTrue(row.get(key), f"{row['category']}.{key}")

    def test_no_receiver_function_category_is_attributed(self) -> None:
        """PLAN.md rule 3: no reference exists, so nothing function-level
        may be marked attributed on this image."""
        for row in BF.CATEGORY_LEDGER:
            if row["category"] in {
                "tuner / demodulator control", "transport-stream processing",
                "audio / video", "user interface", "remote control",
                "storage", "networking",
            }:
                self.assertEqual(row["status"], "not-attributable-yet", row["category"])

    def test_required_edges_are_unique_three_tuples(self) -> None:
        self.assertEqual(len(BF.REQUIRED_EDGES), EXPECTED["required_edges"])
        self.assertEqual(len(set(BF.REQUIRED_EDGES)), EXPECTED["required_edges"])
        for key in BF.REQUIRED_EDGES:
            self.assertEqual(len(key), 3)

    def test_entry_and_os_candidates_stay_unresolved(self) -> None:
        self.assertEqual(
            [candidate["rank"] for candidate in BF.ENTRY_POINT_CANDIDATES], [1, 2, 3]
        )
        for candidate in BF.OS_CANDIDATES:
            self.assertIn("unresolved", str(candidate["confidence"]))


class LoadWindowTests(unittest.TestCase):
    def _window(self, lma: int, unpacked: int) -> BF.LoadWindow:
        return BF.LoadWindow(
            region="synthetic", source="test", kind="descriptor-header",
            file_offset=0, stored=unpacked, lma=lma, unpacked=unpacked,
        )

    def test_physical_and_dram_fit_inside(self) -> None:
        window = self._window(0x80010000, 0x1000)
        self.assertTrue(window.in_kseg0)
        self.assertEqual(window.physical, 0x00010000)
        self.assertTrue(window.fits_dram)

    def test_physical_outside_dram(self) -> None:
        window = self._window(0x9E000000, 0x2000)
        self.assertEqual(window.physical, 0x1E000000)
        self.assertFalse(window.fits_dram)

    def test_below_kseg0_has_no_physical(self) -> None:
        window = self._window(0x00010000, 0x1000)
        self.assertFalse(window.in_kseg0)
        self.assertIsNone(window.physical)
        self.assertFalse(window.fits_dram)

    def test_ratio_is_rounded_not_raw(self) -> None:
        window = BF.LoadWindow(
            region="s", source="t", kind="sub-entry",
            file_offset=0, stored=102008, lma=0x816B8B40, unpacked=257560,
        )
        self.assertEqual(window.ratio, 2.5249)


class ControlTests(unittest.TestCase):
    def test_positive_and_negative_controls_pass(self) -> None:
        targets = {0x10400: "region:payload-1"}
        control = BF.xref_control(targets)
        self.assertTrue(control["passed"], control)
        self.assertTrue(control["positive"]["pointer_found"])
        self.assertTrue(control["positive"]["anchor_found"])
        self.assertTrue(control["negative"]["clean"])

    def test_control_fails_when_the_planted_pointer_is_not_a_target(self) -> None:
        control = BF.xref_control({0x99999999: "region:other"})
        self.assertFalse(control["passed"])
        self.assertFalse(control["positive"]["pointer_found"])
        self.assertTrue(control["negative"]["clean"])

    def test_u32_reads_little_endian_and_tolerates_short_buffers(self) -> None:
        self.assertEqual(BF.u32(b"\x01\x02\x03\x04", 0), 0x04030201)
        self.assertEqual(BF.u32(b"\x01\x02", 0), 0)


# --------------------------------------------------------------------------- #
# Artifact tests: re-derive every claim from the image
# --------------------------------------------------------------------------- #


class ArtifactTests(_ArtifactBacked):
    def test_all_checks_pass(self) -> None:
        checks = self.analysis.checks()
        failed = [check for check in checks if not check["passed"]]
        self.assertEqual(failed, [], failed)
        self.assertEqual(len(checks), EXPECTED["checks"])

    def test_summary_matches_canonical_facts(self) -> None:
        summary = self.analysis.summary()
        for key in (
            "size", "stages", "stages_established", "stages_partial",
            "stages_unresolved", "descriptor_records", "subentry_slots",
            "subentries_populated", "descriptor_addressed_payloads",
            "structural_edges", "pointer_xrefs", "module_rows", "categories",
        ):
            self.assertEqual(summary[key], EXPECTED.get(key, summary[key]), key)
        self.assertEqual(summary["size"], EXPECTED["size"])
        self.assertEqual(summary["code_xrefs"], 0)
        self.assertEqual(summary["executable_regions"], 0)
        self.assertEqual(summary["entry_point"], "unresolved")
        self.assertEqual(summary["os_runtime"], "unresolved")

    def test_trailer_crc_verifies(self) -> None:
        self.assertTrue(self.analysis.trailer["verified"])

    def test_seven_load_windows_sorted_and_non_overlapping(self) -> None:
        windows = self.analysis.load_windows
        self.assertEqual(len(windows), EXPECTED["load_windows"])
        self.assertEqual(windows, sorted(windows, key=lambda w: w.lma))
        for first, second in zip(windows, windows[1:]):
            self.assertLessEqual(first.end, second.lma, first.region)

    def test_bulk_tail_tiles_exactly_into_pre_header(self) -> None:
        first, second, address = EXPECTED["tiling_pair"]
        by_region = {window.region: window for window in self.analysis.load_windows}
        self.assertEqual(by_region[first].end, address)
        self.assertEqual(by_region[second].lma, address)

    def test_six_windows_fit_dram_and_sphe_does_not(self) -> None:
        windows = self.analysis.load_windows
        inside = [window for window in windows if window.fits_dram]
        outside = [window for window in windows if not window.fits_dram]
        self.assertEqual(len(inside), EXPECTED["load_windows_in_dram"])
        self.assertEqual([window.region for window in outside], ["sphe-header-area"])
        sphe = next(window for window in windows if window.region == "sphe-header-area")
        self.assertEqual(sphe.lma, EXPECTED["sphe_lma"])
        self.assertEqual(sphe.physical, EXPECTED["sphe_physical"])

    def test_load_windows_match_the_descriptor_addressed_regions(self) -> None:
        addressed = {record.name for record in self.analysis.records if record.load_addr}
        self.assertEqual(
            {window.region for window in self.analysis.load_windows}, addressed
        )

    def test_metadata_copies_are_identical_and_parse(self) -> None:
        metadata = self.analysis.metadata
        self.assertTrue(metadata["byte_identical"])
        self.assertTrue(metadata["declared_length_matches"])
        self.assertEqual(len(metadata["copies"]), 2)
        self.assertEqual(
            metadata["strings"],
            [
                "tftp://cdtftp01/user name/rom_net_upgrade.bin",
                "demo_1500",
                "demo_1500@sunmedia",
            ],
        )

    def test_anchor_counts(self) -> None:
        observed = {anchor["name"]: anchor["count"] for anchor in self.analysis.anchors}
        self.assertEqual(observed, EXPECTED["anchor_counts"])

    def test_anchor_offsets_are_the_documented_ones(self) -> None:
        by_name = {anchor["name"]: anchor for anchor in self.analysis.anchors}
        self.assertEqual(
            [occ["offset"] for occ in by_name["upgrade-url"]["occurrences"]],
            ["0x007F01E", "0x0CBA102"],
        )
        self.assertEqual(
            [occ["offset"] for occ in by_name["platform-marker"]["occurrences"]],
            ["0x0CBA000"],
        )

    def test_long_string_census(self) -> None:
        runs = self.analysis.long_runs
        self.assertEqual(len(runs), EXPECTED["long_runs"])
        self.assertEqual(
            {run["offset"] for run in runs},
            {"0x007F01E", "0x007F056", "0x0CBA102", "0x0CBA13A"},
        )

    def test_pointer_xrefs_are_twenty_and_all_attributed(self) -> None:
        hits = self.analysis.pointer_xrefs
        self.assertEqual(len(hits), EXPECTED["pointer_xrefs"])
        self.assertTrue(all(hit.attributed for hit in hits), [
            hit.as_dict() for hit in hits if not hit.attributed
        ])

    def test_pointer_xrefs_avoid_metadata_and_trailer_windows(self) -> None:
        regions = {hit.region for hit in self.analysis.pointer_xrefs}
        self.assertNotIn("metadata-block-1", regions)
        self.assertNotIn("container-trailer", regions)

    def test_loader_pointers_are_in_the_xref_set(self) -> None:
        loader = [
            hit for hit in self.analysis.pointer_xrefs if hit.region == "loader-record"
        ]
        self.assertEqual(len(loader), 3)
        self.assertEqual(
            sorted(hit.offset for hit in loader),
            [0x54A80, 0x54AB0, 0x54AC4],
        )

    def test_edges_cover_the_required_set(self) -> None:
        keys = {edge.key() for edge in self.analysis.edges}
        self.assertEqual(len(self.analysis.edges), EXPECTED["edges"])
        for required in BF.REQUIRED_EDGES:
            self.assertIn(required, keys, required)

    def test_code_reference_summary_is_empty_by_evidence(self) -> None:
        code = self.analysis.code_reference_summary()
        self.assertEqual(code["scanned_regions"], 0)
        self.assertEqual(code["hits"], [])
        self.assertEqual(code["phase05_evidence"]["executable_regions"], 0)
        self.assertEqual(code["phase05_evidence"]["exact_anchor_hits"], 0)

    def test_controls_pass_on_the_real_target_set(self) -> None:
        self.assertTrue(self.analysis.controls["passed"], self.analysis.controls)

    def test_module_rows_cover_regions_with_matching_verdicts(self) -> None:
        rows = self.analysis.module_map_rows()
        self.assertEqual(len(rows), EXPECTED["module_rows"])
        records = {record.name: record for record in self.analysis.records}
        self.assertEqual({row["region"] for row in rows}, set(records))
        for record in self.analysis.records:
            self.assertTrue(
                self.analysis._row_describes_verdict(record), record.name
            )

    def test_entry_point_and_os_records_stay_unresolved(self) -> None:
        payload = self.analysis.as_dict()
        self.assertEqual(payload["entry_points"]["status"], "unresolved")  # type: ignore[index]
        self.assertEqual(payload["os_runtime"]["status"], "unresolved")  # type: ignore[index]
        self.assertEqual(len(payload["entry_points"]["candidates"]), 3)  # type: ignore[index]

    def test_evidence_ledger_has_twelve_entries(self) -> None:
        ledger = self.analysis.evidence_ledger()
        self.assertEqual(len(ledger), 12)
        self.assertEqual(
            [entry["id"] for entry in ledger],
            [f"E{index:02d}" for index in range(1, 13)],
        )


# --------------------------------------------------------------------------- #
# Committed products
# --------------------------------------------------------------------------- #


class CommittedProductTests(_ArtifactBacked):
    def _path(self, name: str) -> Path:
        if name in ("call-graph.json", "xrefs.json", "boot-memory-map.json"):
            return ANALYSIS / name
        return REPORTS / name

    def test_products_regenerate_byte_for_byte(self) -> None:
        # The renderer lives in the CLI (single source of truth for scan+verify);
        # the file is extensionless, so load it with an explicit SourceFileLoader.
        import importlib.machinery
        import importlib.util

        loader = importlib.machinery.SourceFileLoader("map_bootflow", str(SCANNER))
        spec = importlib.util.spec_from_loader("map_bootflow", loader)
        assert spec is not None
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        fresh = module.render_products(self.analysis)
        self.assertEqual(sorted(fresh), sorted(_PRODUCTS))
        for name, payload in fresh.items():
            path = self._path(name)
            self.assertTrue(path.is_file(), path)
            self.assertEqual(path.read_bytes(), payload, name)

    def test_json_products_have_no_unquantised_floats(self) -> None:
        for name in (
            "boot-flow.json", "module-map.json", "call-graph.json",
            "xrefs.json", "boot-memory-map.json",
        ):
            payload = json.loads(self._path(name).read_text(encoding="utf-8"))
            self.assertEqual(DS.unquantised_floats(payload), [], name)

    def test_boot_flow_report_mentions_the_essentials(self) -> None:
        text = (REPORTS / "boot-flow.md").read_text(encoding="utf-8")
        for needle in (
            "PHASE 06", "Verdict", "boot-flow stage model", "structural reference graph",
            "entry point", "rom_net_upgrade.bin", "demo_1500@sunmedia",
            "exit criteria", "PHASE 07", "Evidence ledger", "Verification",
            "empty by evidence",
        ):
            self.assertIn(needle, text, needle)

    def test_module_map_report_mentions_the_attribution_rules(self) -> None:
        text = (REPORTS / "module-map.md").read_text(encoding="utf-8")
        for needle in (
            "Attribution rules", "not-attributable-yet", "Category ledger",
            "function-pointer tables", "exit criteria", "PHASE 07",
        ):
            self.assertIn(needle, text, needle)

    def test_reports_have_no_machine_specific_paths(self) -> None:
        for name in ("boot-flow.md", "module-map.md"):
            text = self._path(name).read_text(encoding="utf-8")
            self.assertNotIn(str(REPO_ROOT), text, name)
            self.assertNotIn(str(Path.home()), text, name)

    def test_module_map_csv_header_and_rows(self) -> None:
        lines = (REPORTS / "module-map.csv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], ",".join(BF.MODULE_CSV_FIELDS))
        self.assertEqual(len(lines) - 1, EXPECTED["module_rows"])

    def test_call_graph_declares_the_code_graph_empty_by_evidence(self) -> None:
        payload = json.loads((ANALYSIS / "call-graph.json").read_text(encoding="utf-8"))
        code = payload["code_call_graph"]
        self.assertEqual(code["status"], "empty-by-evidence")
        self.assertEqual(code["nodes"], 0)
        self.assertEqual(code["edges"], 0)
        self.assertEqual(len(payload["nodes"]), 1 + EXPECTED["regions"])
        self.assertEqual(len(payload["edges"]), EXPECTED["edges"])

    def test_boot_memory_map_records_the_dram_anomaly(self) -> None:
        payload = json.loads(
            (ANALYSIS / "boot-memory-map.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(payload["dram"]["windows"]), EXPECTED["load_windows_in_dram"])
        self.assertEqual(len(payload["outside_dram"]), 1)
        self.assertEqual(payload["outside_dram"][0]["region"], "sphe-header-area")
        self.assertTrue(payload["dram"]["reserved_below_lowest"])


# --------------------------------------------------------------------------- #
# Deep layer: the consumed PHASE 04 verdicts must be current
# --------------------------------------------------------------------------- #


class DeepVerificationTests(unittest.TestCase):
    """`verify` must re-run PHASE 04 + PHASE 05, not trust the products."""

    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.data = _data()

    def test_committed_verdicts_match_a_fresh_phase04_run(self) -> None:
        import unittest.mock as mock

        from thdpl import decode as D

        committed = DS.load_phase04_verdicts()
        with mock.patch.object(D, "run_key_hunt", return_value=_stub_key_hunt()):
            analysis = D.DecodeAnalysis(
                data=self.data,
                path="bin/TroyHDPlatinum_v1_3_0.bin",
                sha256=EXPECTED["sha256"],
            ).analyze()
        fresh = DS.verdicts_from_analysis(analysis)
        self.assertEqual(sorted(committed), sorted(fresh))
        for name in committed:
            self.assertEqual(committed[name].verdict, fresh[name].verdict, name)
            self.assertEqual(committed[name].blocker, fresh[name].blocker, name)

    def test_missing_verdict_product_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                DS.load_phase04_verdicts(Path(tmp) / "nope.json")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True,
            text=True,
            timeout=900,
        )

    def test_verify_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_verify_json_is_machine_readable(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(check["passed"] for check in payload["checks"]))
        self.assertGreaterEqual(payload["total"], EXPECTED["checks"] + 10)

    def test_flow_lists_seven_stages(self) -> None:
        completed = self._run("flow", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["stages"]), EXPECTED["stages"])
        self.assertEqual(payload["entry_points"]["status"], "unresolved")
        self.assertEqual(payload["os_runtime"]["status"], "unresolved")

    def test_modules_lists_sixteen_rows(self) -> None:
        completed = self._run("modules", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["regions"]), EXPECTED["regions"])
        self.assertEqual(len(payload["categories"]), EXPECTED["categories"])

    def test_xrefs_reports_the_twenty_attributed_hits(self) -> None:
        completed = self._run("xrefs", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["pointer_summary"]["hits"], EXPECTED["pointer_xrefs"])
        self.assertEqual(payload["pointer_summary"]["unattributed"], 0)
        self.assertEqual(payload["code_references"]["scanned_regions"], 0)
        self.assertTrue(payload["controls"]["passed"])

    def test_windows_lists_seven_windows(self) -> None:
        completed = self._run("windows", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["load_windows"]), EXPECTED["load_windows"])

    def test_summary_reports_the_model(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["stages"], EXPECTED["stages"])
        self.assertEqual(payload["structural_edges"], EXPECTED["edges"])
        self.assertEqual(payload["checks_passed"], payload["checks_total"])

    def test_scan_writes_every_product(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("boot-flow.json", "boot-flow.md", "module-map.json",
                         "module-map.csv", "module-map.md"):
                self.assertTrue((Path(tmp) / name).is_file(), name)
            for name in ("call-graph.json", "xrefs.json", "boot-memory-map.json"):
                self.assertTrue((ANALYSIS / name).is_file(), name)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run(
            "verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
