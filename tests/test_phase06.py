"""PHASE 06 tests: boot flow, OS/runtime boundaries and module relationships.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–05 layering:

* **artifact tests** that re-derive every PHASE 06 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` and the committed PHASE 04 verdicts —
  the descriptor-chain walk, the LOADER parameter block, the SPHE15 header,
  the seven load steps and their DRAM windows, the boot-stage coverage, the
  upgrade-string classification (including the *rejected* credential
  reading), the cross-reference battery and the unresolved ledger — so a
  re-baselined image cannot silently change the conclusions;
* **render tests** that the two reports regenerate byte-for-byte and stay
  host-independent;
* **integration tests** that ``tools/map_bootflow`` writes byte-identical
  products, that the deep layer (PHASE 04 re-run + product audit) agrees
  with the scan layer, and that every CLI surface answers.

The scan layer consumes ``reports/transform-pipeline.json``; the deep layer
re-runs PHASE 04 from the bytes.  Both are exercised here.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import bootflow as BF  # noqa: E402
from thdpl.artifact import load_expectations  # noqa: E402
from thdpl.bootflow import (  # noqa: E402
    BootflowAnalysis,
    boot_stage_rows,
    deep_verification,
    module_map_csv,
    render_markdown_bootflow,
    render_markdown_modulemap,
)
from thdpl.disassembly import unquantised_floats  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "map_bootflow"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"

#: Canonical facts PHASE 06 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "records": 3,
    "declared_payloads": 7,
    "load_steps": 7,
    "modules": 16,
    "load_windows": 7,
    "dram_windows": 6,
    "stages": 8,
    "stages_blocked": 3,
    "entry_candidates": 4,
    "strings_traced": 3,
    "string_categories": 9,
    "unresolved_items": 8,
    "call_graph_edges": 0,
    "shared_fragments": 12,
    "dword_xrefs": 19,
    "field_xrefs": 15,
    "checks": 29,
    # container geometry
    "chain_records": ["0x0010000", "0x0026400", "0x0080000"],
    "chain_terminator": "0x0000000",
    "loader_record_offset": "0x0054A78",
    "build_stamp_hex": "e907031811072f3223106200",
    "build_stamp_iso": "2025-03-24 17:07:47",
    "param_marker_hex": "ff04ff05",
    "sphe_region_length_field": "0x00C3A000",
    "bulk_pre_lma": "0x85D67400",
    "url_string": "tftp://cdtftp01/user name/rom_net_upgrade.bin",
    # load windows (segment -> LMA)
    "lmas": {
        "payload-1": "0x8FF00000",
        "payload-2": "0x81600000",
        "mid-payload": "0x816B8B40",
        "payload-3": "0x80010000",
        "bulk-tail": "0x81EBC170",
        "pre-header": "0x85D67400",
        "sphe-header-area": "0x9E000000",
    },
    "string_verdicts": {
        "tftp://cdtftp01/user name/rom_net_upgrade.bin": "download-parameter",
        "demo_1500": "boot-parameter",
        "demo_1500@sunmedia": "boot-parameter",
    },
}

#: Key baseline fields every artifact-derived test depends on.
_ASSERTED_DIGEST_KEYS = (
    "schema",
    "artifact",
    "canonical_path",
    "size_bytes",
    "sha256",
    "md5",
    "sha1",
)


def _analysis() -> BootflowAnalysis:
    """One analysis shared by the fact tests (consumes committed PHASE 04 verdicts)."""
    if not hasattr(_analysis, "_cached"):
        data = ARTIFACT.read_bytes()
        _analysis._cached = BootflowAnalysis(
            data=data, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _analysis._cached  # type: ignore[attr-defined]


class _ArtifactBacked(unittest.TestCase):
    """Baseline facts every artifact-derived test depends on."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.data = ARTIFACT.read_bytes()
        cls.expectations = load_expectations()
        cls.analysis = _analysis()

    def test_artifact_matches_baseline(self) -> None:
        import hashlib

        self.assertEqual(len(self.data), EXPECTED["size"])
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), EXPECTED["sha256"])
        self.assertEqual(len(self.data), int(self.expectations["size_bytes"]))
        self.assertEqual(EXPECTED["sha256"], str(self.expectations["sha256"]).lower())
        for key in _ASSERTED_DIGEST_KEYS:
            self.assertIn(key, self.expectations, key)


class TestContainerBootChain(_ArtifactBacked):
    """The descriptor chain, the LOADER parameter block and the SPHE15 header."""

    def test_chain_walk(self) -> None:
        chain = self.analysis.chain
        self.assertEqual([w["record"] for w in chain["walk"]], EXPECTED["chain_records"])
        self.assertEqual(chain["terminator"], EXPECTED["chain_terminator"])
        self.assertTrue(chain["walk_covers_all_records"])
        self.assertTrue(chain["walk_equals_file_order"])
        self.assertEqual(chain["record_count"], EXPECTED["records"])

    def test_loader_record(self) -> None:
        loader = self.analysis.loader_record
        self.assertEqual(loader["offset"], EXPECTED["loader_record_offset"])
        self.assertTrue(loader["tag_valid"])
        self.assertEqual(loader["tag"], "LOADER\n")
        self.assertEqual(loader["build_stamp_hex"], EXPECTED["build_stamp_hex"])
        self.assertTrue(loader["build_stamp_matches_sphe"])
        self.assertEqual(loader["param_marker_hex"], EXPECTED["param_marker_hex"])
        refs = {(p["relative"], p["value"]) for p in loader["pointer_references"]}
        self.assertIn(("+0x08", "0x00010000"), refs)  # -> descriptor record 1
        self.assertIn(("+0x38", "0x00080000"), refs)  # -> descriptor record 3
        self.assertIn(("+0x4C", "0x00080000"), refs)
        self.assertEqual(loader["pointer_reference_count"], 3)

    def test_sphe_header(self) -> None:
        sphe = self.analysis.sphe_header
        self.assertTrue(sphe["magic_valid"])
        self.assertEqual(sphe["magic"], "SPHE15")
        self.assertEqual(sphe["region_length_field"], EXPECTED["sphe_region_length_field"])
        self.assertTrue(sphe["region_length_consistent"])
        self.assertEqual(sphe["build_stamp"]["iso_reading"], EXPECTED["build_stamp_iso"])
        self.assertEqual(sphe["build_stamp_hex"], EXPECTED["build_stamp_hex"])
        self.assertEqual(sphe["param_marker_hex"], EXPECTED["param_marker_hex"])

    def test_metadata_blocks_declared_and_identical(self) -> None:
        blocks = self.analysis.metadata_blocks
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["declared_length"], 75)
        self.assertEqual(blocks[1]["declared_length"], 75)
        self.assertEqual(blocks[0]["strings"], blocks[1]["strings"])


class TestModulesAndWindows(_ArtifactBacked):
    """Module inventory, roles, load steps and the DRAM map."""

    def test_inventory_and_roles(self) -> None:
        modules = self.analysis.modules
        self.assertEqual(len(modules), EXPECTED["modules"])
        for module in modules:
            self.assertTrue(module["role"], module["name"])
            self.assertTrue(module["note"], module["name"])
        names = [module["name"] for module in modules]
        for name in EXPECTED["lmas"]:
            self.assertIn(name, names)

    def test_load_steps(self) -> None:
        steps = self.analysis.load_sequence
        self.assertEqual(len(steps), EXPECTED["load_steps"])
        by_segment = {step["segment"]: step for step in steps}
        self.assertEqual(set(by_segment), set(EXPECTED["lmas"]))
        for name, lma in EXPECTED["lmas"].items():
            self.assertEqual(by_segment[name]["lma"], lma, name)
        # payload-1 is a verbatim copy (identity ratio) -> ECb-like block cipher
        self.assertEqual(by_segment["payload-1"]["transform"], "ecb-block-cipher")
        self.assertEqual(by_segment["sphe-header-area"]["transform"], "none-plaintext")

    def test_windows_disjoint_and_adjacent(self) -> None:
        windows = self.analysis.load_windows
        self.assertEqual(len(windows), EXPECTED["load_windows"])
        by_name = {w["segment"]: w for w in windows}
        bulk_end = by_name["bulk-tail"]["window_end"]
        pre_start = by_name["pre-header"]["lma"]
        self.assertEqual(bulk_end, int(EXPECTED["bulk_pre_lma"], 16))
        self.assertEqual(bulk_end, pre_start)
        # pairwise disjoint
        spans = sorted((w["lma"], w["window_end"]) for w in windows)
        for (_, end_a), (start_b, _end_b) in zip(spans, spans[1:]):
            self.assertLessEqual(end_a, start_b)

    def test_dram_map_and_record_spans(self) -> None:
        dram = self.analysis.dram
        self.assertEqual(len(dram["dram_windows"]), EXPECTED["dram_windows"])
        self.assertEqual(len(dram["gaps"]), 4)
        record_spans = dram["record_spans"]
        self.assertEqual(len(record_spans), 3)
        spans = {row["record"]: row for row in record_spans}
        span2 = spans["descriptor-record@0x0026400"]
        span3 = spans["descriptor-record@0x0080000"]
        self.assertTrue(
            span3["start"] <= span2["start"] and span2["end"] <= span3["end"],
            "record 2's span must sit inside record 3's",
        )


class TestBootStagesAndEntries(_ArtifactBacked):
    """The eight stages and the ranked entry candidates."""

    def test_stages_accounted(self) -> None:
        stages = self.analysis.stages
        self.assertEqual(len(stages), EXPECTED["stages"])
        for stage in stages:
            self.assertTrue(stage["finding"], stage["id"])
            self.assertTrue(stage["status"], stage["id"])
            self.assertTrue(stage["actor"], stage["id"])
        blocked = [stage for stage in stages if stage["status"].startswith(("blocked", "unresolved"))]
        self.assertEqual(len(blocked), EXPECTED["stages_blocked"])

    def test_exit_criteria_rows(self) -> None:
        rows = boot_stage_rows(self.analysis)
        self.assertEqual(len(rows), EXPECTED["stages"])
        for row in rows:
            self.assertTrue(row["finding"], row["id"])
            if row["status"].startswith(("blocked", "unresolved")):
                self.assertTrue(row["requirement"], row["id"])

    def test_entry_candidates_ranked(self) -> None:
        entries = self.analysis.entries
        self.assertEqual(len(entries), EXPECTED["entry_candidates"])
        ranks = [entry["rank"] for entry in entries]
        self.assertEqual(ranks, sorted(ranks))
        # no claim is confirmed
        for entry in entries:
            self.assertIn(entry["confidence"], ("probable", "hypothesis", "unresolved"))
        self.assertTrue(entries[1]["address"] in ("0x8FF00000", "—"))

    def test_os_runtime_unresolved(self) -> None:
        os_runtime = self.analysis.os_runtime
        self.assertEqual(os_runtime["verdict"], "unresolved")
        self.assertTrue(os_runtime["negatives"])
        self.assertTrue(os_runtime["candidates"])


class TestUpgradeStrings(_ArtifactBacked):
    """PLAN.md's four-way classification of the metadata strings."""

    def test_string_trace(self) -> None:
        trace = self.analysis.string_trace
        self.assertEqual(len(trace), EXPECTED["strings_traced"])
        by_text = {row["text"]: row for row in trace}
        self.assertEqual(set(by_text), set(EXPECTED["string_verdicts"]))
        for text, verdict in EXPECTED["string_verdicts"].items():
            self.assertEqual(by_text[text]["verdict"], verdict, text)
            self.assertEqual(by_text[text]["confidence"], "probable")

    def test_url_is_not_a_credential(self) -> None:
        row = self.analysis.string_trace[0]
        self.assertEqual(row["text"], EXPECTED["url_string"])
        self.assertIn("rejected", row["credential_reading"])
        self.assertIn("user name", row["credential_reading"])
        self.assertIn("placeholder", row["plan_answer"])

    def test_identity_tags(self) -> None:
        by_text = {row["text"]: row for row in self.analysis.string_trace}
        self.assertEqual(by_text["demo_1500@sunmedia"]["plan_answer"],
                         "boot/platform parameter: `model@vendor` platform identity tag "
                         "(model 'demo_1500', vendor 'sunmedia')")
        self.assertEqual(by_text["demo_1500"]["plan_answer"],
                         "boot/platform parameter: model/demo identifier token")

    def test_taxonomy_is_the_plan_taxonomy(self) -> None:
        receiver_categories = {row["category"] for row in self.analysis.categories}
        self.assertEqual(
            receiver_categories,
            {"tuner-demod", "transport-stream", "audio-video", "ui",
             "remote-control", "storage", "networking", "update-recovery",
             "configuration"},
        )
        self.assertEqual(len(self.analysis.categories), EXPECTED["string_categories"])
        # the string verdicts use PLAN.md's four-way taxonomy + unused-data
        verdicts = {row["verdict"] for row in self.analysis.string_trace}
        self.assertLessEqual(verdicts, {"boot-parameter", "download-parameter",
                                        "download-credential", "diagnostics",
                                        "unused-data"})

    def test_diagnostic_and_unused_readings_rejected(self) -> None:
        plan_answers = " ".join(row["plan_answer"] for row in self.analysis.string_trace)
        readings = " ".join(row["credential_reading"] for row in self.analysis.string_trace)
        self.assertIn("rejected", readings)
        self.assertNotIn("diagnostic", plan_answers.lower())


class TestCrossReferences(_ArtifactBacked):
    """Field-derived edges, the dword scan, shared fragments and the call graph."""

    def test_field_xrefs(self) -> None:
        self.assertEqual(len(self.analysis.field_xrefs), EXPECTED["field_xrefs"])
        for edge in self.analysis.field_xrefs:
            self.assertTrue(edge["source"])
            self.assertTrue(edge["value"])

    def test_dword_xrefs(self) -> None:
        self.assertEqual(len(self.analysis.dword_xrefs), EXPECTED["dword_xrefs"])
        for item in self.analysis.dword_xrefs:
            self.assertTrue(item["value"].startswith("0x"))

    def test_shared_fragments(self) -> None:
        fragments = self.analysis.fragments
        self.assertEqual(len(fragments), EXPECTED["shared_fragments"])
        for fragment in fragments:
            self.assertGreaterEqual(len(fragment["regions"]), 2)
            self.assertTrue(fragment["expected_random"])
        # the 77-byte metadata block copy and the 12(+1)-byte build stamp
        self.assertTrue(
            any(EXPECTED["build_stamp_hex"] in f["hex"] for f in fragments),
            "the shared build stamp must appear among the fragments",
        )
        metadata = [f for f in fragments if f["length"] == 77]
        self.assertEqual(len(metadata), 1)
        self.assertEqual(set(metadata[0]["regions"]),
                         {"metadata-block-1", "sphe-header-area"})
        # loader<->sphe linkage beyond the stamp
        linked = [f for f in fragments
                  if {"loader-record", "sphe-header-area"} <= set(f["regions"])]
        self.assertGreaterEqual(len(linked), 3)

    def test_call_graph_blocked(self) -> None:
        call_graph = self.analysis.call_graph
        self.assertEqual(call_graph["status"], "blocked")
        self.assertEqual(call_graph["edges"], [])
        self.assertIn("PHASE 04", call_graph["reason"])

    def test_unresolved_ledger(self) -> None:
        ids = [row["id"] for row in self.analysis.unresolved]
        self.assertEqual(ids, [f"U{i}" for i in range(1, 9)])
        for row in self.analysis.unresolved:
            self.assertTrue(row["question"], row["id"])
            self.assertTrue(row["blocker"], row["id"])
            self.assertTrue(row["requirement"], row["id"])
            self.assertTrue(row["status"], row["id"])


class TestRenderers(_ArtifactBacked):
    """Report generation: determinism, structure and host independence."""

    def test_boot_flow_report(self) -> None:
        text = render_markdown_bootflow(self.analysis)
        self.assertEqual(text, render_markdown_bootflow(self.analysis))
        self.assertGreater(len(text.splitlines()), 120)
        for heading in (
            "# PHASE 06",
            "## 1. Verdict",
            "## 3. The container boot chain",
            "## 6. The firmware-update path and the upgrade strings",
            "## 7. OS/runtime boundary",
            "## 8. Call graphs, cross-references and module relationships",
            "## 11. PHASE 06 exit criteria",
            "## 12. Handoff to PHASE 07",
        ):
            self.assertIn(heading, text)
        self.assertIn(EXPECTED["url_string"], text)
        self.assertIn(EXPECTED["build_stamp_iso"], text)
        self.assertIn("download credential: rejected", text.lower())
        self.assertNotIn("/home/user", text)

    def test_module_map_report(self) -> None:
        text = render_markdown_modulemap(self.analysis)
        self.assertEqual(text, render_markdown_modulemap(self.analysis))
        for heading in (
            "# PHASE 06",
            "## 1. Module inventory",
            "## 2. Declared payload contracts",
            "## 3. Module relationships",
            "## 4. Receiver-function category map",
            "## 6. Verification and exit criteria",
            "## 7. Handoff",
        ):
            self.assertIn(heading, text)
        self.assertNotIn("/home/user", text)

    def test_products_hold_no_raw_libm_floats(self) -> None:
        self.assertEqual(unquantised_floats(self.analysis.as_dict(), "boot-model"), [])

    def test_schemas(self) -> None:
        model = self.analysis.as_dict()
        self.assertEqual(model["schema"], "thdpl/boot-model/v1")
        self.assertEqual(self.analysis.xrefs_dict()["schema"], "thdpl/xrefs/v1")
        self.assertEqual(self.analysis.graph_dict()["schema"], "thdpl/module-graph/v1")
        self.assertIn("checks", model)
        self.assertEqual(len(model["checks"]), EXPECTED["checks"])

    def test_checks_all_pass(self) -> None:
        failed = [check for check in self.analysis.checks() if not check["passed"]]
        self.assertEqual(failed, [])


class TestDeepLayer(_ArtifactBacked):
    """The deep layer re-runs PHASE 04 from the bytes and must agree with scan."""

    def test_deep_verification_agrees_with_scan(self) -> None:
        data = ARTIFACT.read_bytes()
        deep = deep_verification(data, "bin/TroyHDPlatinum_v1_3_0.bin", EXPECTED["sha256"])
        self.assertEqual(deep.as_dict(), self.analysis.as_dict())
        self.assertTrue(all(check["passed"] for check in deep.checks()))

    def test_missing_phase04_product_fails_loudly(self) -> None:
        boom = FileNotFoundError(
            "PHASE 04 product missing: reports/transform-pipeline.json. "
            "Run `make decode` (or `python3 tools/decode_payloads scan`) first."
        )

        def _explode(*_args: object, **_kwargs: object) -> object:
            raise boom

        with unittest.mock.patch.object(BF, "load_phase04_verdicts", _explode):
            with self.assertRaises(FileNotFoundError) as caught:
                BootflowAnalysis(
                    data=self.data, path="bin/x.bin", sha256=EXPECTED["sha256"]
                ).analyze()
        self.assertIn("decode_payloads scan", str(caught.exception))


class TestProducts(_ArtifactBacked):
    """The committed products regenerate byte-for-byte from the analysis."""

    def _regenerate(self, tmp: Path) -> dict[str, bytes]:
        (tmp / "reports").mkdir()
        cmd = [sys.executable, str(SCANNER), "scan", "--no-log",
               "--out-dir", str(tmp / "reports")]
        result = subprocess.run(
            cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=900
        )
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        return {
            "reports/boot-flow.md": (tmp / "reports" / "boot-flow.md").read_bytes(),
            "reports/module-map.md": (tmp / "reports" / "module-map.md").read_bytes(),
            "reports/boot-model.json": (tmp / "reports" / "boot-model.json").read_bytes(),
            "reports/module-map.csv": (tmp / "reports" / "module-map.csv").read_bytes(),
        }

    def test_products_byte_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            fresh = self._regenerate(Path(tmp_dir))
        for relative, produced in fresh.items():
            committed = (REPO_ROOT / relative).read_bytes()
            self.assertEqual(produced, committed, relative)

    def test_analysis_exports_byte_compare(self) -> None:
        from thdpl.container import write_json

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            for name, payload in (
                ("xrefs.json", self.analysis.xrefs_dict()),
                ("module-graph.json", self.analysis.graph_dict()),
            ):
                fresh = tmp / name
                write_json(fresh, payload)
                self.assertEqual(
                    fresh.read_bytes(), (ANALYSIS / name).read_bytes(), name
                )

    def test_scan_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            first = self._regenerate(Path(tmp_dir))
        with tempfile.TemporaryDirectory() as tmp_dir:
            second = self._regenerate(Path(tmp_dir))
        self.assertEqual(first, second)

    def test_csv_matches_renderer(self) -> None:
        committed = (REPORTS / "module-map.csv").read_text(encoding="utf-8")
        self.assertEqual(committed, module_map_csv(self.analysis))

    def test_boot_model_traces_to_artifact(self) -> None:
        model = json.loads((REPORTS / "boot-model.json").read_text(encoding="utf-8"))
        self.assertEqual(model["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(model["artifact"]["size"], EXPECTED["size"])
        self.assertEqual(model["summary"]["stages"], EXPECTED["stages"])
        xrefs = json.loads((ANALYSIS / "xrefs.json").read_text(encoding="utf-8"))
        self.assertEqual(xrefs["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(xrefs["call_graph"]["edges"], [])


class CliTests(_ArtifactBacked):
    """tools/map_bootflow smoke tests (every subcommand must answer)."""

    maxDiff = None

    def _cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=900,
        )

    def test_summary(self) -> None:
        result = self._cli("summary")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        payload = json.loads(result.stdout)
        self.assertEqual(payload["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["records"], EXPECTED["records"])
        self.assertEqual(payload["stages"], EXPECTED["stages"])
        self.assertEqual(payload["strings_traced"], EXPECTED["strings_traced"])

    def test_boot(self) -> None:
        result = self._cli("boot")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn("net-upgrade", result.stdout)
        self.assertIn("requirement", result.stdout)

    def test_modules(self) -> None:
        result = self._cli("modules")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        for name in EXPECTED["lmas"]:
            self.assertIn(name, result.stdout)

    def test_xrefs(self) -> None:
        result = self._cli("xrefs")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn("call graph: blocked", result.stdout)
        self.assertIn(EXPECTED["build_stamp_hex"], result.stdout)

    def test_strings(self) -> None:
        result = self._cli("strings")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn(EXPECTED["url_string"], result.stdout)
        self.assertIn("download-parameter", result.stdout)

    def test_verify_json(self) -> None:
        result = self._cli("verify", "--json")
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        payload = json.loads(result.stdout)
        self.assertEqual(payload["schema"], "thdpl/phase06-verify/v1")
        self.assertEqual(payload["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(check["passed"] for check in payload["checks"]))


if __name__ == "__main__":
    unittest.main()
