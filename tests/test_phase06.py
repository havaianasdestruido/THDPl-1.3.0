"""PHASE 06 tests: module directory, xrefs, boot graph, boundaries, products.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–05 layering:

* **pure unit tests** over the deterministic helpers (integer ratios, offset
  formatting, XOR/sum probes, table rendering);
* **artifact tests** that re-parse the descriptor chain, sub-entry tables and
  plaintext structures from ``bin/TroyHDPlatinum_v1_3_0.bin`` so a
  re-baselined image cannot silently change the structural model;
* **negative-result tests** that pin the blocked call graph, the unresolved
  OS/entry-point/hardware boundaries and the absence of references to the
  upgrade metadata;
* **integration tests** that every committed PHASE 06 product regenerates
  byte for byte and still traces to the artifact digest, plus CLI smoke tests.
"""

from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import bootflow as BF  # noqa: E402
from thdpl.container import find_descriptors  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "map_bootflow"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"
DOCS = REPO_ROOT / "docs"

#: Canonical facts PHASE 06 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "records": 3,
    "subentry_slots": 82,
    "nonempty_subentries": 4,
    "sections": 16,
    "declared_payloads": 7,
    "windows": 7,
    "dram_windows": 6,
    "xrefs": 51,
    "stages": 10,
    "edges": 11,
    "tasks": 16,
    "checks": 26,
    "encoded_sections": 9,
    "executable_regions": 0,
    "metadata_copies": 2,
    "metadata_ref_offsets": 8,
    "evidence_rows": 13,
    "categories": 10,
}

_DATA: bytes | None = None
_ANALYSIS: BF.BootFlowAnalysis | None = None


def _data() -> bytes:
    global _DATA
    if _DATA is None:
        with open(ARTIFACT, "rb") as handle:
            _DATA = handle.read()
    return _DATA


def _analysis() -> BF.BootFlowAnalysis:
    global _ANALYSIS
    if _ANALYSIS is None:
        _ANALYSIS = BF.BootFlowAnalysis(
            data=_data(),
            path="bin/TroyHDPlatinum_v1_3_0.bin",
            sha256=EXPECTED["sha256"],
        ).analyze()
    return _ANALYSIS


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #


class HelperTests(unittest.TestCase):
    def test_integer_ratio_is_host_independent(self) -> None:
        self.assertEqual(BF._ratio4(0x3E5538, 0x17CC58), "2.6192")
        self.assertEqual(BF._ratio4(0x15F90, 0x15F90), "1.0000")
        self.assertEqual(BF._ratio4(1, 0), "0.0000")
        self.assertEqual(BF._ratio4(13352976, 2 ** 32), "0.0031")

    def test_offset_formatting_matches_existing_reports(self) -> None:
        self.assertEqual(BF._foff(0x54A80), "0x0054A80")
        self.assertEqual(BF._foff(0x800034), "0x0800034")
        self.assertEqual(BF._addr(0x9E000000), "0x9E000000")
        self.assertEqual(BF._range(0x80010000, 0x803F5538),
                         "[0x80010000, 0x803F5538)")

    def test_xor8_and_percent_are_deterministic(self) -> None:
        self.assertEqual(BF._xor8(b"\x01\x02\x03"), 0)
        self.assertEqual(BF._xor8(b"\xff\x0f"), 0xF0)
        self.assertEqual(BF._pct(1, 4), "25.00%")
        self.assertEqual(BF._pct(0, 0), "0.00%")

    def test_table_renderer_escapes_pipes(self) -> None:
        text = BF._table(("a", "b"), [("x|y", "z")])
        self.assertIn("x\\|y", text)
        self.assertEqual(len(text.splitlines()), 3)

    def test_confidence_levels_are_closed(self) -> None:
        self.assertTrue(BF._confidence("confirmed"))
        self.assertTrue(BF._confidence("unresolved"))
        self.assertFalse(BF._confidence("definitely"))
        self.assertFalse(BF._confidence(None))


# --------------------------------------------------------------------------- #
# Structural model
# --------------------------------------------------------------------------- #


class StructureTests(_ArtifactBacked):
    def test_descriptor_chain_is_linked(self) -> None:
        records = self.analysis.records
        self.assertEqual(len(records), EXPECTED["records"])
        self.assertEqual([r.offset for r in records], [0x10000, 0x26400, 0x80000])
        self.assertEqual([r.next_record for r in records], [0x26400, 0x80000, 0])

    def test_subentry_table_slot_counts(self) -> None:
        slots = sum(len(entries) for entries in self.analysis.subentries.values())
        nonempty = sum(
            sum(1 for entry in entries if entry.is_nonempty)
            for entries in self.analysis.subentries.values()
        )
        self.assertEqual(slots, EXPECTED["subentry_slots"])
        self.assertEqual(nonempty, EXPECTED["nonempty_subentries"])

    def test_sixteen_sections_seven_declared(self) -> None:
        modules = self.analysis.modules
        self.assertEqual(len(modules), EXPECTED["sections"])
        self.assertEqual(sum(1 for m in modules if m["declared"]),
                         EXPECTED["declared_payloads"])
        self.assertEqual(sum(1 for m in modules if not m["declared"]), 9)
        names = [m["name"] for m in modules]
        self.assertIn("payload-1", names)
        self.assertIn("sphe-header-area", names)
        self.assertIn("container-trailer", names)

    def test_sections_are_disjoint_and_in_file(self) -> None:
        modules = self.analysis.modules
        for left, right in zip(modules, modules[1:]):
            self.assertLessEqual(
                int(left["offset_dec"]) + int(left["length_dec"]),
                int(right["offset_dec"]),
            )
        for module in modules:
            self.assertLess(int(module["offset_dec"]) + int(module["length_dec"]),
                            self.analysis.size + 1)

    def test_declared_payload_offsets_are_1kib_aligned(self) -> None:
        for module in self.analysis.modules:
            if module["declared"]:
                self.assertEqual(int(module["offset_dec"]) % 0x400, 0,
                                 str(module["name"]))

    def test_every_module_carries_both_upstream_verdicts(self) -> None:
        for module in self.analysis.modules:
            self.assertTrue(module["transform_verdict"], module["name"])
            self.assertIn(module["decode_status"],
                          ("blocked", "not-applicable-plaintext"))
            self.assertFalse(module["executable"], module["name"])
            self.assertTrue(module["code_status"], module["name"])

    def test_nine_encoded_sections_carry_blockers_and_requirements(self) -> None:
        blocked = [m for m in self.analysis.modules
                   if m["decode_status"] == "blocked"]
        self.assertEqual(len(blocked), EXPECTED["encoded_sections"])
        for module in blocked:
            self.assertTrue(module["blocker"])
            self.assertTrue(module["requirement"])

    def test_seven_runtime_windows_six_in_dram(self) -> None:
        windows = self.analysis.windows
        self.assertEqual(len(windows), EXPECTED["windows"])
        dram = [w for w in windows if w["in_256mb_dram_view"]]
        self.assertEqual(len(dram), EXPECTED["dram_windows"])
        for left, right in zip(dram, dram[1:]):
            left_end = int(str(left["window"]).split(", ")[1].rstrip(")"), 16)
            self.assertLessEqual(left_end, int(str(right["load_address"]), 16))
        anomaly = [w for w in windows if not w["in_256mb_dram_view"]]
        self.assertEqual([w["module"] for w in anomaly], ["sphe-header-area"])
        self.assertEqual(anomaly[0]["load_address"], "0x9E000000")

    def test_bulk_pre_adjacency_is_exact(self) -> None:
        adjacent = [g for g in self.analysis.gaps if g["adjacent"]]
        self.assertEqual(len(adjacent), 1)
        self.assertEqual(adjacent[0]["after"], "bulk-tail")
        self.assertEqual(adjacent[0]["before"], "pre-header")
        self.assertEqual(adjacent[0]["length"], "0x0000000")

    def test_declared_unpacked_byte_total(self) -> None:
        self.assertEqual(
            self.analysis.runtime["declared_unpacked_bytes_in_dram"],
            70_340_048,
        )
        self.assertEqual(self.analysis.runtime["dram_window_share"], "26.20%")

    def test_descriptor_digest_fields_are_marked_unverified(self) -> None:
        declared = [m for m in self.analysis.modules if m["declared"]]
        for module in declared:
            self.assertTrue(module["digest_field"], module["name"])
            self.assertEqual(module["digest_status"],
                             "unverified (algorithm unresolved)")


# --------------------------------------------------------------------------- #
# Cross-references and upgrade metadata
# --------------------------------------------------------------------------- #


class XrefTests(_ArtifactBacked):
    def test_xref_count_ids_and_order(self) -> None:
        rows = self.analysis.xrefs
        self.assertEqual(len(rows), EXPECTED["xrefs"])
        self.assertEqual(len({row["id"] for row in rows}), len(rows))
        offsets = [int(str(row["field_offset"]), 16) for row in rows]
        self.assertEqual(offsets, sorted(offsets))

    def test_every_xref_is_evidence_backed(self) -> None:
        for row in self.analysis.xrefs:
            self.assertTrue(row["source"])
            self.assertTrue(row["target"])
            self.assertTrue(row["relation"])
            self.assertTrue(row["evidence"])
            self.assertIn(row["confidence"], BF.CONFIDENCE_LEVELS)

    def test_all_xrefs_live_in_plaintext_structures(self) -> None:
        """No edge is inferred from a high-entropy payload interior."""
        plaintext_ranges = [
            (record.offset, record.data_offset) for record in self.analysis.records
        ]
        plaintext_ranges += [
            (BF.LOADER_OFFSET, BF.LOADER_OFFSET + BF.LOADER_LENGTH),
            (BF.SPHE_HEADER_OFFSET,
             BF.SPHE_HEADER_OFFSET + BF.SPHE_HEADER_SCAN_LENGTH),
            (BF.TRAILER_OFFSET, BF.TRAILER_OFFSET + BF.TRAILER_LENGTH),
            (BF.METADATA_BLOCK_OFFSETS[0] - 20,
             BF.METADATA_BLOCK_OFFSETS[0] + 2),
            (BF.METADATA_BLOCK_OFFSETS[1] - 20,
             BF.METADATA_BLOCK_OFFSETS[1] + 6),
        ]
        for row in self.analysis.xrefs:
            offset = int(str(row["field_offset"]), 16)
            self.assertTrue(
                any(start <= offset < end for start, end in plaintext_ranges),
                f"{row['id']} {row['source']} at {row['field_offset']} is not "
                "inside a plaintext structure",
            )

    def test_loader_and_header_geometric_xrefs(self) -> None:
        relations = {row["relation"] for row in self.analysis.xrefs}
        self.assertIn("pointer-to-known-value", relations)
        self.assertIn("geometric-region-length", relations)
        loader = [row for row in self.analysis.xrefs
                  if row["source"] == "loader-record"
                  and row["relation"] == "pointer-to-known-value"]
        self.assertEqual(len(loader), 3)
        self.assertEqual([row["value"] for row in loader],
                         ["0x00010000", "0x00080000", "0x00080000"])

    def test_structural_twins_and_crc_coverage(self) -> None:
        relations = {row["relation"] for row in self.analysis.xrefs}
        for expected in (
            "duplicate-metadata-block", "duplicate-build-stamp",
            "duplicate-parameter-fragment", "crc32-covers",
            "runtime-window-adjacency",
        ):
            self.assertIn(expected, relations)

    def test_two_identical_metadata_blocks(self) -> None:
        meta = self.analysis.metadata
        self.assertTrue(meta["blocks_byte_identical"])
        self.assertTrue(meta["length_prefixes_equal"])
        self.assertTrue(meta["context_dwords_differ"])
        self.assertEqual(len(meta["copies"]), EXPECTED["metadata_copies"])
        self.assertEqual([c["string_offset"] for c in meta["copies"]],
                         ["0x007F01E", "0x0CBA102"])
        for copy in meta["copies"]:
            self.assertEqual(copy["length_prefix"], "0x004B")
            self.assertEqual(copy["block_length"], 75)
            self.assertIn("rom_net_upgrade.bin", copy["strings"][0])
            self.assertIn("demo_1500@sunmedia", copy["strings"][2])

    def test_no_dword_references_to_metadata_offsets(self) -> None:
        census = self.analysis.metadata["dword_reference_census"]
        self.assertEqual(len(census), EXPECTED["metadata_ref_offsets"])
        for name, row in census.items():
            self.assertEqual(row["occurrences_in_image"], 0, name)

    def test_metadata_context_dwords_are_not_standard_checksums(self) -> None:
        for row in self.analysis.metadata["context_dword_checksum_probes"]:
            self.assertEqual(row["matches"], 0)
            self.assertGreater(row["trials"], 0)

    def test_metadata_roles_stay_unresolved(self) -> None:
        roles = self.analysis.metadata["possible_roles"]
        self.assertEqual({row["status"] for row in roles}, {"unresolved"})
        self.assertEqual({row["role"] for row in roles}, {
            "boot parameter", "download credentials / endpoint",
            "diagnostics / development template", "unused data",
        })


# --------------------------------------------------------------------------- #
# Boot graph, boundaries and coverage
# --------------------------------------------------------------------------- #


class GraphTests(_ArtifactBacked):
    def test_stage_and_edge_counts(self) -> None:
        self.assertEqual(len(self.analysis.stages), EXPECTED["stages"])
        self.assertEqual(len(self.analysis.edges), EXPECTED["edges"])

    def test_every_edge_references_two_stages(self) -> None:
        ids = {str(stage["id"]) for stage in self.analysis.stages}
        for edge in self.analysis.edges:
            self.assertIn(edge["source"], ids)
            self.assertIn(edge["target"], ids)
            self.assertIn(edge["confidence"], BF.CONFIDENCE_LEVELS)
            self.assertTrue(edge["evidence"])

    def test_stages_keep_their_uncertainty(self) -> None:
        by_id = {str(s["id"]): s for s in self.analysis.stages}
        self.assertEqual(by_id["S0"]["confidence"], "unresolved")
        self.assertEqual(by_id["S1"]["confidence"], "confirmed")
        self.assertEqual(by_id["S4"]["status"], "blocked")
        self.assertEqual(by_id["S6"]["status"], "unresolved")
        self.assertEqual(by_id["S9"]["status"], "unresolved")
        for stage in self.analysis.stages:
            self.assertIn(stage["status"], BF.STATUS_LEVELS)
            self.assertIn(stage["confidence"], BF.CONFIDENCE_LEVELS)

    def test_unresolved_edges_are_dashed_in_both_renderings(self) -> None:
        mermaid = BF.render_mermaid(self.analysis)
        dot = BF.render_dot(self.analysis)
        self.assertIn("-.->", mermaid)
        self.assertIn("style=dashed", dot)
        self.assertIn("S0", dot)
        self.assertIn("S9", dot)

    def test_graph_document_is_structural_not_a_call_graph(self) -> None:
        graph = BF.boot_graph(self.analysis)
        self.assertIn("structural", str(graph["kind"]))
        self.assertEqual(len(graph["nodes"]), EXPECTED["stages"])
        self.assertEqual(len(graph["edges"]), EXPECTED["edges"])
        self.assertEqual(len(graph["module_nodes"]), EXPECTED["sections"])
        self.assertNotIn("call", str(graph["kind"]).lower())

    def test_call_graph_is_explicitly_blocked(self) -> None:
        graph = self.analysis.call_graph
        self.assertEqual(graph["status"], "blocked")
        self.assertEqual(graph["function_nodes"], [])
        self.assertEqual(graph["call_edges"], [])
        self.assertEqual(graph["data_reference_edges"], [])
        self.assertEqual(graph["coverage"]["functions"], 0)
        self.assertEqual(graph["coverage"]["confirmed_executable_regions"], 0)
        self.assertTrue(graph["requirement"])
        self.assertEqual(len(graph["blockers"]), 3)

    def test_runtime_boundaries_are_not_overclaimed(self) -> None:
        boundaries = self.analysis.runtime["boundaries"]
        self.assertEqual(boundaries["decode_boundary"]["status"], "blocked")
        for name in ("execution_boundary", "os_boundary", "hardware_boundary"):
            self.assertEqual(boundaries[name]["status"], "unresolved")
        self.assertEqual(self.analysis.summary()["os_identification"], "unresolved")
        self.assertEqual(self.analysis.summary()["entry_point"], "unresolved")
        self.assertTrue(all("unresolved" in value
                            for value in self.analysis.runtime["vectors"].values()))

    def test_hardware_parameter_words_are_candidates_only(self) -> None:
        params = self.analysis.runtime["header_parameter_words"]
        self.assertEqual(len(params), 15)
        values = {row["value_le"] for row in params}
        self.assertIn("0xB0000268", values)
        self.assertIn("0x60000000", values)
        for row in params:
            # Every note is either empty (semantics unresolved) or explicitly
            # says the candidate has no code reference -- never a definition.
            self.assertTrue(
                not row["note"] or "no code reference" in str(row["note"]),
                str(row),
            )
            self.assertNotIn("is register", str(row["note"]).lower())

    def test_coverage_ledger_is_complete(self) -> None:
        rows = self.analysis.coverage
        self.assertEqual(len(rows), EXPECTED["tasks"])
        self.assertEqual({row["task_id"] for row in rows},
                         {f"T{i:02d}" for i in range(1, 17)})
        for row in rows:
            self.assertIn(row["status"], BF.STATUS_LEVELS)
            self.assertIn(row["confidence"], BF.CONFIDENCE_LEVELS)
            self.assertTrue(row["evidence"])
            self.assertEqual(bool(row["blocker"]), bool(row["requirement"]))

    def test_all_receiver_categories_unresolved_or_data_only(self) -> None:
        rows = self.analysis.categories
        self.assertEqual(len(rows), EXPECTED["categories"])
        self.assertEqual(
            {row["status"] for row in rows}, {"unresolved", "data-only"}
        )
        for row in rows:
            self.assertEqual(row["module_assignment"], "unresolved")
            self.assertTrue(row["blocker"])

    def test_evidence_ledger_rows(self) -> None:
        self.assertEqual(len(BF.EVIDENCE), EXPECTED["evidence_rows"])
        for row in BF.EVIDENCE:
            self.assertTrue(row["method"])
            self.assertTrue(row["confidence"])
            self.assertTrue(row["observation"])

    def test_all_checks_pass(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["checks"])
        failed = [row["check"] for row in checks if not row["passed"]]
        self.assertEqual(failed, [])


# --------------------------------------------------------------------------- #
# Committed products
# --------------------------------------------------------------------------- #


class CommittedProductTests(_ArtifactBacked):
    def test_boot_flow_json_matches_fresh_analysis(self) -> None:
        committed = json.loads((REPORTS / "boot-flow.json").read_text(encoding="utf-8"))
        self.assertEqual(committed, self.analysis.as_dict())

    def test_every_product_is_byte_current(self) -> None:
        # Import the CLI's product renderer without executing the tool.
        import importlib.util

        spec = importlib.util.spec_from_loader(
            "map_bootflow_cli",
            importlib.machinery.SourceFileLoader("map_bootflow_cli", str(SCANNER)),
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        rendered = module.render_products(self.analysis)
        paths = module.product_paths()
        self.assertEqual(len(rendered), 11)
        for name, content in rendered.items():
            path = paths[name]
            self.assertTrue(path.is_file(), str(path))
            self.assertEqual(path.read_text(encoding="utf-8"), content, name)

    def test_module_and_coverage_csv_rows(self) -> None:
        module_rows = list(csv.DictReader(
            (REPORTS / "module-map.csv").read_text(encoding="utf-8").splitlines()
        ))
        self.assertEqual(len(module_rows), EXPECTED["sections"])
        self.assertEqual(module_rows[0]["name"], "head-block-1")
        self.assertEqual(
            [row for row in module_rows if row["declared"] == "True"].__len__(),
            EXPECTED["declared_payloads"],
        )
        coverage_rows = list(csv.DictReader(
            (REPORTS / "boot-flow-coverage.csv").read_text(encoding="utf-8").splitlines()
        ))
        self.assertEqual(len(coverage_rows), EXPECTED["tasks"])
        for row in coverage_rows:
            self.assertEqual(bool(row["blocker"]), bool(row["requirement"]))

    def test_csv_products_use_lf_line_endings(self) -> None:
        for name in ("module-map.csv", "boot-flow-coverage.csv"):
            payload = (REPORTS / name).read_bytes()
            self.assertNotIn(b"\r\n", payload)
            self.assertTrue(payload.endswith(b"\n"))

    def test_reports_mention_the_blockers_and_handoff(self) -> None:
        boot = (REPORTS / "boot-flow.md").read_text(encoding="utf-8")
        self.assertIn("Handoff to PHASE 07", boot)
        self.assertIn("call-graph.json", boot)
        self.assertIn("not a trace", boot)
        self.assertIn("demo_1500@sunmedia", boot)
        modules = (REPORTS / "module-map.md").read_text(encoding="utf-8")
        self.assertIn("Receiver-function category matrix", modules)
        self.assertIn("data-only", modules)
        runtime = (DOCS / "runtime-boundaries.md").read_text(encoding="utf-8")
        self.assertIn("decode boundary", runtime)

    def test_products_have_no_host_specific_values(self) -> None:
        products = [
            REPORTS / "boot-flow.md", REPORTS / "boot-flow.json",
            REPORTS / "module-map.md", REPORTS / "module-map.csv",
            REPORTS / "boot-flow-coverage.csv",
            ANALYSIS / "boot-graph.json", ANALYSIS / "xrefs.json",
            ANALYSIS / "call-graph.json", ANALYSIS / "runtime-boundaries.json",
            ANALYSIS / "boot-flow.dot", DOCS / "runtime-boundaries.md",
        ]
        for path in products:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("/home/user/", text, str(path))
            self.assertNotIn("/tmp/", text, str(path))
            self.assertNotIn("Python 3.", text, str(path))
            self.assertNotIn("2026-", text, str(path))

    def test_dot_product_has_dashed_unresolved_edges(self) -> None:
        dot = (ANALYSIS / "boot-flow.dot").read_text(encoding="utf-8")
        self.assertIn("digraph thdpl_boot_flow", dot)
        self.assertIn("style=dashed", dot)
        self.assertIn("not functions", dot)

    def test_call_graph_product_is_empty_and_blocked(self) -> None:
        graph = json.loads((ANALYSIS / "call-graph.json").read_text(encoding="utf-8"))
        self.assertEqual(graph["status"], "blocked")
        self.assertEqual(graph["function_nodes"], [])
        self.assertEqual(graph["call_edges"], [])
        self.assertEqual(graph["artifact"]["sha256"], EXPECTED["sha256"])

    def test_xrefs_product_traces_to_the_artifact(self) -> None:
        xrefs = json.loads((ANALYSIS / "xrefs.json").read_text(encoding="utf-8"))
        self.assertEqual(xrefs["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(xrefs["xrefs"]), EXPECTED["xrefs"])
        self.assertTrue(xrefs["negative_results"])


class MissingInputTests(unittest.TestCase):
    def test_missing_phase04_product_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "transform-pipeline.json"
            with mock.patch.object(BF, "PHASE04_JSON", missing):
                with self.assertRaises(FileNotFoundError):
                    BF.BootFlowAnalysis(
                        data=_data(), path="bin/TroyHDPlatinum_v1_3_0.bin",
                        sha256=EXPECTED["sha256"],
                    ).analyze()

    def test_missing_phase05_product_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "executable-map.json"
            with mock.patch.object(BF, "PHASE05_JSON", missing):
                with self.assertRaises(FileNotFoundError):
                    BF.BootFlowAnalysis(
                        data=_data(), path="bin/TroyHDPlatinum_v1_3_0.bin",
                        sha256=EXPECTED["sha256"],
                    ).analyze()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True, text=True, timeout=300,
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
        self.assertTrue(all(row["passed"] for row in payload["checks"]))

    def test_summary_reports_the_negative(self) -> None:
        payload = json.loads(self._run("summary").stdout)
        self.assertEqual(payload["executable_regions"], 0)
        self.assertEqual(payload["function_nodes"], 0)
        self.assertEqual(payload["call_edges"], 0)
        self.assertEqual(payload["declared_payloads"], 7)
        self.assertEqual(payload["os_identification"], "unresolved")

    def test_modules_lists_every_section(self) -> None:
        completed = self._run("modules", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = json.loads(completed.stdout)
        self.assertEqual(len(rows), EXPECTED["sections"])
        self.assertTrue(all(not row["executable"] for row in rows))

    def test_xrefs_command(self) -> None:
        completed = self._run("xrefs", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(len(json.loads(completed.stdout)["xrefs"]),
                         EXPECTED["xrefs"])

    def test_graph_json_and_dot(self) -> None:
        payload = json.loads(self._run("graph", "--json").stdout)
        self.assertEqual(len(payload["nodes"]), EXPECTED["stages"])
        dot = self._run("graph")
        self.assertEqual(dot.returncode, 0, dot.stderr)
        self.assertIn("digraph", dot.stdout)
        self.assertIn("style=dashed", dot.stdout)

    def test_boot_and_coverage_commands(self) -> None:
        boot = self._run("boot")
        self.assertEqual(boot.returncode, 0, boot.stderr)
        self.assertIn("S4 transform", boot.stdout)
        self.assertIn("unresolved", boot.stdout)
        coverage = self._run("coverage", "--json")
        self.assertEqual(len(json.loads(coverage.stdout)), EXPECTED["tasks"])

    def test_strings_command_reports_two_copies(self) -> None:
        completed = self._run("strings")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("copy 1", completed.stdout)
        self.assertIn("copy 2", completed.stdout)
        self.assertIn("0 dword references", completed.stdout)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run(
            "verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
