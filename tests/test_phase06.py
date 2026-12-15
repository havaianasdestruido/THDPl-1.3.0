"""PHASE 06 tests: boot map, entry-point resolution, module attribution, products.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01-05 layering:

* **pure unit tests** over the small helpers (entropy, aligned dwords, the
  string census's standalone rule) and over the structural rules the phase
  depends on (a declared edge must have a source, an unresolved entry must
  have a blocker);
* **artifact tests** that re-derive every PHASE 06 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin``: the descriptor chain, the seven declared
  payload windows, the build stamp, the metadata duplication, the DRAM map,
  the padding audit and the keyword census — so a re-baselined image cannot
  silently change the conclusions;
* **integration tests** that the committed ``reports/`` and ``analysis/``
  products regenerate byte-for-byte and trace to the artifact digest;
* **CLI tests** for every subcommand, including the failure modes.

The phase's central negative is asserted the same way PHASE 05 asserts its
own: ``no-decoded-entry-points`` must hold, because no region decodes to code.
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

from thdpl import bootmap as BM  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "build_bootmap"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"

#: Canonical facts PHASE 06 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "regions": 16,
    "descriptors": 3,
    "stages": 16,
    "payload_stages": 7,
    "entry_points": 12,
    "entry_points_resolved": 3,
    "entry_points_unresolved": 9,
    "modules_evidenced": 5,
    "modules_not_evidenced": 7,
    "dram_windows": 6,
    "declared_dram_mib": 67.08,
    "padding_bytes": 194851,
    "checks": 23,
    "deep_checks": 29,
    "build_stamp": "e907031811072f322310",
    "loader_offset": "0x0054A78",
    "sphe_offset": "0x0CBA000",
    "metadata_offset": "0x007F01C",
    "metadata_copy": "0x0CBA100",
    "dram_total_bytes": 70340048,
}

_ANALYSIS: BM.BootMapAnalysis | None = None
_DATA: bytes | None = None


def _data() -> bytes:
    global _DATA
    if _DATA is None:
        _DATA = ARTIFACT.read_bytes()
    return _DATA


def _analysis() -> BM.BootMapAnalysis:
    global _ANALYSIS
    if _ANALYSIS is None:
        _ANALYSIS = BM.BootMapAnalysis(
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
    def test_entropy_of_uniform_bytes_is_eight(self) -> None:
        chunk = bytes(range(256)) * 4
        self.assertAlmostEqual(BM.entropy(chunk), 8.0, places=9)

    def test_entropy_of_a_single_value_is_zero(self) -> None:
        self.assertEqual(BM.entropy(b"\xff" * 512), 0.0)
        self.assertEqual(BM.entropy(b""), 0.0)

    def test_aligned_dwords_ignores_the_tail(self) -> None:
        chunk = (1).to_bytes(4, "little") + (2).to_bytes(4, "little") + b"\xAA\xBB"
        self.assertEqual(BM.aligned_dwords(chunk), [(0, 1), (4, 2)])

    def test_u16_u32_are_little_endian(self) -> None:
        self.assertEqual(BM.u16(b"\x4b\x00", 0), 0x4B)
        self.assertEqual(BM.u32(b"\x01\x02\x03\x04", 0), 0x04030201)

    def test_change_points_is_zero_for_a_homogeneous_blob(self) -> None:
        blob = bytes(range(256)) * 64  # 16 KiB, perfectly regular
        self.assertEqual(BM.BootMapAnalysis._change_points(blob), 0)

    def test_change_points_detects_a_regime_switch(self) -> None:
        blob = bytes(4096) + bytes(range(256)) * 16 + bytes(range(256)) * 16
        self.assertGreaterEqual(BM.BootMapAnalysis._change_points(blob), 1)

    def test_payload_slot_table_covers_every_payload(self) -> None:
        self.assertEqual(set(BM.PAYLOAD_SLOTS), set(BM.PAYLOAD_ORDER))
        self.assertEqual(len(BM.PAYLOAD_ORDER), EXPECTED["payload_stages"])

    def test_entry_type_codes_are_explained(self) -> None:
        for code in (0x80000000, 0x80000001, 0x80000002, 0x00000002):
            self.assertIn(code, BM.ENTRY_TYPES)


# --------------------------------------------------------------------------- #
# Structural claims re-derived from the artifact
# --------------------------------------------------------------------------- #


class DescriptorChainTests(_ArtifactBacked):
    def test_three_records_in_a_chain(self) -> None:
        self.assertEqual(len(self.analysis.records), EXPECTED["descriptors"])
        self.assertEqual(
            self.analysis.descriptors["chain_order"],
            ["0x0010000", "0x0026400", "0x0080000"],
        )

    def test_chain_terminates_at_zero(self) -> None:
        self.assertEqual(self.analysis.records[-1].next_record, 0)
        for record in self.analysis.records[:-1]:
            self.assertNotEqual(record.next_record, 0)

    def test_every_payload_offset_is_aligned_and_declared(self) -> None:
        for facts in self.analysis.regions:
            if facts.load_address is None:
                continue
            self.assertEqual(facts.offset % 1024, 0, facts.name)

    def test_loader_and_sphe_share_the_build_stamp(self) -> None:
        self.assertEqual(self.analysis.loader["build_stamp"], EXPECTED["build_stamp"])
        self.assertEqual(self.analysis.sphe["build_stamp"], EXPECTED["build_stamp"])
        self.assertTrue(self.analysis.loader["build_stamp_matches_sphe"])

    def test_sphe_span_field_resolves_to_the_header(self) -> None:
        self.assertEqual(self.analysis.sphe["field_0x0C_resolves_to"], EXPECTED["sphe_offset"])

    def test_metadata_block_and_its_copy_are_identical(self) -> None:
        metadata = self.analysis.metadata
        self.assertEqual(metadata["file_offset"], EXPECTED["metadata_offset"])
        self.assertEqual(metadata["byte_identical_copy"], EXPECTED["metadata_copy"])
        self.assertTrue(metadata["copy_matches"])
        self.assertEqual(
            metadata["strings"],
            [
                "tftp://cdtftp01/user name/rom_net_upgrade.bin",
                "demo_1500",
                "demo_1500@sunmedia",
            ],
        )

    def test_metadata_strings_are_not_boot_parameters(self) -> None:
        """No string is adjacent to an address/length dword that could frame it."""
        data = _data()
        blob = data[BM.META_OFFSET : BM.META_OFFSET + 2 + BM.META_LENGTH]
        words = [
            int.from_bytes(blob[index : index + 4], "little")
            for index in range(0, len(blob) - 3, 4)
        ]
        self.assertFalse([word for word in words if 0x80000000 <= word < 0xA0000000])


class StageAndModuleTests(_ArtifactBacked):
    def test_every_region_is_a_stage(self) -> None:
        self.assertEqual(len(self.analysis.stages), EXPECTED["stages"])
        self.assertEqual(
            {stage.region for stage in self.analysis.stages},
            {facts.name for facts in self.analysis.regions},
        )

    def test_seven_payload_stages_with_lmas(self) -> None:
        with_lma = [stage for stage in self.analysis.stages if stage.load_address is not None]
        self.assertEqual(len(with_lma), EXPECTED["payload_stages"])
        self.assertEqual(
            [stage.region for stage in with_lma],
            list(BM.PAYLOAD_ORDER),
            "stages must be exported in descriptor order",
        )

    def test_stage_roles_are_derived_from_the_numbers(self) -> None:
        """A load role must state the region's own ratio/LMA, not a stale copy."""
        import re as _re

        for stage in self.analysis.stages:
            if stage.load_address is None or "SPHE aperture" in stage.role:
                continue
            facts = self.analysis.region(stage.region)
            ratio = (facts.unpacked or 0) / facts.length
            if ratio == 1.0:
                self.assertIn("identity ratio", stage.role, stage.name)
                continue
            # roles print 2 decimals, or 3 for ratios below 1.0
            self.assertTrue(
                f"{ratio:.2f}" in stage.role or f"{ratio:.3f}" in stage.role,
                stage.name,
            )
            window = facts.load_address - 0x80000000
            if window == 0x10000:
                self.assertIn("64 KiB", stage.role, stage.name)
            else:
                self.assertIn(hex(window), stage.role, stage.name)
        roles = [stage.role for stage in self.analysis.stages]
        self.assertTrue(any("largest unit" in role for role in roles))

    def test_no_stage_claims_a_program_identity(self) -> None:
        """Roles describe a load role, never a program (bootloader/kernel/app)."""
        banned = ("bootloader", "kernel", "application image", "firmware image")
        for stage in self.analysis.stages:
            for word in banned:
                self.assertNotIn(word, stage.role.lower(), stage.name)

    def test_module_claims_are_tiered(self) -> None:
        statuses = {module.status for module in self.analysis.modules}
        self.assertEqual(statuses, {"structural", "declared", "not-evidenced"})
        self.assertEqual(
            sum(1 for m in self.analysis.modules if m.status != "not-evidenced"),
            EXPECTED["modules_evidenced"],
        )
        self.assertEqual(
            sum(1 for m in self.analysis.modules if m.status == "not-evidenced"),
            EXPECTED["modules_not_evidenced"],
        )

    def test_every_module_names_real_regions(self) -> None:
        names = {facts.name for facts in self.analysis.regions}
        for module in self.analysis.modules:
            self.assertTrue(set(module.regions) <= names, module.name)

    def test_intrinsically_coded_modules_are_not_claimed(self) -> None:
        for module in self.analysis.modules:
            if module.status != "not-evidenced":
                continue
            self.assertIn("no ", module.evidence[0])


class EntryPointTests(_ArtifactBacked):
    def test_entry_census(self) -> None:
        self.assertEqual(len(self.analysis.entries), EXPECTED["entry_points"])
        resolved = [e for e in self.analysis.entries if e.status == BM.STATUS_RESOLVED]
        unresolved = [e for e in self.analysis.entries if e.status == BM.STATUS_UNRESOLVED]
        self.assertEqual(len(resolved), EXPECTED["entry_points_resolved"])
        self.assertEqual(len(unresolved), EXPECTED["entry_points_unresolved"])

    def test_no_coded_entry_point_is_claimed(self) -> None:
        """The phase's central negative: no address resolves to decoded code."""
        coded = [
            entry
            for entry in self.analysis.entries
            if entry.status == BM.STATUS_RESOLVED
            and entry.address.startswith("0x")
            and entry.name != "sphe15-header"
        ]
        self.assertEqual(coded, [])

    def test_every_unresolved_entry_carries_a_blocker(self) -> None:
        for entry in self.analysis.entries:
            if entry.status == BM.STATUS_UNRESOLVED:
                self.assertTrue(entry.blocker, entry.name)

    def test_resolved_entries_are_plaintext_records(self) -> None:
        for entry in self.analysis.entries:
            if entry.status == BM.STATUS_RESOLVED:
                self.assertIn(
                    entry.region,
                    {"sphe-header-area", "loader-record", "metadata-block-1"},
                    entry.name,
                )

    def test_reset_vector_is_outside_every_declared_window(self) -> None:
        windows = [
            (int(window["start"], 16), int(window["end"], 16))
            for window in self.analysis.memory["windows"]
        ]
        self.assertFalse(
            any(start <= BM.MIPS_RESET_VECTOR < end for start, end in windows)
        )

    def test_every_payload_lma_is_an_entry(self) -> None:
        addresses = {f"0x{entry.load_address:08X}" for entry in (
            self.analysis.region(name) for name in BM.PAYLOAD_ORDER
        ) if entry.load_address is not None}
        claimed = {entry.address for entry in self.analysis.entries}
        self.assertEqual(addresses, addresses & claimed)


class MemoryMapTests(_ArtifactBacked):
    def test_declared_dram_total(self) -> None:
        self.assertEqual(
            self.analysis.memory["declared_dram_bytes"], EXPECTED["dram_total_bytes"]
        )
        self.assertEqual(
            self.analysis.memory["declared_dram_mib"], EXPECTED["declared_dram_mib"]
        )

    def test_six_dram_windows_sorted_and_disjoint(self) -> None:
        windows = self.analysis.memory["windows"]
        self.assertEqual(len(windows), EXPECTED["dram_windows"])
        for left, right in zip(windows, windows[1:]):
            self.assertLessEqual(int(left["end"], 16), int(right["start"], 16))

    def test_every_window_fits_256_mib_kseg0(self) -> None:
        self.assertTrue(self.analysis.memory["fits_256_mib_dram"])
        self.assertTrue(self.analysis.memory["kseg0_window"])
        for window in self.analysis.memory["windows"]:
            self.assertTrue(0x80000000 <= int(window["start"], 16) < 0x90000000)

    def test_sphe_aperture_is_not_dram(self) -> None:
        self.assertEqual(self.analysis.region("sphe-header-area").load_address, 0x9E000000)
        addresses = {int(window["start"], 16) for window in self.analysis.memory["windows"]}
        self.assertNotIn(0x9E000000, addresses)

    def test_bulk_tail_abuts_the_pre_header(self) -> None:
        bulk = self.analysis.region("bulk-tail")
        pre = self.analysis.region("pre-header")
        self.assertEqual(bulk.load_address + bulk.unpacked, pre.load_address)

    def test_window_alignment_facts_are_derived(self) -> None:
        """Alignment is reported per window, not asserted about the map as a whole."""
        memory = self.analysis.memory
        aligned = memory["page_aligned_windows"]
        sub_page = memory["sub_page_offsets"]
        self.assertEqual(len(aligned) + len(sub_page), memory["window_count"])
        for window in memory["windows"]:
            start = int(window["start"], 16)
            if window["region"] in aligned:
                self.assertEqual(start % 4096, 0)
            else:
                self.assertEqual(f"0x{start % 4096:X}", sub_page[window["region"]])

    def test_gap_remainders_are_derived(self) -> None:
        memory = self.analysis.memory
        remainders = memory["gap_remainders_mod_4k"]
        self.assertEqual(len(remainders), EXPECTED["dram_windows"] - 2)
        for gap in memory["gaps"]:
            size = int(gap["gap_bytes"])
            if size:
                self.assertEqual(remainders[gap["after"]], f"0x{size % 4096:X}")
            else:
                self.assertNotIn(gap["after"], remainders)

    def test_gap_table_matches_the_windows(self) -> None:
        windows = self.analysis.memory["windows"]
        gaps = self.analysis.memory["gaps"]
        self.assertEqual(len(gaps), len(windows) - 1)
        for gap, left, right in zip(gaps, windows, windows[1:]):
            self.assertEqual(gap["after"], left["region"])
            self.assertEqual(gap["before"], right["region"])
            self.assertEqual(
                int(gap["gap_bytes"]),
                int(right["start"], 16) - int(left["end"], 16),
            )


class AccountingTests(_ArtifactBacked):
    def test_regions_plus_padding_cover_the_image(self) -> None:
        region_bytes = sum(facts.length for facts in self.analysis.regions)
        self.assertEqual(
            region_bytes + self.analysis.padding["padding_bytes"], EXPECTED["size"]
        )
        self.assertEqual(self.analysis.padding["padding_bytes"], EXPECTED["padding_bytes"])

    def test_every_gap_is_pure_fill(self) -> None:
        self.assertTrue(self.analysis.padding["all_padding_is_fill"])
        for gap in self.analysis.padding["gaps"]:
            self.assertIn(gap["fill"], ("0xFF", "0x00"))

    def test_regions_do_not_overlap(self) -> None:
        ordered = sorted(self.analysis.regions, key=lambda facts: facts.offset)
        for left, right in zip(ordered, ordered[1:]):
            self.assertLessEqual(left.end, right.offset)


class XrefTests(_ArtifactBacked):
    def test_chain_xrefs_exist_for_every_record(self) -> None:
        chain = [
            xref for xref in self.analysis.xrefs
            if "next-record" in xref.field
        ]
        self.assertEqual(len(chain), EXPECTED["descriptors"])
        self.assertIn("end-of-chain", {xref.target for xref in chain})

    def test_every_active_subentry_is_exported(self) -> None:
        """Every live slot's declared fields are in the export, field by field."""
        slot_rows = [
            xref for xref in self.analysis.xrefs
            if "slot" in xref.source and xref.kind == "structural"
        ]
        active = [
            entry
            for entries in self.analysis.subentries.values()
            for entry in entries
            if not entry.is_empty
        ]
        self.assertEqual(len(active), 4)
        self.assertEqual(len(slot_rows), len(active) * 4)
        for entry in active:
            source = (
                f"descriptor@{BM.hexs(entry.record_offset)} slot {entry.index}"
            )
            fields = {row.field for row in slot_rows if row.source == source}
            self.assertEqual(
                fields,
                {"+0x0C payload offset", "+0x10 stored length",
                 "+0x14 load address (LMA)", "+0x18 unpacked size"},
                source,
            )

    def test_subentry_tables_are_exported(self) -> None:
        tables = [
            xref for xref in self.analysis.xrefs
            if xref.field.startswith("sub-entry table")
        ]
        self.assertEqual(len(tables), EXPECTED["descriptors"])
        self.assertEqual(tables[0].target, "none")
        self.assertEqual(tables[-1].target, "0, 75, 76")

    def test_metadata_is_referenced_twice(self) -> None:
        rows = [
            xref for xref in self.analysis.xrefs
            if xref.target.startswith("metadata-block-1")
        ]
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            {row.target for row in rows},
            {"metadata-block-1 (file offset)", "metadata-block-1 (duplicate copy)"},
        )

    def test_no_hypothesis_kind_is_used(self) -> None:
        """Every exported edge is backed by a parsed field."""
        kinds = {xref.kind for xref in self.analysis.xrefs}
        self.assertEqual(kinds, {"structural", "metadata"})
        by_kind = self.analysis.xref_product()["by_kind"]
        self.assertEqual(by_kind["inconsistent"], 0)

    def test_every_structural_row_matches_its_region(self) -> None:
        """A descriptor field must agree with the region it declares."""
        inconsistent = [
            xref for xref in self.analysis.xrefs if xref.kind == "inconsistent"
        ]
        self.assertEqual(inconsistent, [])
        structural = [x for x in self.analysis.xrefs if x.kind == "structural"]
        for xref in structural:
            self.assertNotIn("UNEXPECTED", xref.target, xref.source + " " + xref.field)

    def test_descriptor_field_xrefs_cover_every_payload(self) -> None:
        """Each of the 7 load units is named by exactly one declared offset field.

        Three units sit in a record *header* (`+0x10`), four in sub-entries
        (`+0x0C`); the header offsets and the slot offsets together must name
        every payload exactly once.
        """
        header_rows = [
            xref for xref in self.analysis.xrefs
            if xref.kind == "structural" and xref.field == "+0x10 payload offset"
            and "slot" not in xref.source
        ]
        slot_rows = [
            xref for xref in self.analysis.xrefs
            if xref.kind == "structural" and xref.field == "+0x0C payload offset"
        ]
        self.assertEqual(len(header_rows), 3)
        self.assertEqual(len(slot_rows), 4)
        named = set()
        for xref in header_rows + slot_rows:
            for region in BM.PAYLOAD_ORDER:
                if xref.target.startswith(region + " ("):
                    named.add(region)
        self.assertEqual(named, set(BM.PAYLOAD_ORDER))

    def test_xref_export_is_self_contained(self) -> None:
        product = self.analysis.xref_product()
        self.assertEqual(product["phase"], "06")
        self.assertEqual(product["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(product["cross_references"]), len(self.analysis.xrefs))


class CensusTests(_ArtifactBacked):
    def test_no_standalone_keyword_anywhere(self) -> None:
        hits = [
            (label, hit)
            for label, rows in self.analysis.strings["keyword_hits"].items()
            for hit in rows
            if hit["standalone"]
        ]
        self.assertEqual(hits, [])

    def test_update_path_is_declared_from_plaintext(self) -> None:
        path = self.analysis.update_path
        self.assertTrue(path["declared"])
        joined = " ".join(step["what"] for step in path["stages"])
        for token in ("metadata", "rom_net_upgrade.bin", "!BCV", "descriptor"):
            self.assertIn(token, joined)

    def test_update_path_records_the_unresolved_client(self) -> None:
        unresolved = " ".join(self.analysis.update_path["unresolved"])
        self.assertIn("encoded regions", unresolved)
        self.assertIn("demo_1500", unresolved)

    def test_recovery_path_is_absent_and_itemized(self) -> None:
        path = self.analysis.recovery_path
        self.assertFalse(path["declared"])
        self.assertEqual(path["found"], [])
        self.assertGreaterEqual(len(path["absent"]), 3)
        joined = " ".join(path["absent"])
        for token in ("recovery", "A/B", "boot-count"):
            self.assertIn(token, joined)

    def test_string_census_counts_are_derived(self) -> None:
        self.assertGreater(
            self.analysis.strings["printable_runs_outside_records"], 0
        )
        self.assertLessEqual(self.analysis.strings["longest_run"], 64)


class ChecksTests(_ArtifactBacked):
    def test_all_phase06_checks_pass(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["checks"])
        failures = [check for check in checks if not check["passed"]]
        self.assertEqual(failures, [])

    def test_summary_matches_the_checks(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["checks_passed"], summary["checks_total"])
        self.assertEqual(summary["decoded_regions"], 0)

    def test_missing_verdict_fails_loudly(self) -> None:
        verdicts = dict(self.analysis.phase04)
        verdicts.pop("payload-1")
        with self.assertRaises(ValueError):
            BM.BootMapAnalysis(
                data=_data(),
                path="bin/TroyHDPlatinum_v1_3_0.bin",
                sha256=EXPECTED["sha256"],
                phase04=verdicts,
            ).analyze()


# --------------------------------------------------------------------------- #
# Committed products
# --------------------------------------------------------------------------- #


class ProductTests(_ArtifactBacked):
    def test_flow_report_is_byte_identical(self) -> None:
        from thdpl.bootmap import render_flow_markdown

        committed = (REPORTS / "boot-flow.md").read_text(encoding="utf-8")
        self.assertEqual(committed, render_flow_markdown(self.analysis))

    def test_module_map_is_byte_identical(self) -> None:
        from thdpl.bootmap import render_module_map_markdown

        committed = (REPORTS / "module-map.md").read_text(encoding="utf-8")
        self.assertEqual(committed, render_module_map_markdown(self.analysis))

    def test_module_map_json_matches(self) -> None:
        committed = json.loads((REPORTS / "module-map.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        for key in ("artifact", "summary", "mode", "stages", "regions",
                    "entry_points", "modules", "cross_references", "memory_map",
                    "update_path", "recovery_path", "padding", "strings", "checks"):
            self.assertEqual(committed[key], fresh[key], key)

    def test_memory_map_product_matches(self) -> None:
        committed = json.loads(
            (ANALYSIS / "boot-memory-map.json").read_text(encoding="utf-8")
        )
        self.assertEqual(committed, self.analysis.memory_map_product())

    def test_xrefs_product_matches(self) -> None:
        committed = json.loads(
            (ANALYSIS / "boot-xrefs.json").read_text(encoding="utf-8")
        )
        self.assertEqual(committed, self.analysis.xref_product())

    def test_reports_carry_the_artifact_digest(self) -> None:
        for name in ("boot-flow.md", "module-map.md"):
            text = (REPORTS / name).read_text(encoding="utf-8")
            self.assertIn(EXPECTED["sha256"], text, name)

    def test_reports_have_no_machine_specific_paths(self) -> None:
        for name in ("boot-flow.md", "module-map.md"):
            text = (REPORTS / name).read_text(encoding="utf-8")
            self.assertNotIn("/home/", text, name)
            self.assertNotIn("/Users/", text, name)
            self.assertNotIn("C:\\", text, name)

    def test_flow_report_states_the_limits(self) -> None:
        text = (REPORTS / "boot-flow.md").read_text(encoding="utf-8")
        for token in ("unresolved", "structural", "recovery", "rom_net_upgrade.bin",
                      "reset vector", "0xBFC00000"):
            self.assertIn(token, text, token)

    def test_module_map_tiers_are_stated(self) -> None:
        text = (REPORTS / "module-map.md").read_text(encoding="utf-8")
        for token in ("not evidenced", "declared", "structural", "tuner/demod"):
            self.assertIn(token, text, token)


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
        self.assertEqual(payload["total"], EXPECTED["deep_checks"])
        self.assertTrue(all(check["passed"] for check in payload["checks"]))

    def test_stages_lists_seven_load_units(self) -> None:
        completed = self._run("stages", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = json.loads(completed.stdout)
        self.assertEqual(len(rows), EXPECTED["stages"])
        self.assertEqual(
            sum(1 for row in rows if row["load_address"]), EXPECTED["payload_stages"]
        )

    def test_entries_reports_the_negative(self) -> None:
        completed = self._run("entries", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = json.loads(completed.stdout)
        self.assertEqual(len(rows), EXPECTED["entry_points"])
        self.assertEqual(
            sum(1 for row in rows if row["status"] == BM.STATUS_RESOLVED),
            EXPECTED["entry_points_resolved"],
        )

    def test_modules_are_tiered(self) -> None:
        completed = self._run("modules", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = json.loads(completed.stdout)
        self.assertEqual(len(rows), EXPECTED["modules_evidenced"] + EXPECTED["modules_not_evidenced"])
        self.assertTrue(all(row["evidence"] for row in rows))

    def test_xrefs_export(self) -> None:
        completed = self._run("xrefs", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertGreater(len(payload["cross_references"]), 0)

    def test_memory_map(self) -> None:
        completed = self._run("memory", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["dram"]["window_count"], EXPECTED["dram_windows"])

    def test_summary(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["stages"], EXPECTED["stages"])
        self.assertEqual(payload["modules_evidenced"], EXPECTED["modules_evidenced"])
        self.assertFalse(payload["recovery_declared"])

    def test_scan_writes_products(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            for name in ("boot-flow.md", "module-map.md", "module-map.json"):
                self.assertTrue((Path(tmp) / name).is_file(), name)
            payload = json.loads((Path(tmp) / "module-map.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["phase"], "06")

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run(
            "verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


# --------------------------------------------------------------------------- #
# Deep layer: PHASE 04 re-derivation
# --------------------------------------------------------------------------- #


class DeepVerificationTests(unittest.TestCase):
    """`verify` must re-run PHASE 04, not just trust the committed verdicts."""

    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")

    def test_committed_verdicts_match_a_fresh_phase04_run(self) -> None:
        """The verdicts `scan` consumes are the ones PHASE 04 derives now.

        This re-runs PHASE 04 in full (about a minute) once per suite; the key
        hunt is stubbed because PHASE 04 runs it as corroboration only and it
        cannot influence a region verdict.
        """
        import unittest.mock as mock

        from thdpl import decode as D
        from thdpl.disassembly import verdicts_from_analysis

        committed = BM.load_phase04_verdicts()
        stub = {
            "candidates": 6829, "by_source": {}, "oracles": [], "ciphers": [],
            "verify_blocks": [], "hit_count": 0, "hits": [],
            "unconfirmed_oracle_passes": [],
        }
        with mock.patch.object(D, "run_key_hunt", return_value=stub):
            analysis = D.DecodeAnalysis(
                data=_data(),
                path="bin/TroyHDPlatinum_v1_3_0.bin",
                sha256=EXPECTED["sha256"],
            ).analyze()
        fresh = verdicts_from_analysis(analysis)
        self.assertEqual(sorted(committed), sorted(fresh))
        for name in committed:
            self.assertEqual(committed[name].verdict, fresh[name].verdict, name)

    def test_bootmap_accepts_in_memory_verdicts(self) -> None:
        from thdpl.disassembly import load_phase04_verdicts

        verdicts = dict(load_phase04_verdicts())
        analysis = BM.BootMapAnalysis(
            data=_data(),
            path="bin/TroyHDPlatinum_v1_3_0.bin",
            sha256=EXPECTED["sha256"],
            phase04=verdicts,
        ).analyze()
        self.assertEqual(analysis.summary()["regions"], EXPECTED["regions"])


if __name__ == "__main__":
    unittest.main()
