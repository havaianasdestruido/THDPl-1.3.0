"""PHASE 05 tests: decoder self-test, classifier controls, per-region verdicts.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01-04 layering:

* **pure unit tests** over the PHASE 05 helpers -- the MIPS32 decoder against
  published encodings and hand-built vectors, branch/jump target resolution,
  undefined-encoding handling, the structural profile over synthetic modules
  versus noise, the chance-level arithmetic, the pointer-run census and the
  anchor census;
* **artifact tests** that re-derive every PHASE 05 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the 16 region verdicts, zero
  ``jr $31``, prologue density at chance, non-resolving ``jal`` targets, the
  whole-image sweep, the pointer/anchor/vector negatives, and the project's
  zero-executable-block state -- so a re-baselined image cannot silently
  change the conclusions;
* **integration tests** that the committed ``reports/``, ``analysis/`` and
  ``disassembly/`` products regenerate byte-for-byte from the tool.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import mips  # noqa: E402
from thdpl import execmap as E  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
TOOL = REPO_ROOT / "tools" / "disassemble"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"
DISASSEMBLY = REPO_ROOT / "disassembly"

#: Canonical facts PHASE 05 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "segments": 16,
    "classes": {
        "code": 0,
        "no-code-evidence": 12,
        "structure-plaintext": 4,
    },
    "jr_ra_total": 0,
    "prologue_triples": 0,
    "lui_pairs_total": 53,
    "jal_total": 51000,
    "jal_in_region_total": 1900,
    "sweep_windows": 3216,
    "sweep_code_windows": 0,
    "pointer_runs": 0,
    "anchor_hits": 19,
    "anchor_hits_outside_structures": 0,
    "vectors_covered": 0,
    "blocks": 16,
    "executable_blocks": 0,
    "selftest_checks": 50,
    "checks": 19,
    "language_id": "MIPS:LE:32:default",
    "listings": 17,
}

_ANALYSIS: E.ExecutableAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> E.ExecutableAnalysis:
    """One shared analysis instance (a full scan takes ~10 s plus the sweep)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = E.ExecutableAnalysis(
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
# Pure helpers: the decoder
# --------------------------------------------------------------------------- #


class DecoderSelfTestTests(unittest.TestCase):
    """The decoder must be pinned before any listing is admissible."""

    def test_full_selftest_passes(self) -> None:
        results = mips.selftest()
        failures = {name: value for name, value in results.items() if value != "ok"}
        self.assertEqual(failures, {})
        self.assertTrue(mips.selftest_passed(results))

    def test_published_addiu_prologue_encoding(self) -> None:
        ins = mips.decode_word(0x27BDFFE0, 0x80010000)
        self.assertEqual(ins.mnemonic, "addiu")
        self.assertEqual(ins.rs, mips.REG_SP)
        self.assertEqual(ins.rt, mips.REG_SP)
        # -32 as the encoded immediate: the raw listing shows it signed.
        self.assertIn("-32", ins.operands)

    def test_published_jr_ra_is_zero_three_e_zero_0_8(self) -> None:
        self.assertEqual(mips.JR_RA_WORD, 0x03E00008)
        ins = mips.decode_word(mips.JR_RA_WORD, 0x80010000)
        self.assertEqual(ins.mnemonic, "jr")
        self.assertEqual(ins.kind, mips.KIND_JUMP_REG)
        self.assertTrue(ins.has_delay_slot)

    def test_jump_target_uses_the_region_high_bits(self) -> None:
        word = mips.enc_jal(0x80012340)
        ins = mips.decode_word(word, 0x8FF00000)
        self.assertEqual(ins.target, 0x80012340)

    def test_negative_branch_displacement(self) -> None:
        word = mips.enc_bne(2, 0, -1)
        ins = mips.decode_word(word, 0x80001000)
        # target = PC + 4 + (offset << 2) = 0x80001000 + 4 - 4 = 0x80001000
        self.assertEqual(ins.target, 0x80001000)

    def test_undefined_encodings_are_not_named(self) -> None:
        for word in (0x1A << 26, 0x34 << 26, 0x00000005, 0x7C00001F):
            ins = mips.decode_word(word, 0)
            self.assertFalse(ins.valid, f"0x{word:08X} should be undefined")
            self.assertEqual(ins.mnemonic, ".word")

    def test_defined_encodings_are_not_rejected(self) -> None:
        for word in (0xFC000000, 0x00000007, 0x7C000000, 0x7C00003B):
            self.assertTrue(mips.decode_word(word, 0).valid, f"0x{word:08X}")

    def test_random_decodability_is_high(self) -> None:
        """Documents the null rate the classifier must not rely on."""
        result = mips.random_decodability(rounds=2, words=1024)
        self.assertGreater(result["fraction"], 0.5)
        self.assertEqual(result["words"], 2048)


class DisassembleTests(unittest.TestCase):
    def test_delay_slot_is_annotated(self) -> None:
        raw = struct.pack("<2I", mips.enc_jal(0x80000010), mips.enc_nop())
        lines = mips.disassemble(raw, 0x80000000)
        self.assertIn("; delay slot", lines[1])

    def test_max_lines_zero_means_no_cap(self) -> None:
        raw = b"\x00" * 80
        self.assertEqual(len(mips.disassemble(raw, 0, max_lines=0)), 20)

    def test_listing_keeps_addresses(self) -> None:
        lines = mips.disassemble(b"\x00" * 8, 0x80010000)
        self.assertTrue(lines[0].startswith("  80010000  00000000"))


# --------------------------------------------------------------------------- #
# Pure helpers: the structural profile and its chance levels
# --------------------------------------------------------------------------- #


class ProfileTests(unittest.TestCase):
    def test_synthetic_module_fires_all_signals(self) -> None:
        raw, base = mips.synthetic_module()
        profile = mips.structural_profile(raw, base, "synthetic", [(base, base + len(raw))])
        signals = profile.signals()
        self.assertEqual(sum(1 for value in signals.values() if value), 5, signals)
        self.assertGreater(profile.prologues, 0)
        self.assertGreater(profile.epilogues, 0)
        self.assertGreater(profile.lui_pairs, 0)

    def test_synthetic_module_classifies_as_code(self) -> None:
        raw, base = mips.synthetic_module()
        profile = mips.structural_profile(raw, base, "synthetic", [(base, base + len(raw))])
        classification, confidence, reason = mips.classify_profile(profile)
        self.assertEqual(classification, mips.CLASS_CODE)
        self.assertIn(confidence, ("probable", "confirmed"))
        self.assertIn("signals", reason)

    def test_noise_never_classifies_as_code(self) -> None:
        rng = random.Random(0xBEEF)
        for _ in range(8):
            data = bytes(rng.randrange(256) for _ in range(4096))
            profile = mips.structural_profile(data, 0x80010000, "noise", [])
            classification, _confidence, _reason = mips.classify_profile(profile)
            self.assertEqual(classification, mips.CLASS_NO_CODE)

    def test_prologue_triple_requires_the_store(self) -> None:
        prologue_only = struct.pack("<4I", mips.enc_addiu(mips.REG_SP, mips.REG_SP, -0x20),
                                    mips.enc_nop(), mips.enc_nop(), mips.enc_nop())
        full = struct.pack("<4I", mips.enc_addiu(mips.REG_SP, mips.REG_SP, -0x20),
                           mips.enc_sw(mips.REG_RA, mips.REG_SP, 0x1C),
                           mips.enc_nop(), mips.enc_nop())
        self.assertEqual(mips.structural_profile(prologue_only, 0).prologue_triples, 0)
        self.assertEqual(mips.structural_profile(full, 0).prologue_triples, 1)

    def test_small_region_is_too_small_to_rule(self) -> None:
        profile = mips.structural_profile(b"\x00" * 16, 0)
        classification, _confidence, reason = mips.classify_profile(profile)
        self.assertEqual(classification, mips.CLASS_TOO_SMALL)
        self.assertIn("words", reason)

    def test_binomial_tail_is_calibrated(self) -> None:
        # P(X >= mean) should be about 0.5 for a symmetric-ish binomial.
        tail = mips._binomial_tail(100, 1000, 0.1)
        self.assertGreater(tail, 0.4)
        self.assertLess(tail, 0.6)
        # An impossible event under p=0 must be 0.
        self.assertEqual(mips._binomial_tail(5, 1000, 0.0), 0.0)

    def test_chance_levels_are_below_real_densities(self) -> None:
        """The classifier's thresholds must sit above the noise band."""
        self.assertLess(mips._chance_prologue(), 1.0 / mips.MIN_WORDS_FOR_VERDICT)
        raw, base = mips.synthetic_module()
        profile = mips.structural_profile(raw, base, "s", [(base, base + len(raw))])
        self.assertGreater(profile.prologue_rate, mips._chance_prologue() * 100)


class ControlTests(unittest.TestCase):
    def test_controls_pass(self) -> None:
        control = mips.control_results(rounds=8)
        self.assertTrue(control["positive_control"]["passed"])
        self.assertTrue(control["negative_control"]["passed"])
        self.assertEqual(control["negative_control"]["false_positives"], 0)


# --------------------------------------------------------------------------- #
# Pure helpers: pointer and anchor censuses
# --------------------------------------------------------------------------- #


class PointerRunTests(unittest.TestCase):
    def test_planted_pointer_table_is_found(self) -> None:
        windows = [(0x80010000, 0x80020000)]
        table = b"".join(struct.pack("<I", 0x80010100 + 4 * index) for index in range(10))
        result = E.pointer_runs(table, windows, minimum=8)
        self.assertEqual(result["runs"], 1)
        self.assertEqual(result["longest_run"], 10)

    def test_noise_has_no_runs(self) -> None:
        rng = random.Random(11)
        data = bytes(rng.randrange(256) for _ in range(4096))
        self.assertEqual(E.pointer_runs(data, [(0x80010000, 0x80020000)], minimum=8)["runs"], 0)

    def test_short_table_is_below_the_minimum(self) -> None:
        windows = [(0x80010000, 0x80020000)]
        table = b"".join(struct.pack("<I", 0x80010100 + 4 * index) for index in range(5))
        self.assertEqual(E.pointer_runs(table, windows, minimum=8)["runs"], 0)


class AnchorTests(unittest.TestCase):
    def test_planted_anchor_literal_is_found(self) -> None:
        data = b"\x00" * 16 + struct.pack("<I", 0xCBA000) + b"\x00" * 16
        anchor = E.Anchor("t", 0xCBA000, "test", (0xCBA000,))
        rows = E.anchor_census(data, [anchor])
        self.assertEqual(rows[0]["hit_count"], 1)
        self.assertEqual(rows[0]["hits"][0]["first_offsets"], ["0x0000010"])


# --------------------------------------------------------------------------- #
# Artifact-backed: the per-region verdicts
# --------------------------------------------------------------------------- #


class SegmentVerdictTests(_ArtifactBacked):
    def test_sixteen_segments_profiled(self) -> None:
        self.assertEqual(len(self.analysis.segments), EXPECTED["segments"])

    def test_class_distribution(self) -> None:
        counts = {
            name: sum(1 for seg in self.analysis.segments if seg.classification == name)
            for name in EXPECTED["classes"]
        }
        self.assertEqual(counts, EXPECTED["classes"])

    def test_no_segment_is_code(self) -> None:
        for seg in self.analysis.segments:
            self.assertNotEqual(seg.classification, mips.CLASS_CODE, seg.name)

    def test_zero_jr_ra_in_the_whole_image(self) -> None:
        self.assertEqual(
            sum(seg.profile.epilogues for seg in self.analysis.segments),
            EXPECTED["jr_ra_total"],
        )
        # The strongest single statement of the phase: the byte pattern is
        # absent from the image, not merely uncounted.
        self.assertEqual(self.data.count(b"\x08\x00\xe0\x03"), 0)

    def test_no_prologue_triples(self) -> None:
        self.assertEqual(
            sum(seg.profile.prologue_triples for seg in self.analysis.segments),
            EXPECTED["prologue_triples"],
        )

    def test_prologue_density_is_at_noise(self) -> None:
        observed = sum(seg.profile.prologues for seg in self.analysis.segments)
        expected = sum(seg.profile.chance()["prologues"] for seg in self.analysis.segments)
        self.assertLess(observed, 2 * expected)

    def test_jal_targets_do_not_resolve(self) -> None:
        observed = sum(seg.profile.jal_targets_in_region for seg in self.analysis.segments)
        expected = sum(
            seg.profile.jal * (seg.profile.words * 4) / 2 ** 28
            for seg in self.analysis.segments
        )
        self.assertEqual(observed, EXPECTED["jal_in_region_total"])
        self.assertEqual(sum(seg.profile.jal for seg in self.analysis.segments),
                         EXPECTED["jal_total"])
        self.assertLess(abs(observed - expected), 0.15 * expected)

    def test_lui_pairs_are_at_chance(self) -> None:
        observed = sum(seg.profile.lui_pairs for seg in self.analysis.segments)
        expected = sum(seg.profile.chance()["lui_pairs"] for seg in self.analysis.segments)
        self.assertEqual(observed, EXPECTED["lui_pairs_total"])
        self.assertLess(abs(observed - expected), 6)

    def test_plaintext_structures_are_never_disassembled(self) -> None:
        for seg in self.analysis.segments:
            if seg.name in E.STRUCTURE_NAMES:
                self.assertEqual(seg.classification, mips.CLASS_STRUCTURE)
                self.assertEqual(seg.permissions, "r--")

    def test_every_segment_carries_isa_basis_and_load_basis(self) -> None:
        for seg in self.analysis.segments:
            self.assertTrue(seg.isa_basis)
            self.assertTrue(seg.load_basis)
            self.assertIn(seg.permissions, ("r--", "r-x"))

    def test_segment_hashes_recompute(self) -> None:
        for seg in self.analysis.segments:
            chunk = self.data[seg.offset : seg.offset + seg.length]
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), seg.sha256, seg.name)


class ImageWideNegativeTests(_ArtifactBacked):
    def test_sweep_finds_no_code_window(self) -> None:
        self.assertEqual(self.analysis.sweep["windows_profiled"], EXPECTED["sweep_windows"])
        self.assertEqual(self.analysis.sweep["code_windows"], EXPECTED["sweep_code_windows"])
        self.assertEqual(self.analysis.sweep["max_signal_count"], 0)

    def test_pointer_census_is_empty(self) -> None:
        self.assertEqual(self.analysis.pointer_runs["runs"], EXPECTED["pointer_runs"])
        self.assertEqual(self.analysis.pointer_runs["longest_run"], 0)

    def test_anchor_literals_only_inside_plaintext_structures(self) -> None:
        self.assertEqual(len(self.analysis.anchor_hits), EXPECTED["anchor_hits"])
        self.assertEqual(
            len(self.analysis.anchor_hits_outside_structures),
            EXPECTED["anchor_hits_outside_structures"],
        )

    def test_anchor_literals_confirm_the_descriptor_parse(self) -> None:
        """The literals are not noise: they sit exactly where the records are."""
        record_offsets = {
            hex(seg.offset) for seg in self.analysis.segments if seg.kind == "structure"
        }
        for hit in self.analysis.anchor_hits:
            segment = next(
                seg for seg in self.analysis.segments
                if seg.offset <= int(hit["file_offset"], 16) < seg.offset + seg.length
            )
            self.assertTrue(hit["inside_plaintext_structure"])
            self.assertIn(hex(segment.offset), record_offsets)


class ProjectTests(_ArtifactBacked):
    def test_project_declares_the_phase02_processor_model(self) -> None:
        project = self.analysis.project
        self.assertEqual(project["language_id"], EXPECTED["language_id"])
        self.assertEqual(project["endianness"], "little")
        self.assertEqual(project["instruction_width"], 4)
        self.assertEqual(project["image_base"], "0x80000000")

    def test_project_has_no_executable_block(self) -> None:
        self.assertEqual(len(self.analysis.project["blocks"]), EXPECTED["blocks"])
        self.assertEqual(
            self.analysis.project["executable_block_count"], EXPECTED["executable_blocks"]
        )
        self.assertFalse(self.analysis.project["disassembly_plan"]["auto_disassemble"])

    def test_project_blocks_carry_permissions_and_classification(self) -> None:
        for block in self.analysis.project["blocks"]:
            self.assertIn(block["permissions"], ("r--", "r-x"))
            self.assertIn("classification", block)
            self.assertEqual(block["permissions"], "r--")

    def test_segments_with_load_addresses_become_memory_blocks(self) -> None:
        memory = [b for b in self.analysis.project["blocks"] if b["address"]]
        file_only = [b for b in self.analysis.project["blocks"] if not b["address"]]
        self.assertEqual(len(memory), 7)
        self.assertEqual(len(file_only), 9)
        for block in memory:
            self.assertRegex(block["address"], r"^0x[0-9A-F]{8}$")

    def test_no_exception_vector_is_covered(self) -> None:
        self.assertEqual(
            sum(1 for row in self.analysis.vectors if row["covered"]),
            EXPECTED["vectors_covered"],
        )

    def test_address_map_covers_every_byte(self) -> None:
        total = sum(int(row["file_length"], 16) for row in self.analysis.address_map)
        self.assertEqual(total, EXPECTED["size"])

    def test_no_string_xref_can_be_resolved(self) -> None:
        self.assertEqual(self.analysis.string_xrefs["xrefs_found"], 0)

    def test_checks_pass_at_expected_count(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["checks"])
        failed = [check for check in checks if not check["passed"]]
        self.assertEqual(failed, [])

    def test_summary_counts_are_consistent(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["checks_passed"], summary["checks_total"])
        self.assertEqual(summary["checks_total"], EXPECTED["checks"])
        self.assertEqual(summary["executable_segments"], 0)
        self.assertEqual(summary["segments"], EXPECTED["segments"])
        self.assertEqual(summary["selftest_checks"], EXPECTED["selftest_checks"])


# --------------------------------------------------------------------------- #
# Integration: committed products regenerate
# --------------------------------------------------------------------------- #


class ProductTests(_ArtifactBacked):
    def test_csv_rows_match_the_segments(self) -> None:
        rows = E.executable_map_rows(self.analysis)
        self.assertEqual(len(rows), EXPECTED["segments"])
        self.assertTrue(all(set(row) == set(E.EXECUTABLE_MAP_COLUMNS) for row in rows))

    def test_committed_csv_is_reproducible(self) -> None:
        import csv
        import io

        rows = E.executable_map_rows(self.analysis)
        buffer = io.StringIO()
        writer = csv.DictWriter(
            buffer, fieldnames=list(E.EXECUTABLE_MAP_COLUMNS), lineterminator="\r\n"
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in E.EXECUTABLE_MAP_COLUMNS})
        self.assertEqual(
            buffer.getvalue().encode(), (REPORTS / "executable-map.csv").read_bytes()
        )

    def test_committed_evidence_json_is_current(self) -> None:
        committed = json.loads((REPORTS / "executable-map.json").read_text(encoding="utf-8"))
        self.assertEqual(committed["summary"], self.analysis.summary())
        self.assertEqual(committed["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(committed["processor_model"]["language_id"], EXPECTED["language_id"])

    def test_committed_project_matches_the_analysis(self) -> None:
        committed = json.loads((ANALYSIS / "firmware-project.json").read_text(encoding="utf-8"))
        self.assertEqual(committed, self.analysis.project)

    def test_listings_exist_and_are_labelled(self) -> None:
        listings = sorted(DISASSEMBLY.glob("*.lst"))
        self.assertEqual(len(listings), EXPECTED["segments"])
        for path in listings:
            text = path.read_text(encoding="utf-8")
            self.assertIn("classification:", text)
            if "classification: no-code-evidence" in text:
                self.assertIn("THIS REGION IS NOT CODE", text)

    def test_disassembly_index_lists_every_listing(self) -> None:
        index = json.loads((DISASSEMBLY / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(len(index["listings"]), EXPECTED["segments"])
        for entry in index["listings"]:
            path = DISASSEMBLY / entry["file"]
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry["sha256"])


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True,
            text=True,
            timeout=600,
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

    def test_summary_reports_counts(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["segments"], EXPECTED["segments"])
        self.assertEqual(payload["executable_segments"], 0)
        self.assertEqual(payload["sweep_code_windows"], 0)

    def test_profile_lists_every_region(self) -> None:
        completed = self._run("profile", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload), EXPECTED["segments"])
        self.assertTrue(all(row["classification"] != "code" for row in payload))

    def test_mnemonic_test_passes(self) -> None:
        completed = self._run("mnemonic-test")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("decoder checks passed", completed.stdout)

    def test_controls_pass(self) -> None:
        completed = self._run("controls")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("PASS", completed.stdout)

    def test_listing_of_a_payload_is_flagged_not_code(self) -> None:
        completed = self._run("listing", "--segment", "payload-1", "--max-lines", "4")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("NOT CODE", completed.stdout)
        self.assertIn("8FF00000", completed.stdout)

    def test_listing_unknown_segment_errors(self) -> None:
        completed = self._run("listing", "--segment", "nope")
        self.assertEqual(completed.returncode, 1)
        self.assertIn("ERROR", completed.stdout)

    def test_import_prints_the_recipe(self) -> None:
        completed = self._run("import")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(EXPECTED["language_id"], completed.stdout)
        self.assertIn("BinaryLoader", completed.stdout)

    def test_scan_writes_every_product(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            listings_dir = Path(tmp) / "disassembly"
            completed = self._run(
                "scan", "--out-dir", tmp, "--disassembly-dir", str(listings_dir), "--no-log"
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in (
                "executable-map.json",
                "executable-map.md",
                "executable-map.csv",
                "address-map.csv",
            ):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0, name)
            self.assertEqual(len(list(listings_dir.glob("*.lst"))), EXPECTED["segments"])
            self.assertTrue((listings_dir / "index.json").is_file())

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
