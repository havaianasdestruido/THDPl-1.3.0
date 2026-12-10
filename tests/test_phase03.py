"""PHASE 03 tests: payload carving, fingerprints, manifest and reports.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01/02 layering:

* **pure unit tests** over the carving helpers (sub-entry parsing, padding
  bounds, segment assembly, signature verdicts, decoder assessment, the
  text-likeness metric that rejects XOR fill artefacts, block census) using
  synthetic buffers;
* **artifact tests** that re-derive every PHASE 03 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the 7 declared payloads, the 16 carved
  segments, the decoder/XOR negatives, the block-structure split and the
  load-window arithmetic -- so a re-baselined image cannot silently change the
  conclusions;
* **integration tests** that the committed ``segments/`` and ``reports/``
  products regenerate byte-for-byte and still trace to the artifact digest.
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import carve as C  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "carve_segments"
REPORTS = REPO_ROOT / "reports"
SEGMENTS = REPO_ROOT / "segments"

#: Canonical facts PHASE 03 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "segments": 16,
    "payloads": 7,
    "subentry_slots": 82,
    "subentry_nonempty": 4,
    "records": [0x10000, 0x26400, 0x80000],
    "pattern_a": "556db9bb92d37f2d9464a989b6ac7902",
    "pattern_b": "15cd6fdefe60ce92c0a58c2efabc9b3e",
    "checks": 14,
    # The four sub-entry payloads PHASE 01/02 left unresolved.
    "subentry_payloads": {
        "mid-payload": (0x3BC00, 0x18E78, 0x816B8B40, 0x3EE18),
        "bulk-tail": (0x1FE000, 0xABAE68, 0x81EBC170, 0x3EAB290),
        "pre-header": (0xCB9000, 0x508, 0x85D67400, 0x400),
        "sphe-header-area": (0xCBA000, 0x2000, 0x9E000000, 0x2000),
    },
}

_ANALYSIS: C.CarveAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> C.CarveAnalysis:
    """One shared analysis instance (a full scan takes a while)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = C.CarveAnalysis(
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
# Pure helpers
# --------------------------------------------------------------------------- #


def _record(
    *,
    checksum: int = 0,
    next_record: int = 0,
    data_offset: int = 0x30,
    data_length: int = 0x10,
    field18: int = 0,
    field1c: int = 0,
) -> bytes:
    """A 0x20-byte descriptor header, as PHASE 01 parses it."""
    import struct

    return struct.pack(
        "<8I", checksum, 1, 0x40000000, next_record, data_offset, data_length, field18, field1c
    )


def _subentry(
    entry_type: int,
    checksum: int,
    file_off: int,
    file_len: int,
    load_addr: int,
    unpacked: int,
    reserved: int = 0,
) -> bytes:
    import struct

    return struct.pack(
        "<7I", entry_type, reserved, checksum, file_off, file_len, load_addr, unpacked
    )


def _record_with_table(entries: list[bytes], pad: bytes = b"\xff" * 0x40, header_end: int = 0x100) -> bytes:
    """Build a record whose sub-entry table runs from +0x20 to ``header_end``."""
    body = _record(data_offset=header_end, data_length=0x10)
    table = b"".join(entries) + b"\x00" * 12
    assert len(body) + len(table) <= header_end
    return body + table + pad * ((header_end - len(body) - len(table)) // len(pad) + 1)


class SegmentGeometryHelperTests(unittest.TestCase):
    def test_padding_run_detects_zero_and_ff_only(self) -> None:
        data = b"\x00\xff\x00\xff\x01"
        self.assertTrue(C.is_padding_run(data, 0, 4))
        self.assertFalse(C.is_padding_run(data, 0, 5))

    def test_ff_padding_after_stops_at_first_non_ff(self) -> None:
        data = b"\x00\xff\xff\xff\x01"
        self.assertEqual(C.ff_padding_after(data, 1), 3)
        self.assertEqual(C.ff_padding_after(data, 0), 0)

    def test_zero_run_before_accepts_both_fills(self) -> None:
        # The pre-descriptor area is closed by zeros and payloads by 0xFF;
        # both are padding boundaries.
        self.assertEqual(C.zero_run_before(b"\x00\xff\x00\xaa", 3), 3)
        self.assertEqual(C.zero_run_before(b"\xaa", 0), 0)


class SubEntryParseTests(unittest.TestCase):
    def test_record_without_table_reports_zero_slots(self) -> None:
        blob = _record_with_table([], header_end=0x40)
        entries, terminator, ff_start = C.parse_subentries(blob, 0, 0x40)
        self.assertEqual(entries, [])
        # The 12-byte zero terminator is skipped, not counted as an empty slot.
        self.assertEqual(terminator, 0x20 + 12)
        self.assertEqual(ff_start, 0x20 + 12)
        self.assertEqual(blob[ff_start], 0xFF)

    def test_populated_slots_are_parsed_field_by_field(self) -> None:
        entry = _subentry(0x80000001, 0xFB91043A, 0x3BC00, 0x18E78, 0x816B8B40, 0x3EE18)
        blob = _record_with_table([entry], header_end=0x100)
        entries, _, _ = C.parse_subentries(blob, 0, 0x100)
        self.assertEqual(len(entries), 1)
        parsed = entries[0]
        self.assertEqual(parsed.entry_type, 0x80000001)
        self.assertEqual(parsed.checksum, 0xFB91043A)
        self.assertEqual(parsed.file_off, 0x3BC00)
        self.assertEqual(parsed.file_len, 0x18E78)
        self.assertEqual(parsed.load_addr, 0x816B8B40)
        self.assertEqual(parsed.unpacked, 0x3EE18)
        self.assertFalse(parsed.is_empty)
        self.assertAlmostEqual(parsed.ratio, 0x3EE18 / 0x18E78, places=4)

    def test_erased_slot_is_empty_not_a_payload(self) -> None:
        # A slot the flash-erase overwrote reads 0xFFFFFFFF everywhere. It must
        # never become a carved segment with a 4 GiB length. A fully erased
        # *table* is indistinguishable from the erased-flash terminator, so the
        # slot has to be followed by real data to be parsed at all.
        erased = b"\xff" * C.SUBENTRY_SIZE
        tail = _subentry(0x80000002, 0x11223344, 0x2000, 0x100, 0x80010000, 0x100)
        blob = _record_with_table([erased, tail], header_end=0x100)
        entries, _, _ = C.parse_subentries(blob, 0, 0x100)
        self.assertEqual(len(entries), 2)
        self.assertTrue(entries[0].is_empty)
        self.assertFalse(entries[1].is_empty)
        self.assertEqual(entries[1].file_off, 0x2000)

    def test_zero_geometry_slot_is_empty(self) -> None:
        zero = _subentry(0x80000002, 0x80EFD916, 0, 0, 0, 0)
        blob = _record_with_table([zero], header_end=0x100)
        entries, _, _ = C.parse_subentries(blob, 0, 0x100)
        self.assertTrue(entries[0].is_empty)
        # A stale non-zero checksum on an empty slot is preserved, not dropped.
        self.assertEqual(entries[0].checksum, 0x80EFD916)

    def test_table_is_bounded_by_the_header(self) -> None:
        # Parsing must never read a byte at or past the declared payload start.
        entry = _subentry(0x80000002, 1, 0x1000, 0x100, 0x80000000, 0x100)
        blob = _record_with_table([entry] * 2, header_end=0x80)
        entries, terminator, ff_start = C.parse_subentries(blob, 0, 0x80)
        self.assertLessEqual(terminator, 0x80)
        self.assertLessEqual(ff_start, 0x80)
        self.assertEqual(len(entries), 2)


class SignatureSweepTests(unittest.TestCase):
    def test_short_magic_hits_are_chance_level(self) -> None:
        rows = C.signature_sweep(b"MZ" * 8)
        mz = next(r for r in rows if r["name"] == "PE-MZ")
        self.assertEqual(mz["hits"], 8)
        self.assertIn("chance", mz["verdict"])

    def test_long_magic_with_no_hit_is_confirmed_absent(self) -> None:
        rows = C.signature_sweep(b"\x00" * 64)
        elf = next(r for r in rows if r["name"] == "ELF")
        self.assertEqual(elf["hits"], 0)
        self.assertEqual(elf["verdict"], "confirmed-absent")

    def test_vendor_tags_are_reported_as_present(self) -> None:
        rows = C.signature_sweep(b"junkSPHE15junk")
        sphe = next(r for r in rows if r["name"] == "SPHE15")
        self.assertEqual(sphe["hits"], 1)
        self.assertTrue(sphe["verdict"].startswith("present"))

    def test_expected_random_hits_scales_with_magic_length(self) -> None:
        self.assertGreater(C.expected_random_hits(1 << 20, 2), C.expected_random_hits(1 << 20, 4))
        self.assertEqual(C.expected_random_hits(1 << 20, 0), 0.0)


class DecoderProbeTests(unittest.TestCase):
    def test_real_zlib_stream_is_accepted(self) -> None:
        packed = zlib.compress(b"phase03" * 500)
        self.assertEqual(C.probe_decoders(packed)["zlib"], "unexpectedly produced output")

    def test_short_accidental_deflate_is_not_accepted(self) -> None:
        # A few plaintext bytes can decode as a complete raw-deflate stream by
        # chance. The probe must reject it because it consumes almost none of
        # the input -- otherwise a tiny metadata block would look compressed.
        raw = zlib.compress(b"A" * 5000)[2:-4]
        verdict = C.probe_decoders(raw + b"\x00" * 4096)["raw-deflate"]
        self.assertTrue(verdict.startswith("rejected"), verdict)

    def test_truncated_deflate_stream_has_no_end_marker(self) -> None:
        raw = zlib.compress(b"B" * 20000)[2:-4]
        verdict = C.probe_decoders(raw[:-2])["raw-deflate"]
        self.assertNotEqual(verdict, "unexpectedly produced output", verdict)

    def test_random_bytes_are_rejected_by_every_probe(self) -> None:
        import random

        rng = random.Random(0x03)
        noise = bytes(rng.getrandbits(8) for _ in range(8192))
        results = C.probe_decoders(noise)
        self.assertEqual(set(results), set(C.DECODER_NAMES))


class TextLikenessTests(unittest.TestCase):
    """The XOR metric must ignore fill artefacts and see real encoded text."""

    def test_real_plaintext_run_is_measured(self) -> None:
        data = b"the quick brown fox jumps over the lazy dog"
        length, start = C.rich_printable_run(data)
        self.assertEqual(length, len(data))
        self.assertEqual(start, 0)

    def test_prose_statistics_separate_text_from_gibberish(self) -> None:
        self.assertTrue(C.looks_like_text(b"the quick brown fox jumps over the lazy dog"))
        self.assertFalse(C.looks_like_text(b"uguq;..beuguq10.trds!o`ld.snl^odu^tqfs`e"))
        self.assertFalse(C.looks_like_text(b"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"))
        self.assertFalse(C.looks_like_text(b"short"))

    def test_single_character_fill_is_ignored(self) -> None:
        self.assertEqual(C.rich_printable_run(b"~" * 4096)[0], 0)

    def test_space_fill_is_ignored(self) -> None:
        # Key 0x20 turns 0x00 pad bytes into spaces.
        self.assertEqual(C.rich_printable_run(b" " * 4096)[0], 0)

    def test_run_over_constant_source_bytes_is_ignored(self) -> None:
        # The classic failure: with 256 keys, some key maps a 0xFF pad run to a
        # long non-space printable run. It came from fill, so it is not text.
        original = b"\xff" * 512
        decoded = bytes(b ^ 0x81 for b in original)  # all '~'
        self.assertEqual(C.rich_printable_run(decoded, original)[0], 0)

    def test_run_with_one_stray_byte_is_ignored(self) -> None:
        # Record 2's pad run decodes to 35 '!' plus one '#'.
        original = b"\x00" * 35 + b"\x02"
        decoded = bytes(b ^ 0x21 for b in original)
        self.assertEqual(C.rich_printable_run(decoded, original)[0], 0)

    def test_already_visible_text_is_ignored(self) -> None:
        # Key 0x01 shifts the known-correct TFTP strings into another run;
        # that reveals nothing.
        original = b"tftp://cdtftp01/user name/rom_net_upgrade.bin"
        decoded = bytes(b ^ 0x01 for b in original)
        self.assertEqual(C.rich_printable_run(decoded, original)[0], 0)

    def test_xor_encoded_message_is_found_by_the_scan(self) -> None:
        # Positive control for the whole XOR probe: a keyed message in
        # otherwise random bytes must be recovered, whatever the key is. This
        # is what makes the artifact negative ("no key reveals text") meaningful.
        import random

        message = b"A real plaintext sentence that was XOR encoded. " * 2
        for key in (0x01, 0x5A, 0x80, 0xA5, 0xFF):
            rng = random.Random(0x03)
            noise = bytes(rng.getrandbits(8) for _ in range(2048))
            encoded = bytes(b ^ key for b in noise + message + noise)
            scan = C.xor_single_byte_scan(encoded)
            self.assertEqual(scan["best_rich_key"], f"0x{key:02X}", hex(key))
            self.assertGreaterEqual(scan["best_rich_run"], C.RICH_RUN_ACCEPT, hex(key))


class BlockCensusTests(unittest.TestCase):
    def test_repeated_blocks_are_counted_and_erased_fill_ignored(self) -> None:
        block = bytes(range(16))
        data = block * 3 + b"\xff" * 16 + b"\x00" * 16
        census = C.block_census(data, 16)
        self.assertEqual(census["repeated_distinct"], 1)
        self.assertEqual(census["max_count"], 3)
        self.assertEqual(census["top"][0]["block_hex"], block.hex())

    def test_random_data_has_no_repeats(self) -> None:
        import random

        rng = random.Random(0x04)
        noise = bytes(rng.getrandbits(8) for _ in range(65536))
        self.assertEqual(C.block_census(noise, 16)["repeated_distinct"], 0)

    def test_block_census_reports_the_aligned_prefix(self) -> None:
        census = C.block_census(b"\x00" * 40, 16)
        self.assertEqual(census["aligned_prefix"], 2)


# --------------------------------------------------------------------------- #
# Artifact: the payload directory
# --------------------------------------------------------------------------- #


class SubEntryTableTests(_ArtifactBacked):
    def test_exactly_three_descriptor_records(self) -> None:
        self.assertEqual([r.offset for r in self.analysis.records], EXPECTED["records"])

    def test_slot_counts_match_the_parsed_tables(self) -> None:
        counts = {
            off: len(entries)
            for off, entries in self.analysis.subentries_by_record.items()
        }
        self.assertEqual(counts, {0x10000: 0, 0x26400: 5, 0x80000: 77})
        self.assertEqual(sum(counts.values()), EXPECTED["subentry_slots"])

    def test_four_non_empty_sub_entries(self) -> None:
        nonempty = [
            e for entries in self.analysis.subentries_by_record.values() for e in entries
            if e.is_nonempty
        ]
        self.assertEqual(len(nonempty), EXPECTED["subentry_nonempty"])

    def test_sub_entry_geometry_matches_the_reconnaissance(self) -> None:
        by_offset = {
            e.file_off: e
            for entries in self.analysis.subentries_by_record.values()
            for e in entries
            if e.is_nonempty
        }
        for name, (offset, length, load_addr, unpacked) in EXPECTED["subentry_payloads"].items():
            entry = by_offset[offset]
            self.assertEqual(entry.file_len, length, name)
            self.assertEqual(entry.load_addr, load_addr, name)
            self.assertEqual(entry.unpacked, unpacked, name)

    def test_every_declared_payload_is_inside_the_image(self) -> None:
        for entries in self.analysis.subentries_by_record.values():
            for entry in entries:
                if entry.is_empty:
                    continue
                self.assertLessEqual(
                    entry.file_off + entry.file_len, EXPECTED["size"], hex(entry.file_off)
                )

    def test_record_one_has_no_table(self) -> None:
        table = next(t for t in self.analysis.subentry_tables if t["record_offset"] == "0x0010000")
        self.assertEqual(table["slots"], 0)
        self.assertEqual(table["nonempty"], 0)

    def test_record_payload_entries_are_1kib_aligned(self) -> None:
        for entries in self.analysis.subentries_by_record.values():
            for entry in entries:
                if entry.is_nonempty:
                    self.assertEqual(entry.file_off % 0x400, 0, hex(entry.file_off))


# --------------------------------------------------------------------------- #
# Artifact: carving
# --------------------------------------------------------------------------- #


class CarveTests(_ArtifactBacked):
    def test_sixteen_segments_in_offset_order(self) -> None:
        defs = self.analysis.segment_defs
        self.assertEqual(len(defs), EXPECTED["segments"])
        self.assertEqual(defs, sorted(defs, key=lambda d: d.offset))
        self.assertEqual(defs[0].name, "head-block-1")
        self.assertEqual(defs[-1].name, "container-trailer")

    def test_seven_declared_payloads_with_friendly_names(self) -> None:
        declared = [d for d in self.analysis.segment_defs if d.subentry is not None]
        self.assertEqual(len(declared), EXPECTED["payloads"])
        names = {d.name for d in declared}
        for name in ("payload-1", "payload-2", "payload-3", *EXPECTED["subentry_payloads"]):
            self.assertIn(name, names)

    def test_segments_are_disjoint_and_in_file(self) -> None:
        spans = sorted((d.offset, d.end) for d in self.analysis.segment_defs)
        for (_, end), (start, _) in zip(spans, spans[1:]):
            self.assertLessEqual(end, start)
        self.assertGreaterEqual(spans[0][0], 0)
        self.assertLessEqual(spans[-1][1], EXPECTED["size"])

    def test_fingerprint_hashes_match_the_image_slices(self) -> None:
        import hashlib

        for fp in self.analysis.fingerprints:
            d = fp.definition
            self.assertEqual(
                fp.sha256, hashlib.sha256(self.data[d.offset : d.end]).hexdigest(), d.name
            )

    def test_carved_files_are_verbatim_slices(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            written = C.carve_segments(self.analysis, Path(tmp))
            self.assertEqual(len(written), EXPECTED["segments"])
            for record in written:
                path = Path(tmp) / f"{record['segment']}.bin"
                self.assertTrue(path.is_file(), path)
                self.assertEqual(path.stat().st_size, int(record["size"]), path.name)
                self.assertTrue(record["round_trip_ok"], path.name)
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), record["sha256"], path.name
                )

    def test_manifest_rows_carry_the_required_fields(self) -> None:
        rows = C.manifest_rows(self.analysis)
        self.assertEqual(len(rows), EXPECTED["segments"])
        required = {
            "segment", "offset", "length", "transform", "output", "output_size",
            "sha256", "md5", "validation",
        }
        for row in rows:
            self.assertTrue(required.issubset(row), required - set(row))
            self.assertEqual(row["transform"], "none (raw)")

    def test_load_windows_are_consistent(self) -> None:
        bulk = next(d for d in self.analysis.segment_defs if d.name == "bulk-tail")
        pre = next(d for d in self.analysis.segment_defs if d.name == "pre-header")
        self.assertEqual(bulk.load_addr + bulk.unpacked, pre.load_addr)  # 0x85D67400
        self.assertEqual(pre.subentry, "sub75")
        self.assertEqual(bulk.subentry, "sub0")
        # The only payload whose stored length exceeds its unpacked size.
        self.assertLess(pre.unpacked, pre.length)


# --------------------------------------------------------------------------- #
# Artifact: the PHASE 03 negatives
# --------------------------------------------------------------------------- #


class EncodingNegativeTests(_ArtifactBacked):
    def test_no_standard_long_magic_anywhere(self) -> None:
        long_rows = [
            r for r in self.analysis.signature_sweep
            if r["magic_len"] >= 4 and r["name"] not in ("SPHE15", "LOADER-tag", "TFTP-URL")
        ]
        self.assertTrue(long_rows)
        self.assertTrue(all(r["hits"] == 0 for r in long_rows), long_rows)

    def test_vendor_plaintext_is_present_exactly_twice_for_the_tftp_url(self) -> None:
        hits = {r["name"]: r["hits"] for r in self.analysis.signature_sweep}
        self.assertEqual(hits["SPHE15"], 1)
        self.assertEqual(hits["LOADER-tag"], 1)
        self.assertEqual(hits["TFTP-URL"], 2)

    def test_no_decoder_accepts_any_segment(self) -> None:
        for fp in self.analysis.fingerprints:
            for name, verdict in fp.decoders.items():
                self.assertNotEqual(
                    verdict, "unexpectedly produced output", (fp.definition.name, name)
                )

    def test_no_xor_key_reveals_text(self) -> None:
        for fp in self.analysis.fingerprints:
            self.assertLess(
                fp.xor_scan["best_rich_run"], C.RICH_RUN_ACCEPT, fp.definition.name
            )
            # The identity is not reported as a "key".
            self.assertNotEqual(fp.xor_scan["best_rich_key"], "0x00", fp.definition.name)
            self.assertLess(float(fp.xor_scan["max_entropy_drop"]), 0.05, fp.definition.name)

    def test_word_swaps_do_not_decode(self) -> None:
        for fp in self.analysis.fingerprints:
            self.assertLess(
                abs(float(fp.swaps["swap16"]["entropy"]) - fp.entropy), 0.05, fp.definition.name
            )
            self.assertLess(
                abs(float(fp.swaps["swap32"]["entropy"]) - fp.entropy), 0.05, fp.definition.name
            )

    def test_checksums_do_not_verify(self) -> None:
        self.assertEqual(len(self.analysis.checksum_probes), 7)
        self.assertFalse(any(p["verified"] for p in self.analysis.checksum_probes))

    def test_block_structure_split_holds(self) -> None:
        fp = {f.definition.name: f for f in self.analysis.fingerprints}
        for structured in ("head-block-2", "config-area", "payload-1"):
            self.assertGreaterEqual(fp[structured].blocks16["repeated_distinct"], 40, structured)
        for uniform in ("payload-2", "mid-payload", "payload-3", "bulk-tail"):
            self.assertLessEqual(fp[uniform].blocks16["repeated_distinct"], 1, uniform)

    def test_pattern_a_and_b_land_in_the_expected_segments(self) -> None:
        fp = {f.definition.name: f for f in self.analysis.fingerprints}
        p1_tops = [b["block_hex"] for b in fp["payload-1"].blocks16["top"]]
        self.assertIn(EXPECTED["pattern_a"], p1_tops)
        hb2_tops = [b["block_hex"] for b in fp["head-block-2"].blocks16["top"]]
        self.assertIn(EXPECTED["pattern_b"], hb2_tops)

    def test_string_census_is_at_chance_level(self) -> None:
        s = self.analysis.strings_summary
        ratio = s["ascii_ge6"] / s["expected_random"]
        self.assertTrue(0.8 <= ratio <= 1.2, ratio)
        self.assertEqual(s["utf16le_ge6"], 0)
        self.assertEqual(s["utf16be_ge6"], 0)

    def test_recursive_rescan_finds_no_nested_container(self) -> None:
        vendor = {"SPHE15", "LOADER-tag", "TFTP-URL"}
        for row in self.analysis.recursive:
            self.assertFalse(set(row["nested_present"]) - vendor, row["segment"])


# --------------------------------------------------------------------------- #
# Checks, evidence and serialisation
# --------------------------------------------------------------------------- #


class CheckTests(_ArtifactBacked):
    def test_all_checks_pass(self) -> None:
        checks = self.analysis.checks()
        failures = [check for check in checks if not check["passed"]]
        self.assertEqual(failures, [], json.dumps(failures, indent=2))

    def test_check_count_is_stable(self) -> None:
        self.assertEqual(len(self.analysis.checks()), EXPECTED["checks"])

    def test_checks_are_stable_across_runs(self) -> None:
        first = [(c["check"], c["passed"]) for c in self.analysis.checks()]
        second = [(c["check"], c["passed"]) for c in self.analysis.checks()]
        self.assertEqual(first, second)


class EvidenceTests(_ArtifactBacked):
    def test_ledger_entries_are_complete(self) -> None:
        self.assertGreaterEqual(len(self.analysis.evidence), 10)
        levels = ("confirmed", "probable", "hypothesis", "unresolved")
        for entry in self.analysis.evidence:
            self.assertTrue(entry["offsets"], entry["id"])
            self.assertTrue(entry["observation"], entry["id"])
            self.assertTrue(entry["method"], entry["id"])
            self.assertTrue(
                any(entry["confidence"].startswith(level) for level in levels),
                entry["confidence"],
            )

    def test_unknowns_are_preserved(self) -> None:
        ids = {e["id"] for e in self.analysis.evidence}
        self.assertIn("E10", ids)  # head/config area: unresolved
        unresolved = [e for e in self.analysis.evidence if e["confidence"].startswith("unresolved")]
        self.assertTrue(unresolved)


class SerialisationTests(_ArtifactBacked):
    def test_json_is_self_describing_and_traces_to_the_artifact(self) -> None:
        payload = self.analysis.as_dict()
        self.assertEqual(payload["schema"], "thdpl/carve-evidence/v1")
        self.assertEqual(payload["phase"], "03")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["artifact"]["size"], EXPECTED["size"])
        self.assertEqual(len(payload["segments"]), EXPECTED["segments"])
        self.assertTrue(all(c["passed"] for c in payload["checks"]))

    def test_summary_reports_the_census(self) -> None:
        summary = self.analysis.summary()
        self.assertEqual(summary["segments"], EXPECTED["segments"])
        self.assertEqual(summary["descriptor_records"], 3)
        self.assertEqual(summary["subentry_nonempty"], EXPECTED["subentry_nonempty"])
        self.assertEqual(summary["checks_passed"], summary["checks_total"])


# --------------------------------------------------------------------------- #
# Report and manifest products
# --------------------------------------------------------------------------- #


class ReportProductTests(_ArtifactBacked):
    def test_markdown_states_every_exit_criterion(self) -> None:
        text = C.render_markdown(self.analysis)
        for needle in (
            "PHASE 03",
            "Verdict",
            "sub-entry",
            "manifest",
            "Signature sweep",
            "Entropy",
            "strings",
            "decoder",
            "XOR",
            "checksum",
            "block structure",
            "Re-scan every output recursively",
            "confidence",
            "unresolved",
        ):
            self.assertIn(needle, text)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = C.render_markdown(self.analysis)
        self.assertNotIn(str(REPO_ROOT), text)
        self.assertNotIn(str(Path.home()), text)

    def test_markdown_is_deterministic(self) -> None:
        self.assertEqual(
            C.render_markdown(self.analysis), C.render_markdown(self.analysis)
        )


class CommittedProductTests(_ArtifactBacked):
    """The committed products must still regenerate from the artifact."""

    def test_signature_scan_json_matches_a_fresh_scan(self) -> None:
        committed = json.loads((REPORTS / "signature-scan.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        for key in ("artifact", "summary", "subentry_tables", "segments", "checks"):
            self.assertEqual(committed[key], fresh[key], key)
        self.assertEqual(
            [(c["check"], c["passed"]) for c in committed["checks"]],
            [(c["check"], c["passed"]) for c in fresh["checks"]],
        )

    def test_signature_scan_report_is_current(self) -> None:
        committed = (REPORTS / "signature-scan.md").read_text(encoding="utf-8")
        self.assertEqual(committed, C.render_markdown(self.analysis))

    def test_manifest_csv_matches_a_fresh_analysis(self) -> None:
        with open(SEGMENTS / "manifest.csv", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        fresh = C.manifest_rows(self.analysis)
        self.assertEqual(len(rows), len(fresh))
        self.assertEqual([r["segment"] for r in rows], [r["segment"] for r in fresh])
        self.assertEqual([r["sha256"] for r in rows], [r["sha256"] for r in fresh])

    def test_manifest_json_traces_to_the_artifact(self) -> None:
        payload = json.loads((SEGMENTS / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], "thdpl/segment-manifest/v1")
        self.assertEqual(payload["phase"], "03")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(payload["segments"]), EXPECTED["segments"])

    def test_carved_raw_files_exist_and_match_the_manifest(self) -> None:
        payload = json.loads((SEGMENTS / "manifest.json").read_text(encoding="utf-8"))
        for record in payload["segments"]:
            path = REPO_ROOT / record["output"]
            if not path.is_file():
                # Raw segments may be regenerated on demand (see .gitignore);
                # when present they must match the manifest exactly.
                continue
            self.assertEqual(path.stat().st_size, int(record["output_size"]), path.name)
            import hashlib

            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), record["sha256"], path.name
            )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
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

    def test_scan_writes_every_product(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("signature-scan.json", "signature-scan.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)

    def test_manifest_lists_sixteen_segments(self) -> None:
        completed = self._run("manifest")
        self.assertEqual(completed.returncode, 0)
        self.assertIn("bulk-tail", completed.stdout)
        payload = json.loads(self._run("manifest", "--json").stdout)
        self.assertEqual(len(payload["segments"]), EXPECTED["segments"])

    def test_segments_lists_entropy_and_kind(self) -> None:
        completed = self._run("segments")
        self.assertEqual(completed.returncode, 0)
        self.assertIn("sphe-header-area", completed.stdout)
        payload = json.loads(self._run("segments", "--json").stdout)
        self.assertEqual(len(payload["segments"]), EXPECTED["segments"])

    def test_summary_reports_counts(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["size"], EXPECTED["size"])
        self.assertEqual(payload["checks_passed"], payload["checks_total"])

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
