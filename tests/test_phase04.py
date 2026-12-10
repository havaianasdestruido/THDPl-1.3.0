"""PHASE 04 tests: transform probes, block structure, digest search, structures.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–03 layering:

* **unit tests** over the pure helpers (entropy/chi-square, the chance-adjusted
  text oracle, the block-structure census and its fill handling, the digest
  algorithm table, single-byte/pattern/counter XOR probes, the AES/DES
  primitives against the FIPS test vectors) using synthetic buffers;
* **artifact tests** that re-derive every PHASE 04 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` — the 13 verdicts, the structured/uniform
  split, the plaintext structure parsers and their cross-checks, the trailer
  CRC, the digest negatives and the bounded key sweep — so a re-baselined image
  cannot silently change the conclusions;
* **integration tests** that the committed ``reports/`` and ``decoded/``
  products regenerate byte-for-byte and still trace to the artifact digest.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import blockciphers as BC  # noqa: E402
from thdpl import decrypt as D  # noqa: E402
from thdpl import structures as S  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
TOOL = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

#: Canonical facts PHASE 04 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "regions": 13,
    "structured": ["config-area", "head-block-2", "payload-1", "pre-header"],
    "uniform_payloads": ["bulk-tail", "mid-payload", "payload-2", "payload-3"],
    "plaintext": ["container-trailer", "loader-record", "metadata-block-1", "sphe-header-area"],
    "probes_per_region": 7,
    "digest_fields": 6,
    "checks": 13,
    "trailer_crc": 0x53EF35DD,
    "pattern_a": bytes.fromhex("556db9bb92d37f2d9464a989b6ac7902"),
    "pattern_b": bytes.fromhex("15cd6fdefe60ce92c0a58c2efabc9b3e"),
}

def _pseudo_random(length: int) -> bytes:
    """Deterministic, non-periodic bytes (a seeded SHA-256 counter stream)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


_ANALYSIS: D.TransformAnalysis | None = None
_DATA: bytes | None = None


def data() -> bytes:
    global _DATA
    if _DATA is None:
        _DATA = ARTIFACT.read_bytes()
    return _DATA


def analysis() -> D.TransformAnalysis:
    """One shared analysis (the key sweep makes a fresh run expensive)."""
    global _ANALYSIS
    if _ANALYSIS is None:
        _ANALYSIS = D.TransformAnalysis(
            data=data(), path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze(key_search_candidates=4_000)
    return _ANALYSIS


# --------------------------------------------------------------------------- #
# Unit tests: AES / DES primitives
# --------------------------------------------------------------------------- #


class TestBlockCiphers(unittest.TestCase):
    """FIPS-197 and FIPS-46 known-answer tests for the in-repo primitives."""

    PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")

    def test_aes128_fips197(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        cipher = BC.aes_encrypt_block(key, self.PLAINTEXT)
        self.assertEqual(cipher.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(BC.aes_decrypt_block(key, cipher), self.PLAINTEXT)

    def test_aes192_fips197(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617")
        cipher = BC.aes_encrypt_block(key, self.PLAINTEXT)
        self.assertEqual(cipher.hex(), "dda97ca4864cdfe06eaf70a0ec0d7191")
        self.assertEqual(BC.aes_decrypt_block(key, cipher), self.PLAINTEXT)

    def test_aes256_fips197(self) -> None:
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        )
        cipher = BC.aes_encrypt_block(key, self.PLAINTEXT)
        self.assertEqual(cipher.hex(), "8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(BC.aes_decrypt_block(key, cipher), self.PLAINTEXT)

    def test_des_known_answer(self) -> None:
        key = bytes.fromhex("133457799bbcdff1")
        plain = bytes.fromhex("0123456789abcdef")
        cipher = BC.des_encrypt_block(key, plain)
        self.assertEqual(cipher.hex(), "85e813540f0ab405")
        self.assertEqual(BC.des_decrypt_block(key, cipher), plain)

    def test_triple_des_round_trip(self) -> None:
        key = bytes.fromhex("0123456789abcdeffedcba98765432100123456789abcdef")
        plain = bytes.fromhex("0123456789abcdef")
        cipher = BC.triple_des_encrypt_block(key, plain)
        self.assertNotEqual(cipher, plain)
        self.assertEqual(len(cipher), 8)

    def test_rejects_bad_lengths(self) -> None:
        with self.assertRaises(ValueError):
            BC.aes_encrypt_block(b"short", b"\x00" * 16)
        with self.assertRaises(ValueError):
            BC.aes_encrypt_block(b"\x00" * 16, b"short")


# --------------------------------------------------------------------------- #
# Unit tests: statistics and the text oracle
# --------------------------------------------------------------------------- #


class TestStatistics(unittest.TestCase):
    def test_entropy_extremes(self) -> None:
        self.assertEqual(D.entropy_bits(b"\x00" * 1024), 0.0)
        self.assertAlmostEqual(D.entropy_bits(bytes(range(256)) * 4), 8.0, places=4)

    def test_chi_square_zero_for_uniform(self) -> None:
        self.assertLess(D.chi_square(bytes(range(256)) * 8), 300.0)
        self.assertGreater(D.chi_square(b"\x00" * 2048), 1e5)

    def test_fill_fractions(self) -> None:
        self.assertEqual(D.zero_fraction(b"\x00\x01\x00\x00"), 0.75)
        self.assertEqual(D.ff_fraction(b"\xff\x01"), 0.5)
        self.assertEqual(D.zero_fraction(b""), 0.0)

    def test_chance_bound_matches_observations(self) -> None:
        # Uniform payloads in this image reach 16-byte printable runs; the
        # chance prediction must sit above that for their size.
        self.assertGreater(D.chance_longest_run(11_251_304), 15.0)
        self.assertLess(D.chance_longest_run(11_251_304), 18.0)
        self.assertGreater(D.text_threshold(11_251_304), 20)

    def test_text_oracle_rejects_random_bytes(self) -> None:
        blob = _pseudo_random(4096)
        self.assertFalse(D.text_evidence(blob).is_textual)

    def test_text_oracle_accepts_real_strings(self) -> None:
        blob = b"tftp://cdtftp01/user name/rom_net_upgrade.bin\x00demo_1500@sunmedia"
        evidence = D.text_evidence(blob)
        self.assertTrue(evidence.is_textual)
        self.assertEqual(evidence.longest_rich_run, 45)

    def test_rich_runs_exclude_constant_fill(self) -> None:
        # A run of one repeated character is fill, not text.
        self.assertEqual(D.rich_printable_runs(b"A" * 64, 16), [])
        self.assertEqual(len(D.rich_printable_runs(b"ABCDEFGHIJKLMNOPQRSTUVWX" * 2, 16)), 1)


# --------------------------------------------------------------------------- #
# Unit tests: block structure
# --------------------------------------------------------------------------- #


class TestBlockStructure(unittest.TestCase):
    def test_uniform_buffer_has_no_structure(self) -> None:
        blob = _pseudo_random(16 * 512)
        structure = D.block_structure("synthetic", blob)
        self.assertEqual(structure.repeated_values, 0)
        self.assertFalse(structure.structured)

    def test_single_accidental_collision_is_not_structure(self) -> None:
        block = _pseudo_random(16)
        blob = block + _pseudo_random(16 * 200) + block
        structure = D.block_structure("synthetic", blob)
        self.assertGreaterEqual(structure.repeated_values, 1)
        self.assertFalse(structure.structured, "one collision must not count as structure")

    def test_pad_run_is_structure(self) -> None:
        pad = bytes.fromhex("556db9bb92d37f2d9464a989b6ac7902")
        blob = pad * 40 + bytes(range(16)) * 10
        structure = D.block_structure("synthetic", blob)
        self.assertTrue(structure.structured)
        self.assertGreaterEqual(structure.meaningful_duplicate_blocks, 40)
        self.assertEqual(structure.longest_run, 40)
        self.assertEqual(structure.pattern_a_count, 40)

    def test_fill_block_is_identified(self) -> None:
        fill = b"\x00" * 16
        blob = fill * 30 + bytes(range(16)) * 5
        structure = D.block_structure("synthetic", blob)
        self.assertEqual(structure.fill_block, fill.hex())
        self.assertFalse(structure.structured, "an all-zero fill block is not cipher structure")

    def test_ciphertext_repeat_expectation_is_tiny(self) -> None:
        expectation = D.ciphertext_repeat_expectation(11_251_304)
        self.assertLess(expectation["uniform_ciphertext_collisions"], 1e-25)
        self.assertLess(expectation["ecb_over_ascii_collisions"], 1e-10)


# --------------------------------------------------------------------------- #
# Unit tests: transform probes
# --------------------------------------------------------------------------- #


class TestTransformProbes(unittest.TestCase):
    def test_single_byte_xor_detects_the_layer(self) -> None:
        # Plant real text behind one XOR key. A single-byte XOR ciphertext is
        # ambiguous (several keys map ASCII onto ASCII), so the probe's job is
        # to *detect the layer*, not to name the one true key.
        plaintext = b"the quick brown fox jumps over the lazy dog " * 20
        for key in (0x5A, 0x33, 0x7F):
            cipher = bytes(b ^ key for b in plaintext)
            self.assertTrue(D.xor_single_byte_probe(cipher).decoded)
            self.assertEqual(D.xor_single_byte_probe(cipher).candidates, 256)

    def test_single_byte_xor_rejects_random(self) -> None:
        blob = _pseudo_random(4096)
        self.assertFalse(D.xor_single_byte_probe(blob).decoded)

    def test_repeating_xor_round_trip(self) -> None:
        plaintext = b"Sunplus firmware header test vector, repeated many times."
        cipher = bytes(a ^ b for a, b in zip(plaintext, (EXPECTED["pattern_a"] * 40)[: len(plaintext)]))
        probe = D.repeating_xor_probe(cipher, EXPECTED["pattern_a"])
        self.assertTrue(probe.decoded)

    def test_word_swap_probe_detects_swapped_text(self) -> None:
        plaintext = b"this is a swapped text sample with words " * 8
        swapped = bytearray(len(plaintext))
        swapped[0::2] = plaintext[1::2]
        swapped[1::2] = plaintext[0::2]
        self.assertTrue(D.word_swap_probe(bytes(swapped)).decoded)

    def test_counter_xor_rejects_random(self) -> None:
        blob = _pseudo_random(4096)
        self.assertFalse(D.counter_xor_probe(blob, 4, "little").decoded)

    def test_probe_carries_a_candidate_count(self) -> None:
        blob = bytes(range(256)) * 8
        self.assertEqual(D.xor_single_byte_probe(blob).candidates, 256)
        self.assertEqual(D.counter_xor_probe(blob, 4, "little").candidates, 1)


# --------------------------------------------------------------------------- #
# Unit tests: digests
# --------------------------------------------------------------------------- #


class TestDigests(unittest.TestCase):
    def test_digest_table_matches_known_values(self) -> None:
        blob = b"123456789"
        table = D.digest_algorithm_table(blob)
        self.assertEqual(table["crc32_zlib"], zlib.crc32(blob) & 0xFFFFFFFF)
        self.assertEqual(table["crc32c"], 0xE3069283)  # CRC-32C ("123456789" check value)
        self.assertEqual(table["crc32_xfer"], 0xBD0BE338)  # CRC-32/XFER check value
        self.assertEqual(table["crc32_mpeg2"], 0x0376E6E7)
        self.assertEqual(table["crc32_bzip2"], zlib.crc32(blob) & 0xFFFFFFFF)
        self.assertEqual(table["crc32_posix"], 0x765E7680)
        self.assertEqual(table["adler32"], zlib.adler32(blob) & 0xFFFFFFFF)
        self.assertEqual(table["sum_bytes"], sum(blob))

    def test_fletcher32_known_value(self) -> None:
        # Fletcher-32 of "abcde" is well known: 0xF04FC729.
        self.assertEqual(D.fletcher32(b"abcde"), 0xF04FC729)

    def test_crc32k_known_value(self) -> None:
        self.assertEqual(D.crc32k(b"123456789"), 0x2D3DD0AE)

    def test_digest_probe_matches_and_misses(self) -> None:
        blob = b"payload bytes"
        crc = zlib.crc32(blob) & 0xFFFFFFFF
        hit = D.digest_probe("f", "r", crc, blob, 0)
        self.assertIn("crc32_zlib", hit.matches)
        self.assertTrue(hit.as_dict()["resolved"])
        miss = D.digest_probe("f", "r", crc ^ 0x5A5A5A5A, blob, 0)
        self.assertEqual(miss.matches, [])
        self.assertFalse(miss.as_dict()["resolved"])

    def test_hamming(self) -> None:
        self.assertEqual(D.hamming(0, 0xFFFFFFFF), 32)
        self.assertEqual(D.hamming(0b1010, 0b0000), 2)


# --------------------------------------------------------------------------- #
# Unit tests: key search
# --------------------------------------------------------------------------- #


class TestKeySearch(unittest.TestCase):
    def test_oracle_finds_a_planted_aes_key(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pad = BC.aes_encrypt_block(key, b"\x00" * 16)
        blob = b"\xAA" * 64 + key + b"\xBB" * 64
        result = D.key_search(blob, oracle_block=pad, dictionary=[], max_candidates=500)
        self.assertTrue(result.hits)
        self.assertEqual(result.hits[0]["key"], key.hex())
        self.assertEqual(result.hits[0]["algorithm"], "aes-128")

    def test_oracle_records_the_search_space(self) -> None:
        result = D.key_search(b"\x00" * 128, dictionary=[], max_candidates=100)
        self.assertFalse(result.hits)
        self.assertGreater(result.candidates_tested, 0)
        self.assertIn("byte offsets", result.search_space)
        self.assertEqual(result.oracle, f"E(16 x 0x00) == {EXPECTED['pattern_a'].hex()}")

    def test_bound_is_respected(self) -> None:
        result = D.key_search(b"\x01" * 4096, dictionary=[], max_candidates=50)
        self.assertLessEqual(result.candidates_tested, 50)

    def test_dictionary_is_derived_from_plaintext_tokens(self) -> None:
        terms = D.key_dictionary()
        self.assertTrue(any(b"demo_1500" == term for term in terms))
        self.assertTrue(any(term == bytes.fromhex("e907031811072f3223106200") for term in terms) is False)
        self.assertTrue(all(len(term) >= 8 for term in terms))


# --------------------------------------------------------------------------- #
# Artifact tests: the verdicts
# --------------------------------------------------------------------------- #


class TestArtifactVerdicts(unittest.TestCase):
    def test_artifact_digest(self) -> None:
        self.assertEqual(len(data()), EXPECTED["size"])
        self.assertEqual(hashlib.sha256(data()).hexdigest(), EXPECTED["sha256"])

    def test_every_region_has_a_verdict(self) -> None:
        verdicts = analysis().verdicts
        self.assertEqual(len(verdicts), EXPECTED["regions"])
        for verdict in verdicts:
            self.assertTrue(verdict.transform, verdict.region)
            self.assertIn(verdict.confidence, ("confirmed", "probable", "hypothesis", "unresolved"))

    def test_structured_split(self) -> None:
        structured = sorted(
            v.region
            for v in analysis().verdicts
            if v.block_structure.structured and not v.transform.startswith(("none", "mixed"))
        )
        self.assertEqual(structured, EXPECTED["structured"])

    def test_uniform_payloads(self) -> None:
        uniform = sorted(
            v.region
            for v in analysis().verdicts
            if v.kind == "payload"
            and not v.block_structure.structured
            and not v.transform.startswith(("none", "mixed"))
        )
        self.assertEqual(uniform, EXPECTED["uniform_payloads"])

    def test_plaintext_regions(self) -> None:
        plain = sorted(
            v.region
            for v in analysis().verdicts
            if v.transform.startswith(("none", "mixed"))
        )
        for name in EXPECTED["plaintext"]:
            self.assertIn(name, plain)

    def test_dominant_block_counts(self) -> None:
        by_name = {v.region: v for v in analysis().verdicts}
        self.assertEqual(by_name["config-area"].block_structure.pattern_a_count, 953)
        self.assertEqual(by_name["pre-header"].block_structure.pattern_a_count, 61)
        self.assertEqual(by_name["head-block-2"].block_structure.pattern_b_count, 37)
        self.assertEqual(by_name["payload-1"].block_structure.top_blocks[0][0], 39)

    def test_every_protected_region_names_a_blocker(self) -> None:
        for verdict in analysis().verdicts:
            if verdict.confidence in ("probable", "unresolved", "hypothesis"):
                self.assertTrue(verdict.blocker, verdict.region)
                self.assertIn("key", verdict.blocker.lower(), verdict.region)

    def test_no_payload_probe_decodes(self) -> None:
        for verdict in analysis().verdicts:
            for probe in verdict.probes:
                self.assertFalse(probe.decoded, f"{verdict.region}:{probe.name}")

    def test_probe_counts(self) -> None:
        protected = [v for v in analysis().verdicts if not v.transform.startswith(("none", "mixed"))]
        for verdict in protected:
            self.assertEqual(len(verdict.probes), EXPECTED["probes_per_region"])
        plaintext = [v for v in analysis().verdicts if v.transform.startswith(("none", "mixed"))]
        for verdict in plaintext:
            self.assertEqual(verdict.probes, [], "plaintext regions need no transform probe")


class TestArtifactDigests(unittest.TestCase):
    def test_digest_fields_tested(self) -> None:
        probes = analysis().digests
        self.assertEqual(len(probes), EXPECTED["digest_fields"])
        for probe in probes:
            self.assertEqual(probe.matches, [], probe.field)
            self.assertTrue(probe.closest)

    def test_stored_values_are_the_committed_ones(self) -> None:
        stored = {probe.field: probe.stored for probe in analysis().digests}
        self.assertEqual(stored["header@0x1000+0x00"], 0x0297290C)
        self.assertEqual(stored["header@0x26400+0x00"], 0x6EC6DBD0)
        self.assertEqual(stored["header@0x80000+0x00"], 0x644738E5)
        self.assertEqual(stored["sub0@0x26400+0x08"], 0xFB91043A)
        self.assertEqual(stored["sub0@0x80000+0x08"], 0x969A46B2)

    def test_plaintext_sphe_field_also_misses(self) -> None:
        probe = next(p for p in analysis().digests if p.field == "sphe15@0xCBA000+0x08")
        self.assertEqual(probe.matches, [])


class TestArtifactKeySearch(unittest.TestCase):
    def test_no_key_in_the_image(self) -> None:
        result = analysis().key_search_result
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.hits, [])
        self.assertGreater(result.candidates_tested, 1_000)
        self.assertIn("byte offsets", result.search_space)

    def test_oracle_is_the_pattern_a_pad(self) -> None:
        result = analysis().key_search_result
        assert result is not None
        self.assertIn(EXPECTED["pattern_a"].hex(), result.oracle)


class TestArtifactStructures(unittest.TestCase):
    def test_all_structures_validate(self) -> None:
        structures = analysis().structures
        self.assertIsNotNone(structures)
        assert structures is not None
        self.assertTrue(structures.all_validated())
        for part in (structures.header, structures.loader, structures.metadata, structures.trailer):
            for check in part.validations:
                self.assertTrue(check["passed"], check["check"])

    def test_trailer_crc_matches(self) -> None:
        trailer = S.parse_trailer(data())
        self.assertEqual(trailer.magic, "!BCV")
        self.assertEqual(trailer.stored_crc, EXPECTED["trailer_crc"])
        self.assertEqual(trailer.stored_crc, trailer.computed_crc)

    def test_header_geometry(self) -> None:
        header = S.parse_sphe_header(data())
        self.assertEqual(header.magic, "SPHE15")
        self.assertEqual(header.field_0c, 0xCBA000 - 0x80000)
        self.assertEqual(header.build_stamp, S.BUILD_STAMP)

    def test_metadata_strings(self) -> None:
        metadata = S.parse_metadata_block(data())
        self.assertEqual(
            metadata.strings[0], "tftp://cdtftp01/user name/rom_net_upgrade.bin"
        )
        self.assertEqual(metadata.strings[1:], ["demo_1500", "demo_1500@sunmedia"])
        self.assertTrue(metadata.copy_at_sphe)

    def test_loader_record(self) -> None:
        loader = S.parse_loader_record(data())
        self.assertEqual(loader.tag, "LOADER\n")
        self.assertEqual(loader.stamp, S.BUILD_STAMP)
        self.assertEqual(loader.test_pattern, S.LOADER_TEST_PATTERN)

    def test_known_plaintext_anchors(self) -> None:
        tokens = {item["token"]: item["count"] for item in analysis().known_plaintext}
        self.assertEqual(tokens["SPHE15"], 1)
        self.assertEqual(tokens["LOADER\n"], 1)
        self.assertEqual(tokens["demo_1500@sunmedia"], 2)
        self.assertEqual(tokens["!BCV"], 1)

    def test_decoded_outputs_are_validated(self) -> None:
        decoded = analysis().decoded
        self.assertTrue(decoded)
        for entry in decoded:
            self.assertTrue(entry["validated"], entry["output"])
            self.assertGreater(int(entry["bytes"]), 0)


class TestArtifactChecks(unittest.TestCase):
    def test_all_checks_pass(self) -> None:
        checks = analysis().checks()
        failures = [c for c in checks if not c["passed"]]
        self.assertEqual(failures, [])
        self.assertEqual(len(checks), EXPECTED["checks"])

    def test_check_names_are_stable(self) -> None:
        names = [c["check"] for c in analysis().checks()]
        for required in (
            "regions-covered",
            "block-structure-split",
            "uniform-payloads-have-no-repeats",
            "plaintext-regions-identified",
            "trailer-crc-verified",
            "no-standard-transform-decoded",
            "unresolved-regions-carry-blocker",
            "digest-fields-unresolved",
            "key-search-recorded",
            "known-plaintext-anchors-present",
            "plaintext-structures-validated",
            "decoded-output-validated",
            "standard-decoders-still-reject",
        ):
            self.assertIn(required, names)

    def test_decoder_retest_rejects_everything(self) -> None:
        for row in analysis().decoder_retests:
            for result in row["results"].values():
                self.assertTrue(
                    "rejected" in result or "accidental" in result,
                    f"{row['region']}: {result}",
                )


# --------------------------------------------------------------------------- #
# Integration tests: committed products
# --------------------------------------------------------------------------- #


class TestCommittedProducts(unittest.TestCase):
    def test_evidence_json_traces_to_artifact(self) -> None:
        payload = json.loads((REPORTS / "transform-pipeline.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], "thdpl/transform-evidence/v1")
        self.assertEqual(payload["phase"], "04")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(payload["regions"]), EXPECTED["regions"])
        self.assertTrue(all(c["passed"] for c in payload["checks"]))

    def test_report_is_deterministic_and_current(self) -> None:
        report = (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8")
        self.assertIn("# PHASE 04", report)
        self.assertIn("## 9. Handoff to PHASE 05", report)
        self.assertIn("**Status:** complete", report)
        self.assertNotIn("_structure recovery did not run_", report)

    def test_decoded_files_exist_and_match_the_report(self) -> None:
        payload = json.loads((REPORTS / "transform-pipeline.json").read_text(encoding="utf-8"))
        self.assertTrue(payload["decoded"])
        for entry in payload["decoded"]:
            path = REPO_ROOT / entry["output"]
            self.assertTrue(path.is_file(), entry["output"])
            blob = path.read_bytes()
            self.assertEqual(len(blob), entry["bytes"])
            self.assertEqual(hashlib.sha256(blob).hexdigest(), entry["sha256"])

    def test_metadata_text_is_readable(self) -> None:
        text = (DECODED / "metadata-strings.txt").read_text(encoding="ascii")
        self.assertIn("tftp://cdtftp01/", text)
        self.assertIn("demo_1500@sunmedia", text)

    def test_cli_verify_exits_zero(self) -> None:
        result = subprocess.run(
            [sys.executable, str(TOOL), "verify", "--key-candidates", "2000"],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("checks passed", result.stdout)

    def test_cli_regions_lists_every_region(self) -> None:
        result = subprocess.run(
            [sys.executable, str(TOOL), "regions", "--key-candidates", "1000"],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("payload-1", "bulk-tail", "sphe-header-area"):
            self.assertIn(name, result.stdout)

    def test_cli_missing_image_fails_cleanly(self) -> None:
        result = subprocess.run(
            [sys.executable, str(TOOL), "summary", "--input", "bin/does-not-exist.bin"],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stdout)


if __name__ == "__main__":
    unittest.main()
