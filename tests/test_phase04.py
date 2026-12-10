from __future__ import annotations

import hashlib
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from thdpl.decode import analyze_segment, block_profile, _decode_attempt


class Phase04ProbeTests(unittest.TestCase):
    def test_entropy_and_block_profile_are_deterministic(self):
        data = b"abcdefghijklmnop" * 3 + b"xyz"
        profile = block_profile(data)
        self.assertEqual(profile["aligned_blocks"], 3)
        self.assertEqual(profile["distinct_blocks"], 1)
        self.assertEqual(profile["repeated_blocks_beyond_first"], 2)
        self.assertEqual(profile["tail_bytes"], 3)

    def test_complete_stream_is_not_automatically_accepted_as_decoded(self):
        payload = b"validated only by a synthetic test fixture" * 3
        compressed = zlib.compress(payload)
        probe = _decode_attempt(compressed, "zlib")
        self.assertEqual(probe["status"], "complete-stream")
        self.assertEqual(probe["output_size"], len(payload))
        self.assertEqual(probe["output_sha256"], hashlib.sha256(payload).hexdigest())
        self.assertFalse(probe["accepted_as_decoded"])

    def test_trailing_bytes_prevent_whole_segment_acceptance(self):
        compressed = zlib.compress(b"sample") + b"trailer"
        probe = _decode_attempt(compressed, "zlib")
        self.assertEqual(probe["status"], "incomplete-or-trailing-data")
        self.assertFalse(probe["accepted_as_decoded"])

    def test_rearrangements_preserve_length_and_do_not_emit_output(self):
        result = analyze_segment(bytes(range(64)))
        self.assertEqual(result["size"], 64)
        self.assertEqual(set(result["rearrangement_probes"]), {"identity", "swap16", "swap32"})
        self.assertIsNone(result["decoded_output"])
        self.assertEqual(result["classification"], "opaque / transform unresolved")


if __name__ == "__main__":
    unittest.main()
