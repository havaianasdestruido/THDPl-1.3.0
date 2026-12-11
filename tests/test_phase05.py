"""PHASE 05 evidence-led executable inventory checks."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from thdpl.phase05 import build, verify

class Phase05Tests(unittest.TestCase):
    def test_all_regions_have_ranges_and_hashes(self):
        data=build(); rows=data["rows"]
        self.assertEqual(len(rows),30)
        for row in rows:
            self.assertTrue(row["file_offset"].startswith("0x"))
            self.assertEqual(len(row["sha256"]),64)
            self.assertEqual(row["runtime_address"],"")
    def test_no_encoded_data_promoted_to_code(self):
        self.assertFalse(any(r["classification"] == "candidate-code" for r in build()["rows"]))
    def test_committed_artifacts_verify(self):
        self.assertEqual(verify(),30)

if __name__ == "__main__": unittest.main()
