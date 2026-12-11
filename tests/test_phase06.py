"""Evidence consistency checks for the PHASE 06 static reconstruction."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Phase06EvidenceTests(unittest.TestCase):
    def test_report_deliverables_exist_and_bound_claims(self):
        boot = (ROOT / "reports/boot-flow.md").read_text()
        modules = (ROOT / "reports/module-map.md").read_text()
        for phrase in ("recovered execution trace", "Unresolved checkpoints", "rom_net_upgrade.bin"):
            self.assertIn(phrase, boot)
        for phrase in ("zero executable firmware regions", "Upgrade-string cross-reference ledger", "Unknown"):
            self.assertIn(phrase, modules)

    def test_reports_identify_the_current_artifact(self):
        image = ROOT / "bin/TroyHDPlatinum_v1_3_0.bin"
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        expected = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
        self.assertEqual(digest, expected)
        self.assertIn(digest, (ROOT / "reports/boot-flow.md").read_text())
        self.assertIn(digest, (ROOT / "reports/module-map.md").read_text())

    def test_module_map_does_not_promote_control_listing_to_firmware(self):
        index = json.loads((ROOT / "disassembly/index.json").read_text())
        real = [row for row in index["entries"] if row["file_offset"] != "n/a (synthetic control)"]
        self.assertTrue(real)
        self.assertTrue(all(not row["executable"] for row in real))
        self.assertIn("synthetic control", (ROOT / "reports/module-map.md").read_text())


if __name__ == "__main__":
    unittest.main()
