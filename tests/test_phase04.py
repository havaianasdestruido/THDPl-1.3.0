"""PHASE 04 transform assessment reproducibility and fail-closed behavior."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

class Phase04Tests(unittest.TestCase):
    def test_report_is_reproducible_and_all_ranges_verified(self):
        subprocess.run([sys.executable, 'tools/decode_payloads', 'scan'], cwd=ROOT, check=True)
        subprocess.run([sys.executable, 'tools/decode_payloads', 'verify'], cwd=ROOT, check=True)
        report=json.loads((ROOT/'reports/transform-pipeline.json').read_text())
        self.assertEqual(report['phase'], '04')
        self.assertEqual(len(report['regions']), 9)
        self.assertTrue(all(r['output'] is None and r['status']=='unresolved' for r in report['regions']))
        self.assertTrue(all(r['validation'].startswith('source slice hash matches') for r in report['regions']))

    def test_verification_detects_report_tampering(self):
        report=ROOT/'reports/transform-pipeline.json'
        original=report.read_text()
        try:
            report.write_text(original+' ')
            p=subprocess.run([sys.executable,'tools/decode_payloads','verify'],cwd=ROOT,capture_output=True,text=True)
            self.assertNotEqual(p.returncode,0)
        finally:
            report.write_text(original)

if __name__=='__main__': unittest.main()
