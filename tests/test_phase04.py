"""PHASE 04 evidence integrity and conservative no-false-decode contract."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
TOOL=ROOT/'tools'/'decode_payloads'

class Phase04Tests(unittest.TestCase):
    def test_assessment_tracks_all_slices_without_decoding(self):
        sys.path.insert(0,str(ROOT/'tools'))
        from importlib.machinery import SourceFileLoader
        mod=SourceFileLoader('decode_payloads',str(TOOL)).load_module()
        result=mod.assess(ROOT/'bin/TroyHDPlatinum_v1_3_0.bin',ROOT/'reports/signature-scan.json')
        self.assertEqual(result['phase'],'04')
        self.assertEqual(len(result['regions']),16)
        self.assertEqual(result['decoded_outputs'],[])
        for r in result['regions']:
            self.assertEqual(len(r['input_sha256']),64)
            self.assertIsNone(r['output_sha256'])
            self.assertIn('unresolved',r['transform'])

    def test_bad_artifact_hash_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'wrong.bin'; p.write_bytes(b'not firmware')
            proc=subprocess.run([sys.executable,str(TOOL),'assess','--input',str(p),'--out-dir',tmp],capture_output=True,text=True)
            self.assertEqual(proc.returncode,2)
            self.assertIn('SHA-256 mismatch',proc.stderr)

if __name__=='__main__': unittest.main()
