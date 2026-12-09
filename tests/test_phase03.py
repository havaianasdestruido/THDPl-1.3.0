"""PHASE 03 signature-scan and carving regression tests."""
import csv, hashlib, json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TOOL=ROOT/'tools/carve_segments'
class Phase03Tests(unittest.TestCase):
 def test_committed_manifest_slices_match_source_hashes(self):
  source=(ROOT/'bin/TroyHDPlatinum_v1_3_0.bin').read_bytes()
  with (ROOT/'segments/manifest.csv').open(newline='') as f: rows=list(csv.DictReader(f))
  self.assertEqual(len(rows),7)
  for row in rows:
   off=int(row['source_offset'],16); n=int(row['source_length']); b=source[off:off+n]
   self.assertEqual(len(b),n); self.assertEqual(hashlib.sha256(b).hexdigest(),row['sha256'])
   self.assertEqual((ROOT/'segments/raw'/row['segment']).read_bytes(),b)
 def test_report_records_ambiguous_entropy_and_decoder_validation_policy(self):
  report=(ROOT/'reports/signature-scan.md').read_text()
  self.assertIn('High entropy is descriptive only',report)
  self.assertIn('not accepted without structural/integrity validation',report)
  self.assertIn('PHASE 03 signature',report)
 def test_missing_input_is_error(self):
  p=subprocess.run([sys.executable,str(TOOL),'scan','--input',str(ROOT/'missing.bin')],capture_output=True,text=True)
  self.assertNotEqual(p.returncode,0); self.assertIn('firmware input missing',p.stderr)
 def test_scanner_creates_report_for_tiny_sample(self):
  with tempfile.TemporaryDirectory() as d:
   src=Path(d)/'tiny.bin'; src.write_bytes(b'prefix'+b'\x7fELF'+b'other')
   report=Path(d)/'report.md'
   p=subprocess.run([sys.executable,str(TOOL),'scan','--input',str(src),'--report',str(report)],capture_output=True,text=True)
   self.assertEqual(p.returncode,0,p.stderr); self.assertIn('ELF',report.read_text())
if __name__=='__main__': unittest.main()
