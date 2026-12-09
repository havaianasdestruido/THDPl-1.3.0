import csv, hashlib, json, subprocess, sys, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class Phase03Tests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  subprocess.run([sys.executable,str(ROOT/'tools/carve_segments')],cwd=ROOT,check=True,capture_output=True,text=True)
  cls.report=json.loads((ROOT/'reports/phase03-scan.json').read_text())
 def test_baseline_digest_and_sweep(self):
  self.assertEqual(self.report['artifact_sha256'],'802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258')
  self.assertGreater(len(self.report['entropy_windows']),100)
  self.assertGreater(len(self.report['signature_hits']),0)
 def test_carves_are_exact_source_slices(self):
  src=(ROOT/'bin/TroyHDPlatinum_v1_3_0.bin').read_bytes()
  self.assertEqual(len(self.report['carved']),3)
  for c in self.report['carved']:
   out=(ROOT/c['file']).read_bytes(); off=c['source_offset_int']; n=c['source_length']
   self.assertEqual(out,src[off:off+n]);self.assertEqual(hashlib.sha256(out).hexdigest(),c['output_sha256'])
 def test_manifest_count(self):
  with (ROOT/'segments/manifest.csv').open() as f:self.assertEqual(len(list(csv.DictReader(f))),3)
if __name__=='__main__':unittest.main()
