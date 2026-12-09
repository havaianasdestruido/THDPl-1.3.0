import importlib.machinery
import importlib.util
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools' / 'carve_segments'
loader = importlib.machinery.SourceFileLoader('carve_segments', str(TOOL))
spec = importlib.util.spec_from_loader('carve_segments', loader)
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)

class Phase03Tests(unittest.TestCase):
    def test_entropy_extremes(self):
        self.assertEqual(scanner.entropy(bytes(256)), 0)
        self.assertEqual(scanner.entropy(bytes(range(256))), 8)

    def test_signature_scan_is_offset_precise(self):
        p = Path(__file__).with_name('fixture.bin')
        try:
            p.write_bytes(b'noise' + scanner.SIGS['SPHE15'] + b'\0' * 40)
            _, result = scanner.scan(p, 256)
            self.assertEqual([x['offset'] for x in result['signature_hits']], [5])
            self.assertEqual(result['constant_runs'][0]['offset'], 11)
            self.assertEqual(result['signature_hits'][0]['name'], 'SPHE15')
        finally:
            p.unlink(missing_ok=True)

    def test_scan_does_not_claim_carves(self):
        p = Path(__file__).with_name('fixture.bin')
        try:
            p.write_bytes(b'\x00' * 512)
            _, result = scanner.scan(p)
            self.assertEqual(result['carved_files'], [])
        finally:
            p.unlink(missing_ok=True)

if __name__ == '__main__':
    unittest.main()
