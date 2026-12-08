"""PHASE 01 scanner tests: bounds, fill segmentation and candidate fields."""
from __future__ import annotations
import importlib.util
from importlib.machinery import SourceFileLoader
import struct
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
loader=SourceFileLoader("scan_image",str(ROOT/"tools/scan_image"))
spec=importlib.util.spec_from_loader(loader.name,loader)
scanner=importlib.util.module_from_spec(spec); loader.exec_module(scanner)

class RunTests(unittest.TestCase):
    def test_maximal_fill_runs_and_threshold(self):
        self.assertEqual(list(scanner.runs(b"x"*16+b"\0"*15+b"\xff"*16,16)),
                         [{"start":31,"end":47,"length":16,"value":255}])
    def test_all_regions_partition_input(self):
        data=b"A"*20+b"\0"*20+b"B"*20+b"\xff"*20+b"C"*5
        result=scanner.survey_from_bytes(data) if hasattr(scanner,"survey_from_bytes") else None
        # Exercise the partition contract via the disk-backed public helper.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"sample.bin"; p.write_bytes(data)
            result=scanner.survey(p)
        regions=result["regions"]
        self.assertEqual(regions[0]["start"],0); self.assertEqual(regions[-1]["end"],len(data))
        self.assertEqual(sum(r["length"] for r in regions),len(data))
        self.assertEqual([(r["start"],r["end"],r["kind"]) for r in regions],[(0,20,"unknown"),(20,40,"fill_00"),(40,60,"unknown"),(60,80,"fill_FF"),(80,85,"unknown")])
    def test_candidate_little_endian_math_and_landmarks(self):
        import tempfile
        data=bytearray(0xCBA020); struct.pack_into("<I",data,0xCBA00C,0xC3A000); data[0xCBA000:0xCBA006]=b"SPHE15"
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"candidate.bin"; p.write_bytes(data); result=scanner.survey(p)
        c=result["candidate_length_test"]
        self.assertEqual(c["little_endian_candidate_end"],0xCBA000)
        self.assertTrue(c["equals_marker_offset"]); self.assertIn("unconfirmed",c["assessment"])
        self.assertIn(0xCBA000,[m["offset"] for m in result["landmarks"]])

if __name__=="__main__": unittest.main()
