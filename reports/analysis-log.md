# Analysis log — reproducible evidence ledger

Every analysis step is appended to `reports/analysis-log.jsonl` (one JSON object per line) and rendered here. Each entry names the exact input hashes, the command that reproduces it, and the hashes of every file it produced. Entries are append-only with contiguous sequence numbers; `tools/verify_evidence.py` re-checks them.

## Summary

| Seq | Phase | Tool | Confidence | Inputs | Outputs |
|---|---|---|---|---|---|
| 0 | 00 | `tools/seal_evidence.py` | confirmed | 1 | 2 |
| 1 | 00 | `tools/verify_image.py` | confirmed | 1 | 3 |

## Step 0 — tools/seal_evidence.py

* Phase: 00
* Timestamp: `2026-12-08T18:52:31+00:00`
* Confidence: **confirmed**
* Command: `tools/seal_evidence.py`
* Reproduce: `python3 tools/tools/seal_evidence.py.py`
* Observation: Sealed the supplied artifact as immutable evidence copy and verified it against the PLAN.md baseline (size, SHA-256, MD5).

| Input | Size | SHA-256 |
|---|---|---|
| `bin/TroyHDPlatinum_v1_3_0.bin` | 13352976 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |

| Output | Size | SHA-256 |
|---|---|---|
| `evidence/SHA256SUMS` | 152 | `6c20ce22cc1473faa436f58d3a092edb12789bf70c7773693a4a9a750b482133` |
| `evidence/PROVENANCE.md` | 1223 | `1b82acd84b8d1f9b584afbf7f84705abb4956b46c4c718ac5a8e73e08e4c2db6` |

```json
{
  "check_only": false,
  "created": true,
  "sealed_path": "evidence/TroyHDPlatinum_v1_3_0.bin",
  "sealed_read_only": true
}
```

## Step 1 — tools/verify_image.py

* Phase: 00
* Timestamp: `2026-12-08T18:52:48+00:00`
* Confidence: **confirmed**
* Command: `tools/verify_image.py`
* Reproduce: `python3 tools/tools/verify_image.py.py`
* Observation: Recomputed size/SHA-256/MD5 for evidence/TroyHDPlatinum_v1_3_0.bin. All three match the PLAN.md baseline.

| Input | Size | SHA-256 |
|---|---|---|
| `evidence/TroyHDPlatinum_v1_3_0.bin` | 13352976 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |

| Output | Size | SHA-256 |
|---|---|---|
| `reports/baseline.md` | 4219 | `22232e7848ba0b38af6d77264fe2935c277219fb21e5c791cc46571ad0871cdb` |
| `reports/hashes.txt` | 333 | `0191dc4cdee5f0e902d4b32fb72536690549a0d03458c348eed3e939af04335a` |
| `reports/baseline.json` | 1105 | `48a36b698c978005d900ba684622f4d1c4c33349944a0d7e6d74768706e9f9d1` |

```json
{
  "baseline_match": {
    "md5": true,
    "sha256": true,
    "size": true
  }
}
```

## How to extend

Every future-phase tool must append to the same ledger with `thdpl.ledger.Ledger.append(...)`, providing: phase, tool, the exact command, a falsifiable observation, a confidence level (`confirmed`, `probable`, `unresolved`), and the input/output hashes. Never edit an existing entry; append a correction that refers to the superseded sequence number.

