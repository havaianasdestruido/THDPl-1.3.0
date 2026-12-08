# PHASE 00 — task-by-task completion record

Objective (from `PLAN.md`): *ensure every later conclusion can be traced to the
original file.*

| Task | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Store the original under a read-only/evidence path | **done** | `evidence/TroyHDPlatinum_v1_3_0.bin`, mode `0444`, created by `tools/seal_evidence.py` |
| 2 | Create a separate working copy | **done** | analysis runs read the sealed copy; carved/derived files go to `segments/`, `decoded/`, `resources/`; `bin/` is never written |
| 3 | Recalculate SHA-256 and MD5 and verify against the table | **done** | `reports/hashes.txt`, `reports/baseline.md` §Baseline comparison, `tools/verify_image.py` exit code |
| 4 | Record exact size | **done** | `13,352,976` bytes = `0xCBC010` = 12.734 MiB |
| 5 | Record modification time as supplied by the environment | **done** | `reports/baseline.json` → `mtime_utc`, `mtime_ns`; documented as drop-event metadata, not build date |
| 6 | Record external provenance / download URL if known | **done** | `evidence/PROVENANCE.md`, `reports/baseline.md` §Provenance: repository commit `605e024`, public listing v1.3.0 (12.73 MB, 2025-03-26) |
| 7 | Create case directories | **done** | `evidence/`, `reports/`, `segments/`, `decoded/`, `disassembly/`, `decompilation/`, `reconstruction/`, `tests/`, `analysis/`, `resources/`, `tools/` — `tools/init_case.py` |
| 8 | Record tool versions and commands for every operation | **done** | `reports/baseline.md` §Tool and environment versions; `reports/analysis-log.jsonl` (command + tool per step); `reports/manifest.json` |

## Deliverables

| Deliverable | Path | Status |
|---|---|---|
| Baseline report | `reports/baseline.md` | present |
| Hashes | `reports/hashes.txt` (plus `reports/baseline.json`) | present |
| Immutable evidence copy | `evidence/` (binary not tracked; `SHA256SUMS` + `PROVENANCE.md` tracked) | present |
| Reproducible analysis log | `reports/analysis-log.jsonl` (append-only) + `reports/analysis-log.md` (rendered) | present |

Supporting deliverables added for traceability and regression safety:

* `reports/manifest.json` / `reports/manifest.md` — every generated file mapped
  to its hash and to the artifact hash;
* `tools/verify_evidence.py` — one command that re-checks evidence, ledger
  continuity and strict output hashes;
* `tests/test_phase00.py` — 35 acceptance tests, including negative tests
  (missing artifact, truncated copy, conflicting evidence, ledger tampering).

## Exit criteria

| Criterion | Result |
|---|---|
| Byte count and SHA-256 match the supplied artifact | **met** — `13,352,976` / `802879fc…b258`, also cross-checked with coreutils `sha256sum`/`md5sum` |
| Every generated file traceable to the input hash and a documented command | **met** — `reports/manifest.json` lists 18 files with hashes; `reports/analysis-log.jsonl` records command, tool and I/O hashes per step; `tools/verify_evidence.py --strict-outputs` returns 0 |

## Deliberately out of scope for PHASE 00

No claim is made here about container format, payload length fields, CPU
architecture, or filesystem. The `SPHE15` marker, the `0x00C3A000` candidate
length at `0xCBA00C` and the `!BCVS` footer are listed in `PLAN.md` as
hypotheses to be tested in PHASE 01–04, and they remain untested at the close of
this phase. The first/last-16-byte anchors recorded in `reports/baseline.md` only
guard the artifact's identity.

## Reproduce from a clean clone

```sh
make phase00      # init + seal + baseline + manifest
make verify       # evidence + ledger + strict output hashes
make test         # 35 acceptance tests
make clean-check  # confirm bin/ artifact is unmodified
```
