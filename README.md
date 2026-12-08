# Troy HD Platinum v1.3.0 — firmware research case

Static, read-only reverse engineering of the Duosat Troy HD Platinum v1.3.0
firmware image (`bin/TroyHDPlatinum_v1_3_0.bin`, 13,352,976 bytes). The full
plan, operating rules and acceptance criteria live in [`PLAN.md`](PLAN.md).

## Input artifact

| | |
|---|---|
| Path (drop point) | `bin/TroyHDPlatinum_v1_3_0.bin` |
| Size | 13,352,976 bytes (`0xCBC010`) |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` |

The supplied file is treated as **immutable evidence**. Every tool opens it
`rb`-only; nothing in this repository patches, re-flashes or rewrites it.

## Quick start

Requires Python 3.9+ only (standard library, no third-party packages).

```sh
make phase00          # create the case tree, seal evidence, verify, manifest
make test             # PHASE 00 acceptance tests (35 tests)
make verify           # re-verify evidence + ledger integrity, non-zero on drift
```

Or run the steps by hand:

```sh
python3 tools/init_case.py          # case directory skeleton (idempotent)
python3 tools/seal_evidence.py      # read-only evidence/ copy + SHA256SUMS
python3 tools/verify_image.py       # recompute hashes, write reports/baseline.md
python3 tools/make_manifest.py      # reports/manifest.{json,md}, analysis-log.md
python3 tools/verify_evidence.py --strict-outputs
python3 -m unittest -v tests.test_phase00
```

## Layout

| Path | Purpose |
|---|---|
| `evidence/` | Sealed, read-only copy of the artifact plus `SHA256SUMS` / `PROVENANCE.md` |
| `tools/` | Scanners, parsers, carvers and decoders (`tools/thdpl/` is the shared library) |
| `reports/` | Phase reports, the evidence ledger and machine-readable maps |
| `segments/raw/` | Carved bytes exactly as they appear in the image |
| `decoded/` | Validated outputs of decompression/decryption stages |
| `analysis/`, `disassembly/`, `decompilation/` | Disassembler project, listings, pseudocode |
| `resources/` | Extracted assets and data tables |
| `reconstruction/` | Source-level reconstruction (`src/`, `include/`) |
| `tests/` | Regression, parsing, decoder and round-trip tests |

## PHASE 00 — status: complete

Deliverables produced by this phase:

| Deliverable | Where |
|---|---|
| Baseline report (identity, hashes, provenance, tool versions) | [`reports/baseline.md`](reports/baseline.md) |
| Integrity anchors | [`reports/hashes.txt`](reports/hashes.txt), [`reports/baseline.json`](reports/baseline.json) |
| Traceability manifest (every generated file → artifact hash) | [`reports/manifest.md`](reports/manifest.md), [`reports/manifest.json`](reports/manifest.json) |
| Reproducible analysis log | [`reports/analysis-log.md`](reports/analysis-log.md), `reports/analysis-log.jsonl` |
| Immutable evidence copy + provenance | `evidence/` (created by `tools/seal_evidence.py`) |
| Tooling | `tools/{init_case,seal_evidence,verify_image,make_manifest,verify_evidence}.py`, `tools/thdpl/` |
| Tests | `tests/test_phase00.py` (35 tests) |

Exit criteria met:

* byte count, SHA-256 and MD5 of the analysed copy match the supplied artifact;
* every generated file is tied to the artifact hash and a documented command
  (`reports/manifest.json`), and the ledger is machine-verifiable
  (`tools/verify_evidence.py`);
* the evidence copy is mode `0444` and is re-created deterministically from
  `bin/`, so it survives a fresh clone without being stored twice in Git.

Timestamps in the reports come from the environment. Set `THDPL_TIMESTAMP`
(e.g. `THDPL_TIMESTAMP=2025-03-26T00:00:00Z`) to pin them for byte-identical
regeneration.

## Scope discipline

Nothing here asserts an architecture, filesystem or OS for the payload: PHASE 00
only preserves evidence and proves the baseline. Interpretation of the
`SPHE15` marker, the `0x00C3A000` field at `0xCBA00C` and the `!BCVS` footer is
PHASE 01–04 work and is recorded in later reports, not in this phase.
