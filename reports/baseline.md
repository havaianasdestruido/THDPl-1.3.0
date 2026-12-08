# PHASE 00 — Evidence baseline

**Verdict:** PASS — the supplied artifact matches the PLAN.md baseline (size, SHA-256, MD5).

Generated: `2026-12-08T18:52:48+00:00`

## Artifact identity

| Property | Value |
|---|---|
| File name | `TroyHDPlatinum_v1_3_0.bin` |
| Analysed path | `evidence/TroyHDPlatinum_v1_3_0.bin` |
| Size | 13352976 bytes (`0x00CBC010`), 12.734 MiB |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` |
| Modification time (UTC) | `2026-12-08T18:52:31.304230+00:00` |
| Modification time (ns since epoch) | `1796755951304230608` |

Modification time is recorded **as supplied by the environment**. The mtime belongs to the checkout/drop event, not to the vendor build, so it is evidence provenance metadata and must never be used to date the firmware.

## Baseline comparison

| Check | Expected (PLAN.md) | Observed | Result |
|---|---|---|---|
| Size | 13352976 | 13352976 | MATCH |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | MATCH |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | MATCH |

## Provenance

| Field | Value |
|---|---|
| Product / version | Troy HD Platinum v1.3.0 (Duosat) |
| Repository drop point | `bin/TroyHDPlatinum_v1_3_0.bin` |
| Repository history | https://github.com/havaianasdestruido/THDPl-1.3.0/commits/main/bin/TroyHDPlatinum_v1_3_0.bin |
| Public listing context | Troy HD Platinum v1.3.0, 12.73 MB, dated 2025-03-26 (PLAN.md references) |
| Sealed evidence copy | `evidence/TroyHDPlatinum_v1_3_0.bin` (mode 0444, recreated by `tools/seal_evidence.py`) |
| Integrity anchor | `evidence/SHA256SUMS` (tracked in Git) |

The vendor artifact is the only ground truth. It is opened `rb`-only by every tool; no script in this repository writes to `bin/` or `evidence/`.

## First and last bytes (sanity anchors)

* First 16 bytes: `00 00 00 00 00 00 00 00 cd d5 0b e7 3e 39 a5 2a`
* Last 16 bytes:  `00 00 00 00 00 00 00 00 21 42 43 56 53 ef 35 dd`

These anchors guard against a same-hash-length truncation or a one-byte edit slipping through an operator's ad-hoc check.

## Tool and environment versions

| Tool | Version |
|---|---|
| python | 3.11.2 |
| implementation | CPython |
| platform | Linux-6.1.158+-x86_64-with-glibc2.36 |
| machine | x86_64 |
| sha256sum | sha256sum (GNU coreutils) 9.1 |
| md5sum | md5sum (GNU coreutils) 9.1 |
| strings | GNU strings (GNU Binutils for Debian) 2.40 |
| git | git version 2.39.5 |
| gcc | gcc (Debian 12.2.0-14+deb12u1) 12.2.0 |

No third-party Python packages are required in PHASE 00; the toolkit uses only the standard library, so results are reproducible offline.

## Case directories

Created by `tools/init_case.py` (empty directories are kept via `.gitkeep`):

| Directory | Purpose |
|---|---|
| `evidence/` | Sealed, read-only copy of the vendor artifact and its hashes |
| `reports/` | Phase reports, ledgers and machine-readable region maps |
| `tools/` | Scanners, parsers, carvers, decoders and test helpers |
| `segments/raw/` | Carved bytes exactly as they appear in the image |
| `decoded/` | Validated outputs of decompression/decryption stages |
| `analysis/` | Disassembler project, memory map, cross-references |
| `disassembly/` | Instruction listings and address maps |
| `decompilation/` | `auto/` raw tool output, `reviewed/` curated pseudocode |
| `resources/` | Extracted assets, tables, UI strings, palettes |
| `reconstruction/` | `src/` and `include/` of the source-level reconstruction |
| `tests/` | Regression, parsing, decoder and round-trip tests |

## Reproduce this report

```sh
python3 tools/init_case.py          # create the case directory skeleton
python3 tools/seal_evidence.py      # seal a read-only evidence copy
python3 tools/verify_image.py       # hash, compare, regenerate this report
python3 -m unittest -v tests.test_phase00
```

Every generated file is traceable: `reports/analysis-log.jsonl` records the input hash, the command line, the tool, and the hashes of the outputs for each step, and `python3 tools/verify_evidence.py` re-checks all of it.
