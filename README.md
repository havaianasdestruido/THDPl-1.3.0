# THDPl-1.3.0

Static reverse-engineering of **Troy HD Platinum v1.3.0** receiver firmware
(`bin/TroyHDPlatinum_v1_3_0.bin`, 13,352,976 bytes,
`sha256:802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`).

The work is organised as PHASE 00–PHASE 10 in [`PLAN.md`](PLAN.md). Each phase adds
reproducible tooling under `tools/` and an evidence-backed report under `reports/`.

## Current status

| Phase | Subject | Status |
|---|---|---|
| **00** | Preserve the evidence and establish a baseline | **complete** — see [`reports/baseline.md`](reports/baseline.md) |
| **01** | Container parse / byte-accurate region map | **complete** — see [`reports/container-format.md`](reports/container-format.md), [`reports/region-map.json`](reports/region-map.json), [`reports/region-map.csv`](reports/region-map.csv) |
| 02–10 | Platform ID, carving, decoding, disassembly, decompilation, reconstruction | not started |

## Quick start

Requirements: Python 3.11+ (standard library only), GNU `make`, and the firmware
image at `bin/TroyHDPlatinum_v1_3_0.bin`. No network access is needed.

```sh
make init      # case tree + read-only evidence copy + baseline reports
make tooling   # record analysis tool versions
make verify    # re-check every baseline invariant (exit != 0 on drift)
make scan      # PHASE 01: container scan -> region-map + container-format
make test      # run the test suite (PHASE 00-01: 51 tests)
make all       # init, tooling, verify, scan, verify-scan, test
```

Then:

```sh
python3 tools/baseline.py status     # short summary of the case state
python3 tools/scan_image --json      # full machine-readable scan to stdout
python3 tools/scan_image --help
python3 tools/baseline.py --help
```

## Layout

```text
bin/                  supplied firmware image (immutable evidence, tracked)
evidence/             expectations record, manifest, read-only image copy (copy is ignored)
tools/                scanners, parsers, carvers, decoders (start with baseline.py)
reports/              phase reports, digests, provenance, analysis log
segments/raw/         carved bytes before transforms
decoded/              validated decoded payloads
analysis/             disassembler project, memory map, xrefs
disassembly/          instruction listings and address maps
decompilation/        auto/ (tool output) and reviewed/ (manual review)
resources/            extracted assets and data tables
reconstruction/       reconstructed source-level tree (src/, include/)
tests/                unit, integration and round-trip tests
work/                 disposable scratch (ignored)
```

## Important caveats

- The firmware image is **never** modified; all analysis runs on copies.
- Nothing produced by these tools is safe to flash to hardware.
- Static results are labelled *confirmed*, *probable* or *unresolved*; a decoded
  byte stream is not accepted as "code" without a structural or checksum check.

## Verification

```sh
$ python3 tools/baseline.py verify
…
21/21 checks passed

$ python3 -m unittest discover -s tests -v
Ran 51 tests … OK
```
