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
| **01** | Container parse / byte-accurate region map | **complete** — see [`reports/container-format.md`](reports/container-format.md) |
| **02** | Platform ID / executable architecture | **complete** — see [`reports/platform-identification.md`](reports/platform-identification.md) |
| 03–10 | Carving, decoding, disassembly, decompilation, reconstruction | not started |

## Quick start

Requirements: Python 3.11+ (standard library only), GNU `make`, and the firmware
image at `bin/TroyHDPlatinum_v1_3_0.bin`. No network access is needed.

```sh
make init      # case tree + read-only evidence copy + baseline reports
make tooling   # record analysis tool versions
make verify    # re-check every baseline invariant (exit != 0 on drift)
make scan      # PHASE 01: region map (reports/region-map.{json,csv})
make verify01  # PHASE 01: re-check the region map invariants
make probe     # PHASE 02: platform candidates (reports/platform-candidates.json + report)
make verify02  # PHASE 02: re-check the platform invariants
make test      # run the test suite
make all       # init, tooling, verify, test
make phase01   # scan, verify01, test
make phase02   # probe, verify02, test
```

Then:

```sh
python3 tools/baseline.py status      # short summary of the case state
python3 tools/scan_image summary      # container summary (regions, descriptors, checks)
python3 tools/scan_image markers      # documented anchor offsets
python3 tools/scan_image regions      # byte-accurate region map
python3 tools/platform_probe summary  # platform probe summary (header, addresses, checks)
python3 tools/platform_probe candidates  # ISA/endian/load-address/entry-point tables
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

## What PHASE 01 established

The image is a **vendor container**, not a raw flash dump:

- **descriptor chain** — three 1 KiB-aligned records at `0x10000`, `0x26400` and
  `0x80000`, each declaring the absolute offset and length of a payload
  (`0x10400`, `0x26800`, `0x81000`), linked by a next-record pointer terminated
  by `0`);
- **platform header** at `0xCBA000` starting with `SPHE15`, carrying a region-size
  field (the plan's `0x00C3A000`, which lands exactly on the header) and the
  upgrade metadata strings (`tftp://cdtftp01/user name/rom_net_upgrade.bin`,
  `demo_1500`, `demo_1500@sunmedia`) — present twice, byte-identical;
- **CRC-32 trailer** — the final 16 bytes are `8 × 00` + `!BCV` + a big-endian
  CRC-32 that verifies over *every preceding byte* of the file (the plan's
  `!BCVS` reading absorbs the first CRC byte `0x53` into the magic).

Every byte of the 13.35 MB image is assigned to exactly one documented range.
Payload *content* is deliberately left `unresolved`: identifying it is PHASE
03/04 work, and high entropy alone is not evidence of compression or encryption.

## What PHASE 02 established

The platform is identified from structure, with every decision rated:

- **hardware family** — Sunplus **SPHE15** family (probable); the exact
  SPHE15xx part number is not recorded in the image, and no candidate rests on
  the six-byte marker alone;
- **CPU ISA** — **MIPS32** (probable): Sunplus's MIPS32 licence and the SPHE15
  datasheet listing externally, plus every address slot in the descriptor
  tables falling inside the MIPS kseg0 window `0x80000000–0x9FFFFFFF`
  internally; ARM stays as a low-trust hypothesis;
- **endianness** — **little-endian** (probable): all structured fields decode
  coherently LE and the device consumes them natively;
- **load addresses** — the primary segments (`0x80010000`, `0x81600000`,
  `0x8FF00000`) plus segment destinations (`0x816B8B40`, `0x81EBC170`,
  `0x85D67400`, `0x9E000000`) are carried as rated candidates, not facts;
- **entry point** — *unresolved*: every payload segment is statistically
  uniform with instruction-prologue counts at chance level, so there is no
  plaintext code to locate an entry in until PHASE 04 decodes a segment;
- **OS** — **eCos** is an external lead only (hypothesis); zero OS strings
  exist in the image.

A 79-byte `LOADER` structure at `0x54A78` and the segment-table ends are exact
cross-anchors between PHASE 01's regions and the descriptor length fields.

## Verification

```sh
$ python3 tools/baseline.py verify
…
21/21 checks passed

$ python3 tools/scan_image verify
…
8/8 checks passed

$ python3 tools/platform_probe verify
…
31/31 checks passed

$ python3 -m unittest discover -s tests -v
Ran 123 tests … OK
```
