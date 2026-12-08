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
| **02** | Hardware and ISA identification | **complete** — see [`reports/platform-identification.md`](reports/platform-identification.md) |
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
make identify  # PHASE 02: platform + ISA candidates (reports/platform-*.{md,json})
make verify02  # PHASE 02: re-check platform invariants
make test      # run the test suite
make all       # init, tooling, verify, test
make phase01   # scan, verify01, test
make phase02   # identify, verify02, test
```

Then:

```sh
python3 tools/baseline.py status     # short summary of the case state
python3 tools/scan_image summary     # container summary (regions, descriptors, checks)
python3 tools/scan_image markers     # documented anchor offsets
python3 tools/scan_image regions     # byte-accurate region map
python3 tools/identify_platform summary  # ISA + memory candidates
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

The image is a **Sunplus SPHE-family container** (`SPHE15` at `0xCBA000`).
The six-byte marker alone does **not** name the exact SoC (SPHE1502 vs 1506
vs 1508 need board markings or a trusted loader log).

- **ISA lead:** MIPS32 little-endian (4KEc-class) is **probable** — Sunplus
  licensed MIPS32 4KEc in 2003, and the closest product listing (SPHE1506-based
  Medi@link receiver) explicitly states “32-bits MIPS”. The same guide conflict
  (SPHE1506 = ARM9) keeps **ARM** as a testable alternative; payload heuristics
  (ARM `AL` fraction 0.05–0.06 vs expected 0.60–0.75 for code) weigh against ARM
  for this image's high-entropy payloads but do not rule it out post-decryption.
- **Endianness:** container integers are **confirmed LE**; trailer CRC is **confirmed BE**;
  code endianness remains **unresolved** until a decoded payload shows instruction distribution.
- **Memory map:** header dwords at `0xCBA048` (`0x60000000`) and `0xCBA05C`
  (`0xB0000268`) look like load/I/O bases but stay **hypothesis** without a pointer
  dereference; no load address or entry point is fabricated.
- **OS:** eCos/Linux/ThreadX strings are absent at meaningful offsets; **bare-metal /
  proprietary RTOS is the cautious default**, while eCos remains a lead only
  (historical Sunmedia eCos speculation is not evidence for this binary).
- **Ghidra target:** try `MIPS:LE:32:default` (or `MIPS:LE:32:4Kc`) first; fallbacks
  are `MIPS:BE:32:default`, `ARM:LE:32:v7`, and a vendor-specific `Xtensa:LE:32`
  sleigh if documentation later names it.

## Verification

```sh
$ python3 tools/baseline.py verify
…
21/21 checks passed

$ python3 tools/scan_image verify
…
8/8 checks passed

$ python3 tools/identify_platform verify
…
11/11 checks passed

$ python3 -m unittest discover -s tests -v
Ran 120 tests … OK
```
