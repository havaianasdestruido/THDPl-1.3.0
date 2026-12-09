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
| **02** | Platform / executable-architecture identification | **complete** — see [`reports/platform-identification.md`](reports/platform-identification.md) |
| **03** | Candidate payload fingerprinting and carving | **complete** — see [`reports/signature-scan.md`](reports/signature-scan.md) and [`segments/manifest.csv`](segments/manifest.csv) |
| 04–10 | Decoding, disassembly, decompilation, reconstruction | not started |

## Why?

My main reason to make this is because i suspect that this firmware contain some kind of malicious payload inside it, specifically inside the "over-the-air update downloading" logic, which may inject backdoors into the device.

I also want to study how the hardware (such as the cable, ethernet, lcd buint-in display, etc.) talks with the software.

_Also, i plan on some day make a fork of OpenWrt for it..._

## Quick start

Requirements: Python 3.11+ (standard library only), GNU `make`, and the firmware
image at `bin/TroyHDPlatinum_v1_3_0.bin`. No network access is needed.

```sh
make init      # case tree + read-only evidence copy + baseline reports
make tooling   # record analysis tool versions
make verify    # re-check every baseline invariant (exit != 0 on drift)
make scan      # PHASE 01: region map (reports/region-map.{json,csv})
make verify01  # PHASE 01: re-check the region map invariants
make identify  # PHASE 02: platform analysis (reports/platform-evidence.json, platform-identification.md)
make verify02  # PHASE 02: re-check the platform invariants
make test      # run the test suite
make all       # init, tooling, verify, test
make phase01   # scan, verify01, test
make phase02   # identify, verify02, test
make phase03   # signature/entropy/string survey, carve mapped candidates, verify hashes, test
```

Then:

```sh
python3 tools/baseline.py status         # short summary of the case state
python3 tools/scan_image summary         # container summary (regions, descriptors, checks)
python3 tools/scan_image markers         # documented anchor offsets
python3 tools/scan_image regions         # byte-accurate region map
python3 tools/identify_platform candidates  # ISA/endian/load-address/entry-point table
python3 tools/identify_platform evidence    # the PHASE 02 evidence ledger
python3 tools/carve_segments scan            # PHASE 03 signature/entropy/string/transform fingerprint
python3 tools/carve_segments verify          # verify segments/raw/ against segments/manifest.csv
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

The platform is the **Sunplus SPHE15xx family** of DVB set-top-box SoCs
(probable; the six-byte `SPHE15` marker is family-scoped, so no exact chip is
asserted from it). The upgrade metadata (`demo_1500@sunmedia`,
`rom_net_upgrade.bin`) is the Sunplus/Sunmedia reference network-upgrade
template, also found in documented SPHE1502/SPHE1512 receivers whose manuals
name a **667 MHz MIPS 24KEc** core — making **MIPS32, little-endian** the
probable ISA, pending a decoded instruction stream.

The descriptor records' formerly unexplained fields read as **load address /
unpacked size** pairs: payloads load at `0x80010000`, `0x81600000` and
`0x8FF00000` — three non-overlapping windows that fit a 256 MiB KSEG0-style
DRAM map and match the documented 256 MB configuration.

The phase's pivotal result is negative and confirmed: the stored payloads are
**not raw ARM32 or MIPS32 code** in either endianness, and not framed by any
standard compressor (LZMA/xz/zlib/gzip/deflate/bzip2 all probed). A 16-byte
block structure (1,064 aligned repeats of one block, plus a 48-byte-stride
record table) covers the metadata regions and payload-1 — consistent with an
ECB-mode block cipher over structured plaintext. Decoding is PHASE 03; Ghidra
covers every ISA candidate (`MIPS:LE:32` primary) once code bytes exist.

## What PHASE 03 established

The full-image and mapped-range signature sweep found the `SPHE15` platform marker and `!BCV` trailer marker, but no validated standalone executable, archive, filesystem, image, audio/video, or database. The high-entropy areas remain ambiguous: entropy is not treated as evidence of encryption or compression. ASCII and UTF-16LE/BE strings, 4 KiB entropy windows, alignment, structured-range pointer heuristics, repeated 16-byte blocks, and finite byte/word-swap and XOR signature probes are recorded in [`reports/signature-scan.json`](reports/signature-scan.json).

Every non-padding/non-zero extent from the PHASE 01 map is copied unchanged into `segments/raw/`. [`segments/manifest.csv`](segments/manifest.csv) records source offset/length, transform, output size and SHA-256, and the validation method. The carves are raw slices, not decoded or format-identified files. Standard decompressor probes produced no independently validated payload; unsupported LZ4 and proprietary wrappers remain explicit gaps. See [`reports/signature-scan.md`](reports/signature-scan.md) and reproduce with `make phase03`.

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
19/19 checks passed

$ python3 -m unittest discover -s tests -v
Ran 134 tests … OK
```
