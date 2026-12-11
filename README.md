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
| **03** | Carve and fingerprint every candidate payload | **complete** — see [`reports/signature-scan.md`](reports/signature-scan.md) |
| **04** | Recover any compression, encryption or obfuscation layer | **complete** — see [`reports/transform-pipeline.md`](reports/transform-pipeline.md) |
| **05** | Executable-code inventory + disassembly project | **complete** — see [`reports/disassembly-report.md`](reports/disassembly-report.md) |
| **06** | Boot flow, runtime boundaries, module relationships | **complete (structural; code-level tasks blocked)** — see [`reports/boot-flow.md`](reports/boot-flow.md) |
| 07–10 | Decompilation, resources, validation, reconstruction | not started |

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
make carve     # PHASE 03: signature scan + segments/manifest.{csv,json} + segments/raw/*.bin
make verify03  # PHASE 03: re-check every carving invariant
make phase03   # carve, verify03, test
make decode    # PHASE 04: transform pipeline (reports/transform-pipeline.{json,md} + decoded/manifest.json)
make verify04  # PHASE 04: re-check every decode invariant
make phase04   # decode, verify04, test
make project05 # PHASE 05: executable map + report + analysis/firmware.gpr + disassembly/
make verify05  # PHASE 05: re-check every invariant (re-runs PHASE 04, audits the products)
make phase05   # decode, project05, verify05, test
make map06     # PHASE 06: boot flow, module map, xrefs, call-graph contract, runtime boundaries
make verify06  # PHASE 06: re-check every invariant (and audit the products)
make phase06   # decode, project05, map06, verify06, test
```

Then:

```sh
python3 tools/baseline.py status         # short summary of the case state
python3 tools/scan_image summary         # container summary (regions, descriptors, checks)
python3 tools/scan_image markers         # documented anchor offsets
python3 tools/scan_image regions         # byte-accurate region map
python3 tools/identify_platform candidates  # ISA/endian/load-address/entry-point table
python3 tools/identify_platform evidence    # the PHASE 02 evidence ledger
python3 tools/carve_segments manifest     # the PHASE 03 carving manifest
python3 tools/carve_segments segments     # carved segments with entropy/chi2
python3 tools/carve_segments summary      # carving summary (JSON)
python3 tools/decode_payloads regions     # PHASE 04: per-region transform verdicts + blockers
python3 tools/decode_payloads digests     # PHASE 04: checksum battery over the digest fields
python3 tools/decode_payloads keys        # PHASE 04: key-hunt candidates, oracles, hits
python3 tools/build_disassembly regions   # PHASE 05: per-region code/data table
python3 tools/build_disassembly census    # PHASE 05: exact-mask anchor census
python3 tools/build_disassembly blocks    # PHASE 05: memory blocks of the project
python3 tools/build_disassembly listing mips  # PHASE 05: disassemble a control module
python3 tools/build_disassembly summary   # PHASE 05: summary (JSON)
python3 tools/map_bootflow boot       # PHASE 06: boot stages + edges
python3 tools/map_bootflow modules    # PHASE 06: module map (--json for data)
python3 tools/map_bootflow xrefs      # PHASE 06: cross-reference export
python3 tools/map_bootflow graph      # PHASE 06: structural boot graph as DOT
python3 tools/map_bootflow coverage   # PHASE 06: task/blockers ledger
python3 tools/map_bootflow strings    # PHASE 06: upgrade metadata + reference census
python3 tools/map_bootflow summary    # PHASE 06: summary (JSON)
```

## Layout

```text
bin/                  supplied firmware image (immutable evidence, tracked)
evidence/             expectations record, manifest, read-only image copy (copy is ignored)
tools/                scanners, parsers, carvers, decoders (start with baseline.py)
reports/              phase reports, digests, provenance, analysis log
segments/raw/         carved bytes before transforms (regenerated by `make carve`; ignored by Git)
decoded/              validated decoded outputs + tracked manifest.json (regenerated by `make decode`; outputs ignored by Git)
analysis/             disassembler project (firmware.gpr), memory map, boot graph,
                      xrefs, call-graph contract, runtime boundaries
disassembly/          instruction listings, index and address maps
decompilation/        auto/ (tool output) and reviewed/ (manual review)
resources/            extracted assets and data tables
reconstruction/       reconstructed source-level tree (src/, include/)
docs/                 project-format documentation (disassembly project, runtime boundaries)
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
ECB-mode block cipher over structured plaintext. Decoding is PHASE 04; Ghidra
covers every ISA candidate (`MIPS:LE:32` primary) once code bytes exist.

## What PHASE 03 established

Every candidate payload is now either carved or documented as a non-carve, and
the container's **payload directory** is parsed — the descriptor sub-entry
tables PHASE 01 only skimmed:

- **Seven declared payloads**, not three. Each descriptor record carries a
  table of `0x1C`-byte entries at `+0x20`; they declare `mid-payload`
  (`0x3BC00`), `bulk-tail` (`0x1FE000`), `pre-header` (`0xCB9000`) and the
  `SPHE15` header area (`0xCBA000`). Together with the three header payloads
  these are exactly the ranges PHASE 01 left `unresolved`.
- **Sixteen sections carved raw** into `segments/manifest.csv` and
  `segments/raw/` (transform `none`, verbatim slices, round-trip hash checked).
  Boundaries come from descriptor geometry, erased-flash padding runs, or a
  plaintext record tag — never from a guessed length. Constant fill between
  sections is documented as non-carves instead of being carved again.
- **Load-window arithmetic corroborates the LMA reading**: `bulk-tail` ends at
  `0x85D67400`, exactly where `pre-header` starts loading. Six windows are
  pairwise disjoint inside a 256 MiB KSEG0-style map; the `SPHE15` window
  (`0x9E000000`) is the documented outlier and stays a hypothesis.
- **The encoding negatives are now breadth-first and confirmed**: zero hits for
  every 4+ byte standard magic (ELF, uImage, SquashFS, UBIFS, CramFS, ZIP, RAR,
  7z, tar, xz, LZ4, zstd, images, PDF) over the whole image; all 96 decoder
  probes fail or are accidental short decodes; and no single-byte XOR key,
  word swap or PATTERN_A/B repeating XOR reveals text.
- **Block structure splits the payloads in two**: `head-block-2`,
  `config-area`, `payload-1` and `pre-header` carry dozens-to-hundreds of
  repeated 16-byte blocks; `payload-2`, `mid-payload`, `payload-3` and
  `bulk-tail` carry none. Entropy alone is never used to call anything
  encrypted.
- **Still unresolved, and said so**: the digest algorithm behind the header
  `+0x00` / sub-entry `+0x08` fields (no standard checksum matches, so carving
  is validated by geometry instead), the semantics of the `SPHE15` load
  address, the two empty slots that carry stale-looking digests, and the whole
  pre-descriptor head/config area, which no descriptor covers.

## What PHASE 04 established

The transform pipeline is now determined for every region — with **zero
decoded regions** and an explicit, precise blocker for each encoded one
([`reports/transform-pipeline.md`](reports/transform-pipeline.md)):

- **Seven regions are stored as plaintext** — the three descriptor records,
  the LOADER record, the metadata block, the SPHE15 header area and the
  trailer — and the trailer's CRC-32 over `[0x0, size-16)` verifies
  (`0x53EF35DD`), the image's one validated checksum layer.
- **Four regions are an ECB-like 16-byte block cipher** (head-block-2,
  config-area, payload-1, pre-header): runs of up to 571 identical blocks
  rule out CBC/stream modes, PATTERN_A appears in all four, and the
  per-position uniformity test excludes the whole affine (XOR/add/multiply)
  family. The cipher family is *probable* (AES per the datasheet), not
  confirmed — no key hit exists to confirm it with.
- **Five regions carry an undetermined encoding** — rejected by nine
  decoder families at up to 64 start offsets (5,183 probes scored against
  the declared-size oracle), by the affine family and by word-swap probes.
- **The descriptor digest fields stay unresolved**: 496 checksum trials
  across seven fields produce zero 32-bit matches (a random 32-bit hit over
  that many trials is ≈1e-4); the fields most plausibly cover the unpacked
  bytes this phase cannot produce.
- **The key is not in the image**: 6,829 candidate keys (plaintext windows
  plus endian variants, string/artifact derivations, defaults) × AES-128,
  AES-256 and SM4 miss every oracle — PATTERN_A zero-image with structural
  confirmation, standalone zero-image, post-whitening, and the public TrID
  boot-code pairs. A planted-key positive control proves the oracles work,
  so the negative is meaningful.
- **No second sample or packer is reachable** on the hosts this project may
  use (every search is logged in §8 of the report), so differential
  analysis against v1.2.9 remains blocked with a stated requirement.

## What PHASE 05 established

PHASE 05's question — *where is the executable code, and can a disassembler
open it?* — has a **negative** answer for the firmware and a **positive** one
for the tooling ([`reports/disassembly-report.md`](reports/disassembly-report.md)):

- **No stored region is executable code.** A census of **3,289,531** words
  against exact-mask instruction anchors — run in four byte orders — finds
  **zero** `jr $ra` / `eret` / `syscall` MIPS anchors and **zero** `bx lr` /
  `mov pc, lr` ARM anchors, and **zero** function-prologue windows. At this
  scale the chance expectation is ~0.002 exact hits; a real MIPS module would
  have thousands. The nine encoded regions therefore stay **blocked** and are
  never disassembled.
- **Both ISA candidates now have a verified, in-repo decoder.** 20 hand-assembled
  MIPS32 vectors and 11 ARM32 vectors pass, and each decoder is exercised on a
  synthetic control module (prologue → call → loop → epilogue) written by hand,
  so a "decoder finds nothing" result cannot be a broken-decoder artefact. The
  decoders are cross-checked against `capstone` automatically when it is
  installed (the suite never requires it).
- **A complete, importable disassembly project exists** —
  [`analysis/firmware.gpr`](analysis/firmware.gpr) + `analysis/memory-map.json`:
  `MIPS:LE:32:default`, 16 memory blocks, one per carved region, each with its
  file offset, address, length, permissions and PHASE 04 verdict. Seven blocks
  use descriptor load addresses (probable); nine use a synthetic
  `0xE0000000` navigation window (hypothesis). **Every encoded block is
  `raw_only` and read-only**, so nobody can disassemble ciphertext by
  accident. Format and Ghidra import steps:
  [`docs/disassembly-project.md`](docs/disassembly-project.md).
- **The Ghidra limitation is recorded, not hidden**: no Ghidra/rizin/
  radare2/MIPS-capable `objdump` exists on the analysis host, so the project is
  the deterministic JSON form with the full Ghidra import settings, not a
  binary `.gpr`.
- **`make verify05` re-runs PHASE 04** (all its oracles) and audits every
  committed product for staleness, so the verdicts the scan consumes can never
  silently drift from the image. 28/28 checks pass.
- When a PHASE 04 blocker clears, `make project05` flips that region to
  `listed`/`rx` and writes its listing — no code change needed.

## What PHASE 06 established

PHASE 06 separates what the bytes *do* describe — the firmware's assembly —
from what they cannot describe yet — its behaviour
([`reports/boot-flow.md`](reports/boot-flow.md),
[`reports/module-map.md`](reports/module-map.md),
[`docs/runtime-boundaries.md`](docs/runtime-boundaries.md)):

- **The image's assembly is fully accounted for.** Three linked descriptor
  records plus 82 sub-entry slots declare **seven loadable payloads** (three
  header, four sub-entry), each with a stored offset/length, a load address,
  an unpacked size, an entry type and an unverified digest. All **16 carved
  sections** are classified: seven declared payloads, six container
  structures and three blocks bounded only by constant runs.
- **Runtime placement is mapped.** Six declared windows are pairwise disjoint
  inside a 256 MiB KSEG0-style DRAM view; `0x81EBC170 + 0x3EAB290 ==
  0x85D67400` makes bulk-tail and pre-header exactly adjacent. The SPHE15
  header window at `0x9E000000` is the one out-of-map anomaly and is treated
  as flash-resident metadata (hypothesis). Gaps and physical aliases are in
  `analysis/runtime-boundaries.json`.
- **51 explicit cross-references** are exported in `analysis/xrefs.json`:
  descriptor fields, LOADER pointers to records 1 and 3, the geometric
  `0x00C3A000` length relation, duplicate build stamp / parameter fragment /
  metadata block, verified CRC coverage and the exact load adjacency.
  `analysis/boot-graph.json` (also `.dot`) is a 10-stage / 11-edge
  **structural** graph with dashed unresolved transitions.
- **The function call graph is correctly empty.**
  `analysis/call-graph.json` has `status: blocked`, zero function nodes and
  zero call edges. No startup or exception code, entry point, OS/RTOS,
  scheduler, driver, library, global state, function-pointer table or
  hardware-register map can be claimed from encoded bytes; all ten
  receiver-function categories are listed as unresolved (two are `data-only`).
- **The upgrade strings stay data, not a backdoor finding.** Two
  byte-identical 75-byte `0x004B`-prefixed TFTP/Sunmedia blocks are present,
  and **zero** little-endian dword references to any recorded
  block/prefix/string/context offset exist in the image. Because the
  payloads are still encoded, this does *not* prove they are unused — all
  four candidate roles (boot parameter, credentials, diagnostics, unused)
  are unresolved, and no claim is made about a reachable host or a live
  credential. This is exactly where the OTA-update question is blocked.
- **A 16-task coverage ledger** (`reports/boot-flow-coverage.csv`) records
  every PHASE 06 objective with status, confidence, evidence IDs, blocker
  and the precise requirement. `make verify06` re-derives 26 invariants
  (37 including product audits) and re-hashes every PHASE 04 verdict against
  its image slice. PHASE 07 stays blocked until one payload's transform
  (vendor unpacker, key, or exact-hardware differential sample) is recovered.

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

$ python3 tools/carve_segments verify
…
14/14 checks passed

$ python3 tools/decode_payloads verify
…
16/16 checks passed

$ python3 tools/build_disassembly verify
…
28/28 checks passed     # deep: re-runs PHASE 04 and audits every product

$ python3 tools/map_bootflow verify
…
37/37 checks passed     # 26 invariants + 11 byte-for-byte product audits

$ python3 -m unittest discover -s tests -v
Ran 397 tests … OK (1 optional capstone cross-check skipped)
```
