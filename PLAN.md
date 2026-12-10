# Troy HD Platinum v1.3.0 — Firmware Reverse-Engineering Plan

**Target:** `TroyHDPlatinum_v1_3_0.bin`  
**Repository input location:** The firmware image is expected at `bin/TroyHDPlatinum_v1_3_0.bin`, relative to the repository root. All scripts and commands in this plan must resolve the image from that location (or explicitly support a configurable path), must not depend on a machine-specific absolute path, and must treat the input as read-only. If the file is missing, the tooling must stop with a clear error instead of silently using another file.
**Plan range:** PHASE 00–PHASE 10  
**End goal:** identify every component in the image, recover/decode every executable region that can be recovered, decompile the machine code to reviewable source-level representations, and reconstruct a functionally equivalent source tree with tests and reproducible tooling.

> **Important distinction:** a binary can usually be decompiled into C-like pseudocode, but a stripped firmware image does not contain enough information to recreate the exact original source text, comments, variable names, file layout, or build system. Exact original-source recovery is only claimable if the source, debug/symbol data, or a matching source/build artifact is found. This plan therefore aims for complete *source-level reconstruction* and records any differences between reconstructed and original source as an explicit limitation—not as a silently satisfied requirement.

> **Important note:** Use multiple git commits on your PRs so its easier to distinguish changes/patches. 

## Current findings from the attached file

These findings are observations from the supplied bytes. Interpretations marked **hypothesis** must be validated during the phases below.

| Item | Observation | Confidence / implication |
|---|---|---|
| File size | `13,352,976` bytes; `0xCBC010`; approximately `12.734 MiB` | Confirmed. The size matches the public listing's roughly 12.73 MB for version 1.3.0. |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | Confirmed baseline hash; never overwrite the evidence copy. |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | Confirmed baseline hash; useful for comparison, not a security guarantee. |
| Vendor/platform marker | ASCII `SPHE15` at offset `0xCBA000` | Confirmed marker. It strongly points toward the Sunplus SPHE family, but does not alone identify the exact SoC, CPU ISA, endianness, or operating system. |
| Header-like field | Bytes at `0xCBA00C` are `00 A0 C3 00`; interpreted as little-endian, the value is `0x00C3A000` | Confirmed byte sequence; **hypothesis:** it is a payload length or region-size field because `0xCBA000 - 0x80000 = 0xC3A000`. Validate the field semantics before using it in an extractor. |
| Upgrade metadata | At `0x7F01E`: `tftp://cdtftp01/user name/rom_net_upgrade.bin`; followed by `demo_1500` and `demo_1500@sunmedia`. A similar sequence appears beginning at `0xCBA102`. | Confirmed strings. These are useful anchors for the boot/upgrade-format investigation; do not assume the hostname is reachable or that the tokens are live credentials. |
| Erased/padding-like space | A run of `0xFF` bytes begins at `0x54AF8` and ends immediately before offset `0x7F01C`; the 4 KiB region `0xCBB000–0xCBBFFF` is also all `0xFF`. Zero-filled regions also occur. | Confirmed. Likely reserved/erased/padding regions, but offsets must be checked against the actual format before classifying them as unused. |
| Trailer | At `0xCBC000`, the final 16 bytes are eight zero bytes followed by `21 42 43 56 53 EF 35 DD` (ASCII begins `!BCVS`). | Confirmed bytes; purpose unknown. Treat as a possible footer/check value until decoded. |
| Standard signatures | Initial scan did not find a valid `7F 45 4C 46` ELF header or obvious standard `uImage`, SquashFS, UBIFS, JFFS2, ZIP, gzip, or other common container signatures. The ASCII substring `ELF` appears without the full ELF magic. | Preliminary negative result only. Payloads may use proprietary headers, nonstandard compression, encryption/obfuscation, or raw machine code. |
| Firmware release context | A public update page lists Troy HD Platinum v1.3.0 as 12.73 MB dated 2025-03-26. An older v1.1.9 listing describes the same product family as receiver firmware/flash content. | Helpful external context, not proof of the attached file's internal format. See References. |

### Initial working model — not yet a decoded map

The `SPHE15` marker plus the repeated Sunmedia-labelled upgrade string make a Sunplus-family firmware format a strong lead. The `0x00C3A000` field lining up with a candidate region beginning at `0x80000` is worth testing first. However, the exact chipset (for example, a specific SPHE150x model), instruction set, load addresses, entry point, compression/encryption scheme, and RTOS remain **unconfirmed**. A historical discussion links similar Sunmedia strings to older SPHE-based receivers and speculates about eCos, but that is evidence about another device, not proof that this v1.3.0 image uses eCos.

## Operating rules

1. Keep the attached file immutable. Perform analysis on copies and record the input/output hashes of every transformation.
2. Never flash, patch, or write an experimental image to a receiver during static-analysis phases. A wrong image or reconstructed header can permanently disable hardware.
3. Never label a byte range “decrypted,” “decompressed,” “code,” or “filesystem” until a check such as a validated header, checksum, successful decoder, known instruction flow, or cross-version comparison supports that label.
4. Maintain an **evidence ledger**: file offset, byte range, observation, hypothesis, confidence, tool/version, and how to reproduce the finding.
5. Preserve unknowns instead of inventing certainty. A final report must distinguish *confirmed*, *probable*, and *unresolved* results.

---

## PHASE 00 — Preserve the evidence and establish a baseline

**Objective:** ensure every later conclusion can be traced to the original file.

**Tasks**

- Store the original under a read-only/evidence path and create a separate working copy.
- Recalculate SHA-256 and MD5; verify they match the values in the table above.
- Record exact size, modification time as supplied by the environment, and the file's external provenance/download URL if known.
- Create a case directory such as `evidence/`, `reports/`, `segments/`, `decoded/`, `disassembly/`, `decompilation/`, `reconstruction/`, and `tests/`.
- Record tool versions and commands for every operation (e.g., `file`, `strings`, byte-signature scanners, `binwalk` or equivalents, Ghidra/Rizin, and custom scripts).

**Deliverables**

- `reports/baseline.md`
- `reports/hashes.txt`
- Immutable evidence copy and a reproducible analysis log

**Exit criteria**

- The byte count and SHA-256 match the supplied artifact.
- Every generated file can be traced to the input hash and a documented command/script.

## PHASE 01 — Parse the container and produce a byte-accurate region map

**Status: complete.** See [`reports/container-format.md`](reports/container-format.md)
for the result and the evidence, `reports/region-map.{json,csv}` for the machine-readable
map, and `tools/scan_image` for the scanner. Reproduce with `make phase01`.

Findings from this phase (all re-derived from the bytes, none assumed):

- the image is a **vendor container**: three flash-sector-aligned descriptor records
  (`0x10000`, `0x26400`, `0x80000`) each declare the absolute offset and length of a
  payload, linked by a next-record pointer terminated by `0`;
- the `SPHE15` header at `0xCBA000` is the platform header; its dword at `+0x0C`
  (`0x00C3A000`) is exactly the length of `[0x80000, 0xCBA000)`, so the plan's
  hypothesis holds *geometrically*, but no checksum corroborates the field, so its
  semantics are recorded as **probable**, not confirmed;
- the final 16 bytes are `8 × 00` + `!BCV` + a **big-endian CRC-32 that verifies over
  every preceding byte**; the `S` in the plan's `!BCVS` reading is the first CRC byte
  `0x53`, not part of the magic;
- the two metadata string blocks are byte-identical and both carry a `0x004B` length
  prefix, but the dwords before them differ, so they are not byte-identical records;
- no standard container signature exists at a meaningful offset, and payload content is
  deliberately left **unresolved** for PHASE 03/04.

> **Superseded in part by PHASE 04:** PHASE 01 tested only zlib CRC-32, Adler-32 and
> sums. PHASE 04 (`reports/transform-pipeline.md`) proves `SPHE15+0x08 = 0x29644D21`
> is **CRC-32/MPEG-2** over `[0x80000, 0xCBA000)`, upgrading `SPHE15+0x0C`
> (`0x00C3A000`) from *probable* to **confirmed**; it also solves `SPHE15+0xFC`
> (`0xDB1E7B0A`) and unaligned `LOADER+0x0E` / `+0x12`, and fixes the metadata
> length-prefix read (`0x004B` at `start-2`, preceding dword at `start-6`).

**Objective (as planned):** determine whether the file is a vendor container, an update package, a partial flash image, or a concatenation of sections.

**Tasks**

- Build a small read-only parser/scanner that reports offsets for `SPHE15`, all copies of the upgrade strings, all suspected header/footer markers, and every long run of `0x00`/`0xFF`.
- Decode candidate length, offset, version, timestamp, checksum, and flags fields around `0xCBA000`; test both endian interpretations where justified.
- Specifically test whether the value at `0xCBA00C` (`0x00C3A000` when read little-endian) means the length of a region beginning at `0x80000`. Do not hard-code that interpretation until other fields and bounds agree.
- Map aligned boundaries (16 bytes, 512 bytes, 4 KiB, 64 KiB) and identify repeated tables or block headers.
- Compare the two metadata regions around `0x7F01E` and `0xCBA102` field by field. They are not assumed to be byte-identical copies.
- Identify how the final `!BCVS`-like bytes relate to the possible length field and any candidate checksums.
- Produce a visual region map of the whole file, including padding and zero/`0xFF` runs, and keep the map in machine-readable JSON/CSV as well as Markdown.

**Deliverables**

- `tools/scan_image` or an equivalent documented scanner
- `reports/region-map.csv`, `reports/region-map.json`, `reports/container-format.md`

**Exit criteria**

- Every file offset belongs to a documented range, even when the range is labelled unknown.
- Candidate header fields have explicit tests and confidence levels; the parser does not silently assume the size field's meaning.

## PHASE 02 — Identify the exact hardware and executable architecture

**Status: complete.** See [`reports/platform-identification.md`](reports/platform-identification.md)
for the result and the evidence, `reports/platform-evidence.json` for the machine-readable
candidate table and evidence ledger, and `tools/identify_platform` for the scanner.
Reproduce with `make phase02`.

Findings from this phase (each with cited evidence and a confidence rating):

- the platform is the **Sunplus SPHE15xx family** (probable): the `demo_1500@sunmedia`
  / `rom_net_upgrade.bin` upgrade metadata is the Sunplus/Sunmedia reference
  network-upgrade template, also found in documented SPHE1502/SPHE1512 receivers;
- the CPU is **MIPS32 24KE-class, little-endian** (probable from family documentation —
  SPHE1512 is documented as a 667 MHz MIPS 24KEc; the payloads themselves are encoded,
  so no instruction-level confirmation exists yet);
- the descriptor `field_18`/`field_1c` pair reads as **load address / unpacked size**
  (probable): three non-overlapping windows at `0x80010000`, `0x81600000` and
  `0x8FF00000`, consistent with a 256 MiB KSEG0-style DRAM map and the Sunplus
  LMA/LMA_SIZE tooling convention;
- the stored payloads are **not raw ARM32 or MIPS32 code** in either endianness or
  byte-swap (confirmed negative), and they are not framed by any standard compressor
  (confirmed negative); a 16-byte block structure (1,064 aligned repeats of one block)
  covers the metadata regions and payload-1 — consistent with an ECB-mode block
  cipher over structured plaintext (hypothesis);
- exact SoC, entry point and OS/RTOS stay **unresolved** by evidence discipline;
  Ghidra covers every candidate (MIPS:LE:32 primary) once PHASE 03 decodes a payload.

**Objective:** determine which disassembler and runtime model are valid for this firmware.

**Tasks**

- Treat `SPHE15` as a Sunplus-family clue, not a complete chip identifier. Search for board IDs, revision strings, known-good dumps, service manuals, tool output, or hardware markings that identify the specific receiver board and SoC.
- Compare only firmware for the exact Troy HD Platinum hardware revision wherever possible; do not combine unrelated Troy variants or other Sunplus models as if they were interchangeable.
- Investigate the known `demo_1500@sunmedia` and `rom_net_upgrade.bin` markers against public Sunplus firmware research. Use historical reports as leads, not proof of the operating system or CPU.
- Determine CPU family/ISA, instruction width, endianness, memory map, ROM/RAM layout, likely load address, and entry point from validated metadata, boot logs, a trusted matching loader, or high-confidence instruction analysis.
- Establish whether the target is a conventional CPU with a supported Ghidra processor module or a vendor-specific architecture requiring a custom language/disassembler.
- Investigate possible OS/RTOS indicators (eCos, Linux, proprietary RTOS, or a bare-metal/application image) only after finding direct evidence such as signatures, strings, system-call patterns, runtime structures, or known library fingerprints.

**Deliverables**

- `reports/platform-identification.md`
- A table of ISA/endian/load-address/entry-point candidates with supporting evidence

**Exit criteria**

- Every architecture decision used by the disassembler has a cited reason and confidence rating.
- No exact SoC, OS, or ABI is asserted solely from the six-byte `SPHE15` text marker.

## PHASE 03 — Carve and fingerprint every candidate payload

**Status: complete.** See [`reports/signature-scan.md`](reports/signature-scan.md)
and `reports/signature-scan.json`, `segments/manifest.{csv,json}` (+ regenerable
`segments/raw/*.bin`), and `tools/carve_segments` (`tools/thdpl/carve.py`).
Reproduce with `make phase03`.

Findings from this phase (all re-derived from the bytes):

- **seven declared payloads**, not three: the `0x1C`-byte sub-entry tables at each
  descriptor `+0x20` add `mid-payload` (`0x3BC00`), `bulk-tail` (`0x1FE000`),
  `pre-header` (`0xCB9000`) and `sphe-header-area` (`0xCBA000`);
- **16 sections carved raw** with verbatim round-trip hashes; constant `00`/`FF`
  runs are documented non-carves, never carved as payloads;
- `bulk-tail`'s load window ends at `0x85D67400`, exactly `pre-header`'s LMA;
- breadth-first negatives: no 4+ byte standard magic, no accepting decoder out
  of 96 probes, and no single-byte XOR / swap / `PATTERN_A`-XOR text recovery;
- block structure splits `head-block-2` / `config-area` / `payload-1` /
  `pre-header` (dozens–hundreds of repeated 16 B blocks) from `payload-2` /
  `mid-payload` / `payload-3` / `bulk-tail` (0–1 repeats);
- per-entry `+0x00` / `+0x08` digests remain unresolved, so carving is validated
  by container geometry rather than a guessed checksum.

**Objective:** discover embedded executables, compressed blocks, resources, configuration sections, and proprietary subcontainers.

**Tasks**

- Run a full signature sweep over the whole file and each mapped candidate range; include standard archive, filesystem, executable, image, audio/video, and compression signatures.
- Use multiple independent methods: signature scanning, entropy windows, `strings` in ASCII and UTF-16, alignment analysis, pointer/offset heuristics, and comparisons to known Sunplus image layouts.
- Treat high entropy as ambiguous: it can come from compression, encryption, encoded tables, or data. Do not infer encryption from entropy alone.
- Test plausible algorithms such as LZMA/LZMA-alone, gzip/zlib, bzip2, LZ4, custom block compression, byte/word swaps, XOR transforms, and vendor-specific wrappers against candidate regions. Log every attempted decoder and its result.
- Carve sections only on justified boundaries. Keep a manifest with source offset, source length, transform, output size, output hash, and validation method for each carved file.
- Re-scan every successful output recursively for nested sections or embedded executables.

**Deliverables**

- `reports/signature-scan.md`
- `tools/carve_segments` and a `segments/manifest.csv`
- Raw, untouched carved segments in `segments/raw/`

**Exit criteria**

- Every plausible section is either successfully carved or documented with the reason extraction remains unresolved.
- No carved output is accepted solely because a decoder produced bytes; it must pass an integrity or structural test.

## PHASE 04 — Recover any compression, encryption, or obfuscation layer

**Status: complete (container integrity solved; protected payloads explicitly blocked).**
See [`reports/transform-pipeline.md`](reports/transform-pipeline.md) and
`reports/transform-pipeline.json`, `decoded/manifest.{csv,json}` (+ four
CRC-authenticated identity slices in `decoded/verified/`, 471 bytes total), and
`tools/decode_payloads` (`tools/thdpl/transform.py`, stdlib only, 16 checks).
Reproduce with `make phase04`; verify with `make verify04`.

Findings from this phase (each re-derived and confidence-labelled):

- **four container CRCs verified:** `SPHE15+0x08 = 0x29644D21` over
  `[0x80000, 0xCBA000)`, `SPHE15+0xFC = 0xDB1E7B0A` over `SPHE15[0x00:0xFC)`, and
  unaligned `LOADER+0x0E = 0x358E66DF` over `[0x26400, 0x54A78)` are all
  **CRC-32/MPEG-2** (`0x04C11DB7`, non-reflected, `init=0xFFFFFFFF`, `xorout=0`,
  LE), with lengths `SPHE15+0x0C = 0x00C3A000` (upgraded **probable → confirmed**)
  and unaligned `LOADER+0x12 = 0x0002E678`; `!BCV` remains big-endian CRC-32/zlib
  `0x53EF35DD` over `[0, 0xCBC000)`. The `LOADER` and `SPHE15` region spans are
  disjoint and ordered, both inside `!BCV`; no writer/re-sealer exists;
- **cross-vendor SDK corroboration:** both `SPHE15` CRCs also verify on a public
  unencrypted Echolink 1506A image, whose MIPS32-LE upgrader code confirms the
  MPEG-2 CRC routine, `lwl/lwr` `+0xFC` check, `LOADER` scan, `u16 + 3 strings`
  parser and `0x1C` sub-entry stride (format lead only; never a Troy key source);
- **shared 16-byte deterministic layer:** 72 non-pad 16 B blocks (71 excluding
  `PATTERN_A`) repeat across `head-block-2`, `config-area`, `payload-1` and
  `pre-header[0:0x400]`; zero 8-byte halves recombine with multiple partners;
  `pre-header[+0x30:+0x400]` holds 61 `PATTERN_A` blocks where the plain SDK
  pre-header holds 61 zero blocks (`PATTERN_A = E(0^16)`, probable). Key and
  exact mode stay **unresolved** (28,096 candidate keys × 7 lane orders: 0 hits);
- **keyless unwrap negatives:** all four compressed-ratio payloads fail stock
  LZMA-Alone (EOS + exact size), 144 known-header cases / 2,592 model evaluations
  (direct, byte-affine LCG, u32 LCG, standard LCGs, `xorshift32`) give 0 hits,
  and lag-XOR/subtract shows no entropy collapse;
- **no unvalidated decode:** **0 of 9** protected regions (**0 of 7** declared
  payloads) are emitted as decoded; 13 blockers record each exact requirement
  and acceptance oracle, including the 5 non-zero per-entry digests (2 declared
  slots store `0`), and the same-board v1.2.9 sample whose official URL is known
  but blocked by sandbox TLS egress (`--reference` / `diff` handles local
  `.bin`/`.zip` with `--reference-kind same-board`).

**Objective:** convert protected payloads into their actual bytes before disassembly.

**Tasks**

- Determine separately for each region whether it is compressed, encrypted, XOR-transformed, word-swapped, checksummed, or left as raw machine code. Multiple layers may coexist.
- Seek matching official/older versions (especially v1.2.9 and v1.3.0, and other versions confirmed to target the same board) and compute byte-level diffs. Shared plaintext, changed blocks, and stable metadata may reveal the format.
- Use known plaintext carefully. The visible TFTP/Sunmedia strings, header magic, and confirmed file signatures can support key/transform tests, but random trial-and-error without a validation oracle is not evidence.
- Identify checksum/hash algorithms by validating them across independent fields or matching firmware versions. Preserve cryptographic signatures and do not forge or bypass them merely to make a modified image appear valid.
- If keys or a decoder are only available in an official updater/service tool, study that tool offline and document each transform and its input/output contract.
- If a proprietary or encrypted payload cannot be decoded due to missing keys, record the exact blocker and continue reverse engineering any accessible regions rather than pretending that inaccessible code has been decompiled.

**Deliverables**

- `tools/decode_payloads`
- `reports/transform-pipeline.md`
- For each decoded region: input/output hashes, decoder parameters, and validation results

**Exit criteria**

- Every claimed decoded region has a reproducible transform and passes a meaningful validation check.
- All inaccessible encrypted regions are explicitly listed, with the remaining requirement stated precisely (e.g., missing key, unsupported transform, absent matching sample).

## PHASE 05 — Inventory executable code and establish a correct disassembly project

**Objective:** find all machine-code regions and decode them with the correct processor model.

**Tasks**

- Re-scan the decoded/carved outputs for executable signatures. For raw code, use the architecture and memory-map findings from PHASE 02 rather than guessing from the file extension.
- Identify vectors, entry points, jump tables, interrupt/service tables, literal pools, relocation information, and candidate function boundaries.
- Create a Ghidra project (or equivalent) with explicit base addresses, memory blocks, permissions, endianness, processor variant, and any custom loader needed for this image.
- Cross-check disassembly quality using several anchors: references to known strings, valid branch targets, plausible prologues/epilogues, tables of pointers, and consistent control flow.
- Separate code from constants, compressed data, graphics, and padding. Preserve both file offsets and virtual/runtime addresses in a mapping table.
- If the architecture is not supported, first build/test a minimal disassembler or processor-language module on known instruction examples before scaling it to the full image.

**Deliverables**

- `analysis/firmware.gpr` (or an equivalent project)
- `reports/executable-map.csv`
- `disassembly/` output with file-offset/address mappings

**Exit criteria**

- Every candidate code range has a confirmed or explicitly provisional ISA and address mapping.
- The disassembler does not treat large data/resource areas as code without evidence.

## PHASE 06 — Reconstruct boot flow, operating-system/runtime boundaries, and module relationships

**Objective:** establish what each executable component does and how the whole firmware is assembled.

**Tasks**

- Locate startup/initialization code, exception and interrupt handling, memory setup, drivers, scheduler/runtime initialization (if any), and application entry points.
- Determine whether the image contains a bootloader plus one main application, multiple independently loaded modules, firmware/resource partitions, or a more complex structure.
- Identify candidate modules for receiver functions such as tuner/demodulator control, transport-stream processing, audio/video, UI, remote control, storage, networking, update/recovery, and configuration. These are categories to investigate, not guaranteed components.
- Build call graphs and data-flow maps from discovered entry points. Trace references to the strings around `rom_net_upgrade.bin` and `demo_1500@sunmedia` to determine whether they are boot parameters, download credentials, diagnostics, or unused data.
- Fingerprint common libraries and RTOS services only when patterns or references support the attribution. Distinguish code from third-party library code and vendor application code.
- Document global state, major structures, function-pointer tables, hardware registers, and inter-module interfaces as understanding grows.

**Deliverables**

- `reports/boot-flow.md`
- `reports/module-map.md`
- Call graphs, cross-reference exports, and memory-map documentation

**Exit criteria**

- Major entry points and module boundaries are accounted for.
- Important firmware-update, startup, and failure/recovery paths are mapped or individually listed as unresolved.

## PHASE 07 — Decompile and annotate the executable code

**Objective:** convert every recoverable executable region into a reviewable source-level representation.

**Tasks**

- Run automatic decompilation on all confirmed functions, then manually correct control flow and data types using cross-references, call graphs, known ABI rules, and runtime evidence.
- Rename functions and variables only when evidence supports the name. Use neutral names such as `sub_<address>` for unknowns and document the reason for every semantic label.
- Recover function signatures, structures, enums, constants, arrays, state machines, and relevant hardware-register definitions.
- Detect and resolve false function starts, overlapping code/data, jump-table errors, compiler idioms, and architecture-specific delay slots or instruction quirks if applicable.
- Track coverage as counts and byte ranges: total executable bytes, decoded instruction bytes, identified functions, decompiled functions, unresolved control-flow edges, and manually reviewed functions.
- Compare matching functions across firmware versions to identify changes and to improve names/types, while keeping version-specific behavior separate.
- Export clean C-like pseudocode or reconstructed source modules with stable addresses in comments so every function can be mapped back to the binary.

**Deliverables**

- `decompilation/auto/` and `decompilation/reviewed/`
- `reports/decompilation-coverage.csv`
- `reports/unresolved-functions.md`

**Exit criteria**

- Every confirmed executable range is decompiled or individually documented as blocked, with the exact reason.
- All automatically generated output is labelled as pseudocode until it has been reviewed; no claim of compilable C is made without compiling it.

## PHASE 08 — Recover resources, constants, configuration, and protocols

**Objective:** restore the non-code inputs required to understand the firmware as a whole.

**Tasks**

- Extract and identify logos, icons, fonts, UI strings, tables, audio/video assets, menus, locale data, default configuration, protocol constants, and any embedded update metadata.
- Find resource indexes, offsets, sizes, checksums, compression wrappers, palettes, and custom image/audio formats. Build decoders and round-trip tests where possible.
- Trace references from executable code into the extracted resources so that recovered resources are assigned to their consumers.
- Document network/service protocols and receiver configuration formats only as supported by code paths or known samples. Keep credentials, device identifiers, and endpoint strings separated from assumptions about live services.
- Identify persistent data and settings formats, but do not confuse mutable user/channel data with program source code.

**Deliverables**

- `resources/` with an inventory and hashes
- `reports/resource-formats.md`
- `reports/protocols-and-config.md`

**Exit criteria**

- Each resource region is extracted or explicitly classified as unknown.
- Executable references to significant data tables and resources are cross-linked in the notes.

## PHASE 09 — Validate findings through differential and controlled runtime tests

**Objective:** test that the reconstructed model agrees with real firmware behavior wherever safe access is available.

**Tasks**

- Compare adjacent firmware versions for stable headers, shifted offsets, changed checksums, added/removed functions, and changes to resource tables. Use an exact-hardware match wherever possible.
- Use an emulator, a simulator, or an isolated sacrificial receiver only after the platform and safe debug interfaces are understood. Prefer passive UART/serial logs and read-only observation before any write operation.
- Exercise relevant normal and recovery flows only under controlled conditions; record the exact device revision, test setup, power conditions, and firmware hash.
- Create unit tests for every custom header parser, region extractor, decompressor/decryptor, checksum calculation, and resource decoder.
- Use round-trip tests on supported data formats; test whether a repacked candidate is byte-identical when the format permits it, or explain why signing/encryption prevents that.
- Treat boot success alone as insufficient proof. Validate subsystem behavior, error paths, configuration persistence, and consistency with static call-flow analysis.

**Deliverables**

- `tests/` plus `reports/runtime-validation.md`
- Version-diff report and reproducible test logs

**Exit criteria**

- Key structural claims have independent static/dynamic or cross-version validation where feasible.
- No image is considered safe to flash just because extraction or decompilation succeeded.

## PHASE 10 — Assemble the reconstructed source tree and close the coverage ledger

**Objective:** produce the best defensible source-level restoration of the firmware and prove what has—and has not—been recovered.

**Tasks**

- Organize reviewed code by reconstructed module boundaries, with common types, hardware interfaces, recovered resource declarations, and neutral names for unresolved symbols.
- Add source comments linking each reconstructed function/data definition to the original file offset, runtime address if known, evidence, and confidence level.
- Keep automatically decompiled pseudocode, manually reconstructed C-like source, third-party library identifications, and newly written scaffolding in separate directories; never pass generated scaffolding off as original vendor source.
- Reconstruct a deterministic image parser/extractor and, if format details and keys allow, a packer. Add checksums, test vectors, and a clean build/test workflow for these tools.
- Run a final byte-range audit: every byte must be mapped to a header, executable code, constants, resource, compressed/encrypted payload, reserved/erased region, checksum/footer, or a documented unknown range.
- Run a final executable-coverage audit: every confirmed executable range must be decoded and decompiled, or marked blocked with a specific reason and evidence. There must be no silent “unanalysed” code range.
- Produce a source recovery report that separates: (a) exact original source files found, (b) decompiled and manually reconstructed code, (c) equivalent replacement code, and (d) regions still unrecoverable.
- Only claim the *original source* has been restored exactly when verified original source/build artifacts are recovered. Otherwise label the deliverable a complete decompilation/source-level reconstruction, and state any unavoidable gaps.

**Final deliverables**

- `reconstruction/src/` — reviewed source-level reconstruction
- `reconstruction/resources/` — extracted resources and data tables
- `tools/` — parser, segment extractor, payload decoders, and optional packer
- `tests/` — automated tests and recorded validation cases
- `reports/final-region-map.csv` and `reports/final-coverage.md`
- `reports/source-recovery-status.md` — exact source vs. reconstruction status, limitations, and unresolved blocks
- `README.md` — commands to reproduce the analysis from the immutable original artifact

**Phase 10 acceptance criteria**

1. Input hash and size are preserved and verified.
2. The full file has a documented, reproducible region map.
3. All discovered payload transforms are reproducible, and each output has a hash and validation evidence.
4. Every confirmed executable region is disassembled and decompiled, or its blocker is explicitly evidenced.
5. All recovered functions, resources, and major data structures have source-offset/address cross-references.
6. Parser/decoder/resource tests pass; any packer has round-trip tests appropriate to the proven format.
7. The report clearly states whether exact original source files were found or whether the result is a semantic reconstruction. It does not claim comments, original names, source formatting, or vendor build files were recovered without evidence.

---

## Suggested repository layout

```text
firmware-research/
├── evidence/                  # immutable source copy and provenance
├── tools/                     # scanners, parsers, carvers, decoders, test helpers
├── reports/                   # all phase reports and coverage ledgers
├── segments/raw/              # carved bytes before transforms
├── decoded/                   # validated decoded outputs
├── analysis/                  # disassembler project, memory map, xrefs
├── disassembly/               # instruction listings and address maps
├── decompilation/auto/        # untouched tool output
├── decompilation/reviewed/    # manually reviewed pseudocode/source
├── resources/                 # extracted assets and data tables
├── reconstruction/src/        # organized source-level reconstruction
├── reconstruction/include/    # reconstructed headers/types
└── tests/                     # regression, parsing, decoder, and round-trip tests
```

## References and research leads

These references establish context and provide leads. They do **not** define the attached file's format by themselves.

- [Duosat Troy HD Platinum update listing](https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum) — lists version 1.3.0, size 12.73 MB, and date 2025-03-26; also links the same-board [v1.2.9 archive (2025-03-10)](https://vitordasani.com/user/images/atulizacoes/duosat/Duosat-Troy-HD-Platinum_v1.2.9_2025-03-10.zip) for local `--reference-kind same-board` differential analysis once fetched outside the sandbox.
- [Echolink 1506A firmware research (`FrenchPythonLover/echolink_hacking`)](https://github.com/FrenchPythonLover/echolink_hacking) — public unencrypted Sunplus SPHE1506A SDK image used in PHASE 04 as a **cross-vendor format oracle only** (corroborates the `SPHE15` MPEG-2 CRCs, upgrader code contracts and stock LZMA-Alone payloads; different receiver, not a Troy key source).
- [Earlier Troy HD Platinum v1.1.9 firmware listing](https://eletronicabr.com/en/files/file/44838-firmware-duosat-troy-hd-platinum-v119-receiver/) — corroborates the product family and firmware/flash-image context, but is a different release.
- [Historical discussion containing the same TFTP/Sunmedia marker](https://www.multimediaforum.de/threads/462877-betriebssystem-fuer-den-ml-bp-fta-und-weitere-erkenntnisse) — associates similar strings with older Sunplus/SPHE-based receiver firmware and speculates about its software layout. It is a lead only; it does not prove this image uses the same SoC or RTOS.
- [Sunplus file-format reverse-engineering notes](https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html) — useful background on proprietary Sunplus-related firmware formats and extraction, but covers another product family.

## What would invalidate the current working model?

- A matching official parser proves that `0xC3A000` is not the authenticated span length or that the `0x80000` boundary has another meaning. _(PHASE 04 confirms `0xC3A000` as the CRC-32/MPEG-2-authenticated length of `[0x80000, 0xCBA000)` starting at descriptor record 3; whether it is one payload or a multi-module region is answered by PHASE 03: descriptor 3 + sub-entry table + `payload-3` + `bulk-tail` + `pre-header`.)_
- The `SPHE15` field is shown to be an arbitrary payload string rather than a platform/container identifier.
- A known-good matching v1.3.0 image demonstrates that the supplied file is truncated, modified, or not the public release indicated by the filename.
- A successful standard decoder or signature scan reveals a different architecture/container than the initial scan detected.

If any of these occur, update this plan's evidence table and region map rather than forcing later phases to fit the initial assumptions.
