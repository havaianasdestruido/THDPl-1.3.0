# PHASE 03 — Signature scan and payload fingerprinting

**Status:** complete for the supplied sample's static survey; payload identities remain unresolved where no independently validated format was found.
**Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` — 13,352,976 bytes (`sha256:802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`)
**Reproduce:** `make phase03` (or `python3 tools/carve_segments scan` then `carve`)

## Scope and method

Scanned all 13,352,976 bytes and 17 mapped non-padding/non-zero ranges (13,150,065 bytes). The signature catalog has 49 entries; 39 patterns of at least four bytes were searched across executables, archives/compression, filesystems, images, audio/video, documents/databases and vendor/container markers. Short signatures are excluded from raw matching because high-entropy data produces abundant chance hits without format context.
Computed Shannon entropy in contiguous 4 KiB windows; swept printable ASCII plus UTF-16LE/BE strings; tabulated mapped-boundary/signature alignment at 16 B, 512 B, 4 KiB and 64 KiB; and ran conservative aligned-dword pointer heuristics on structured ranges. The tool also compares aligned 16-byte block frequencies, without treating repetitions as proof of a cipher.

## Signature findings

| File offset | Family | Pattern | Alignment |
|---:|---|---|---|
| `0x0CBA000` | vendor/container | SPHE15 (`535048453135`) | 16B, 512B, 4096B |
| `0x0CBC008` | vendor/container | !BCV trailer marker (`21424356`) | none |

## Candidate extents

| File offset | Length | Map kind/type | Signature hits | Disposition |
|---:|---:|---|---:|---|
| `0x0000000` | 792 | payload / high-entropy | 0 | raw-carved; identity unresolved |
| `0x0001000` | 19,664 | payload / high-entropy | 0 | raw-carved; identity unresolved |
| `0x0007E00` | 32,768 | data / structured | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0010000` | 1,024 | structure / descriptor-header | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0010400` | 90,000 | payload / descriptor-payload | 0 | raw-carved; identity unresolved |
| `0x0026400` | 1,024 | structure / descriptor-header | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0026800` | 86,104 | payload / descriptor-payload | 0 | raw-carved; identity unresolved |
| `0x003BC00` | 102,087 | payload / high-entropy | 0 | raw-carved; identity unresolved |
| `0x007F01C` | 77 | data / structured | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0080000` | 4,096 | structure / descriptor-header | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0081000` | 1,559,640 | payload / descriptor-payload | 0 | raw-carved; identity unresolved |
| `0x01FE000` | 11,251,304 | payload / high-entropy | 0 | raw-carved; identity unresolved |
| `0x0CB9000` | 1,288 | data / structured | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0CBA000` | 83 | structure / sphe-header | 1 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0CBA053` | 17 | structure / small-structure | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0CBA0FC` | 81 | data / structured | 0 | raw-carved mapped structure/data; no standalone format asserted |
| `0x0CBC000` | 16 | structure / trailer | 1 | raw-carved mapped structure/data; no standalone format asserted |

## Entropy, strings, alignment and pointer heuristics

4 KiB window entropy: min 0.0000, max 7.9671, mean 7.8275 bits/byte across 3261 windows. **These values are ambiguous** (compression, encryption, encoded tables and data can all appear high entropy); no compression/encryption conclusion is drawn from them.
String sweep found 21653 ASCII and 0 UTF-16 strings of at least six printable characters. The 2,000-entry JSON cap, if reached, only affects the general match list; notable firmware strings are separately retained without that cap.
Notable strings found:

| File offset | Encoding | Text |
|---:|---|---|
| `0x007F01E` | ascii | `tftp://cdtftp01/user name/rom_net_upgrade.bin` |
| `0x007F04C` | ascii | `demo_1500` |
| `0x007F056` | ascii | `demo_1500@sunmedia` |
| `0x0CBA000` | ascii | `SPHE15` |
| `0x0CBA102` | ascii | `tftp://cdtftp01/user name/rom_net_upgrade.bin` |
| `0x0CBA130` | ascii | `demo_1500` |
| `0x0CBA13A` | ascii | `demo_1500@sunmedia` |

Alignment summaries and structured-range dword counts are recorded in `reports/signature-scan.json`. A numeric value falling inside a file/DRAM-like range is only a heuristic; it is not promoted to a pointer without references/structure.

## Decoder and transform experiments

Recorded 119 decoder/transform rows across every mapped payload of at least 32 bytes. Python stdlib decoders were attempted at the mapped payload start: gzip, zlib, raw deflate, bzip2, xz, LZMA-alone and LZMA auto. Finite byte-reversal, 16/32-bit byte-order-swap and XOR `FF`/`AA`/`55` hypotheses were fingerprint-probed for strong signatures. LZ4, custom block compression, a vendor-specific wrapper and open-ended XOR-key search are explicitly listed as not attempted, with reasons.
No decoder output is accepted solely because it produced bytes: every produced output remains `accepted: false` pending independent structural/integrity validation. The static phase does not guess arbitrary XOR keys or claim a transform without a validation oracle.

## Carving and unresolved contents

Every mapped non-padding, non-zero range (17 extents) is carved byte-for-byte to `segments/raw/`, with original offset/length, output size, SHA-256 and validation method recorded in `segments/manifest.csv`. Extents are derived from the byte-accurate PHASE 01 map; no signature hit is used to invent a carve boundary. Nested scanning is identical to the whole-file signature/string sweep; no nested recognized executable/container was found.
The descriptor payloads and high-entropy runs remain unresolved opaque candidate payloads. No standalone image/audio/filesystem/archive/executable was established. PHASE 04 should focus on the repeatable 16-byte organization and its framing, while requiring a validation oracle before accepting any decoded output.

## Exit criteria

- Whole artifact and every mapped candidate range received the same signature scan; all mapped bytes are covered by PHASE 01's contiguous region map.
- Every non-padding/non-zero candidate extent is raw-carved or has a mapped reason to exclude it (padding/zero fill); manifest includes source and output hashes.
- Decoder attempts and unsupported/not-attempted methods are logged; no unvalidated output is promoted.
- High entropy is explicitly treated as ambiguous, not as encryption/compression evidence.
