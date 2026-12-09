# PHASE 03 — Signature and payload-candidate scan

Input: `bin/TroyHDPlatinum_v1_3_0.bin` (13352976 bytes), SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`.
Boundaries are inherited from the PHASE 01 region map; all carving uses identity copies. The scan is read-only with respect to the source.

## Summary

- 7 PHASE 01 `payload` ranges fingerprinted (13,109,591 bytes).
- 1620 signature-magic candidates across the full image; 1617 lie within candidate ranges. These hits are not format validation.
- 58118 strings of at least five printable characters found across candidate ranges (ASCII and UTF-16LE/BE).
- Every candidate was carved byte-for-byte; a successful carve means boundary/identity validation only, not successful decoding or format identification.

## Signature sweep

The signature table is searched at every byte offset across the complete image and again within each PHASE 01 payload candidate. Signatures cover common executable/container, archive, filesystem, compression, image, and media headers. A hit is a lead, not proof of a valid file; weak magic such as a two-byte `BM` or `MZ` prefix is especially prone to chance matches in high-entropy bytes.

| Signature family | Candidate hits | First offsets |
|---|---:|---|
| 7z/LZMA-alone hint | 1 | `0x57F8E4` |
| BMP | 214 | `0x2F76A`, `0x33BA9`, `0x81C50`, `0xA7E9E`, `0xBA18D`, `0xC1F53`, `0xC56E8`, `0x109BAA` … |
| JFFS2 | 399 | `0xBFDA`, `0x18664`, `0x1A906`, `0x21A00`, `0x23BEB`, `0x248A6`, `0x32A54`, `0x39B96` … |
| PE/DOS | 211 | `0x4C73`, `0xBA9F`, `0x1F3AD`, `0x20646`, `0x29FDC`, `0x2C108`, `0x32E80`, `0xB0643` … |
| zlib-78xx | 795 | `0x34DF`, `0xB70C`, `0x11085`, `0x11B1B`, `0x17A76`, `0x1906B`, `0x1C41E`, `0x214A1` … |


## Candidate-region inventory

| Region | Length | SHA-256 | Signature hits | Strings (ASCII / UTF-16LE / UTF-16BE) |
|---|---:|---|---:|---|
| `unidentified high-entropy payload` at `0x0` | 792 | `53d52664b28e8ca79e80fc57c1414a7a5fe426e888a108f0c4fea5f47d09ad45` | 0 | 2 / 0 / 0 |
| `unidentified high-entropy payload` at `0x1000` | 19,664 | `dff64fb0ae5a34be1e16fb3b9b6cb9e7eb36c55f7653613a6eb7336d672cc167` | 2 | 78 / 0 / 0 |
| `payload 0x0010400 described by record 0x0010000` at `0x10400` | 90,000 | `fe1356fe88e9754bd6fc17c99d89558149adb16bce524c444c8e9689d56d54a2` | 14 | 380 / 0 / 0 |
| `payload 0x0026800 described by record 0x0026400` at `0x26800` | 86,104 | `ac68e9d005c9f8fcda74cb6a6dfb4c28c3d8e909e6c4338ceb52bdc4619a888c` | 12 | 401 / 0 / 0 |
| `unidentified high-entropy payload` at `0x3BC00` | 102,087 | `0e210a0906f40fb9e8d0cd084f235e2323397d6c80e09c40858ecc75b0ada00c` | 4 | 411 / 0 / 0 |
| `payload 0x0081000 described by record 0x0080000` at `0x81000` | 1,559,640 | `ee9b2333be2be1b6b729dbc6b05633bdb4391c765922a310e9568ba77246cf5b` | 187 | 6947 / 0 / 0 |
| `unidentified high-entropy payload` at `0x1FE000` | 11,251,304 | `3217d8f46b68fe39928dfa0b951c0d309ee6a00184b80f94fe58229c5fa09eb9` | 1398 | 49899 / 0 / 0 |

### Compression probe results

Standard-library LZMA-alone, XZ, zlib, gzip, raw-deflate, and bzip2 probes were attempted from each candidate's first byte. LZ4 was checked for frame magic; no optional decoder was installed. Decoder output, if any, is not accepted without an independent structural/integrity check.

- `0x0` (792 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.
- `0x1000` (19,664 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.
- `0x10400` (90,000 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.
- `0x26800` (86,104 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.
- `0x3BC00` (102,087 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.
- `0x81000` (1,559,640 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.
- `0x1FE000` (11,251,304 bytes): gzip: rejected (error); zlib: rejected (error); raw-deflate: rejected (error); bzip2: rejected (OSError); xz: rejected (LZMAError); lzma-alone: rejected (LZMAError); lz4-frame: not attempted: no LZ4 frame magic at candidate start; no optional decoder dependency.

### Entropy, alignment, and pointer heuristics

Entropy is measured in 64 KiB windows (final partial window included). Values near 8 bits/byte are ambiguous and do not establish encryption/compression. Start/length alignment and the 32-bit little-endian pointer census are exported in `reports/signature-scan.json`; pointer-like words may be accidental in encoded bytes.

## Carving and validation

Each `kind: payload` range in the reviewed PHASE 01 map is emitted under `segments/raw/` with no transform. The manifest records source offset/length, identity transform, input/output digests, and a byte-for-byte validation result. These are raw, unresolved slices, not decoded payloads. Other mapped ranges were not carved because the region map classifies them as container structures, padding, zero-fill, or data rather than payload; they remain available in the full source and region map.

## Findings and unresolved work

The descriptor-declared payload boundaries and high-entropy mapped regions were all inventoried and carved without changing their bytes. This phase did not identify a supported embedded executable, archive, filesystem, image, audio/video object, or standard compression stream. Absence of known signatures does not rule out proprietary formats, encrypted/compressed data without framing, or nested content after a transform. The repeated 16-byte pattern and vendor/container structure remain leads for PHASE 04; no cipher or decoder is claimed here.

Reproduce with `make phase03`. Full hit/entropy/string/pointer data: `reports/signature-scan.json`; exact slices: `segments/raw/`; manifest: `segments/manifest.csv`.
