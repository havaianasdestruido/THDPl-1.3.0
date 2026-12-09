# PHASE 03 — Carve and fingerprint candidate payloads

Input: `bin/TroyHDPlatinum_v1_3_0.bin` (13,352,976 bytes), SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`.

## Scope and method

The full image was swept for 47 signatures spanning executable formats, firmware containers, archives, filesystems, compression, images, documents, databases and audio/video. Candidate payloads come from the PHASE 01 byte-accurate map. Entropy is reported per 64 KiB window, ASCII/UTF-16LE/BE printable strings and aligned little-endian pointer-like values are catalogued, and common standard decompressors are probed against each mapped payload candidate.

## Signature results

- **PE** (executable): 211 hit(s) at 0x0004C73, 0x000BA9F, 0x001F3AD, 0x0020646, 0x0029FDC, 0x002C108, 0x0032E80, 0x00B0643, 0x00C19E3, 0x00D09B2, 0x00D5C56, 0x00E34BA — candidate hit; magic alone is not proof of a valid object.
- **JFFS2-le** (filesystem): 190 hit(s) at 0x0018664, 0x001A906, 0x0023BEB, 0x00248A6, 0x0039B96, 0x008CCD4, 0x0090452, 0x0094D98, 0x00B6F96, 0x00C1A74, 0x00D2F93, 0x00E5137 — candidate hit; magic alone is not proof of a valid object.
- **JFFS2-be** (filesystem): 209 hit(s) at 0x000BFDA, 0x0021A00, 0x0032A54, 0x0085B1D, 0x00926DE, 0x009284E, 0x00A1F6A, 0x00ADAA1, 0x00B472B, 0x00CC511, 0x00D1535, 0x00DD4BD — candidate hit; magic alone is not proof of a valid object.
- **ext-superblock** (filesystem): 207 hit(s) at 0x0008406, 0x0012346, 0x00163D8, 0x001C48C, 0x0042E1F, 0x0049CEE, 0x004AB22, 0x00917CF, 0x009A6CA, 0x00A1383, 0x00D2B14, 0x00DD096 — candidate hit; magic alone is not proof of a valid object.
- **BMP** (image): 214 hit(s) at 0x002F76A, 0x0033BA9, 0x0081C50, 0x00A7E9E, 0x00BA18D, 0x00C1F53, 0x00C56E8, 0x0109BAA, 0x010A0BD, 0x011AAA3, 0x0141EAA, 0x01494A1 — candidate hit; magic alone is not proof of a valid object.
- **MPEG-TS-sync** (audio-video (weak 1-byte marker)): 2 hit(s) at 0x07EFCFA, 0x0BE61FC — weak single-byte marker; requires contextual validation.

A signature hit is a candidate, not validation of a complete embedded object. Every observed hit is from a 1–2 byte marker (or the weak 188-byte cadence check); no 3+ byte format signature was found. The 2-byte hit counts are near the roughly 204 occurrences expected by chance in a 13.35 MB uniform-looking stream, so these are treated as noise, not valid PE/filesystem/image objects. The complete per-signature inventory and offsets are in `signature-scan.json`.

## Candidate ranges and raw carves

Only the three descriptor-declared payload extents are carved. Each output is an untouched byte-for-byte slice; content remains unresolved. See `segments/manifest.csv` for source offsets, lengths and SHA-256.

| Range | File offset | Length | Entropy (bits/byte) | SHA-256 |
|---|---:|---:|---:|---|
| unidentified high-entropy payload | `0x0000000` | 792 | 7.659333 | `53d52664b28e8ca79e80fc57c1414a7a5fe426e888a108f0c4fea5f47d09ad45` |
| unidentified high-entropy payload | `0x0001000` | 19,664 | 7.980589 | `dff64fb0ae5a34be1e16fb3b9b6cb9e7eb36c55f7653613a6eb7336d672cc167` |
| payload 0x0010400 described by record 0x0010000 | `0x0010400` | 90,000 | 7.996909 | `fe1356fe88e9754bd6fc17c99d89558149adb16bce524c444c8e9689d56d54a2` |
| payload 0x0026800 described by record 0x0026400 | `0x0026800` | 86,104 | 7.997833 | `ac68e9d005c9f8fcda74cb6a6dfb4c28c3d8e909e6c4338ceb52bdc4619a888c` |
| unidentified high-entropy payload | `0x003BC00` | 102,087 | 7.998276 | `0e210a0906f40fb9e8d0cd084f235e2323397d6c80e09c40858ecc75b0ada00c` |
| payload 0x0081000 described by record 0x0080000 | `0x0081000` | 1,559,640 | 7.999882 | `ee9b2333be2be1b6b729dbc6b05633bdb4391c765922a310e9568ba77246cf5b` |
| unidentified high-entropy payload | `0x01FE000` | 11,251,304 | 7.999981 | `3217d8f46b68fe39928dfa0b951c0d309ee6a00184b80f94fe58229c5fa09eb9` |

Each raw carve was also rescanned across all 47 signatures for nested candidates; these per-carve results are in the JSON report. They remain candidate markers only, not validated nested objects.

## Decoder attempts

Standard compression attempts record rejects and outputs (including output hashes). Even a decoder output is not accepted as a carve absent an independent structural/integrity oracle. LZ4 could not be tested because no implementation is installed; XOR, byte/word swaps and vendor-specific transforms remain undecoded rather than guessed.

## Interpretation and unresolved work

High entropy is an observation, not evidence of encryption or compression. Pointer-like values are heuristic only. UTF-16 and printable-string results, entropy windows, all decoder results, and signature offsets are available in the JSON report. A valid signature inventory may still miss proprietary formats or signatures that are transformed/encrypted.

### Checks

- PASS — input matches PHASE 00 digest and size: 13352976 bytes sha256=802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258
- PASS — signature sweep covers complete artifact: 13352976 bytes; 47 signatures
- PASS — every descriptor payload extent is in bounds: 7 candidate ranges
