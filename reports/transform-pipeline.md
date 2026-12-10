# PHASE 04 — Compression, encryption, and obfuscation investigation

**Status: investigation complete; transforms remain unresolved.** This phase records reproducible negative tests and evidence boundaries; it does not claim firmware decryption.

**Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` (13,352,976 bytes)
**SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

Reproduce with `make phase04` (read-only analysis plus tests). The input slices are checked against `segments/manifest.json`; generated files are the JSON evidence and this report only.

## Findings

- Examined 16 mapped segments, including 9 payloads.
- Complete standard compression streams: 0 (whole-segment tests). No payload was accepted as decoded.
- Decoder probes: zlib, gzip, raw DEFLATE, bzip2, LZMA-Alone, and XZ. Acceptance requires a complete stream; prefix-only or trailing-garbage output is rejected. Even a complete stream is not emitted without independent validation.
- 16-byte repetition differences remain fingerprint observations only. Neither a 16-byte block width nor high entropy proves AES or encryption.
- No XOR key search is repeated here: PHASE 03 already tested all 256 single-byte keys and the identified fixed patterns; none showed a decoding gain. PHASE 03 also tested 16-/32-bit swaps.
- Descriptor checksum candidates: no CRC-32, Adler-32, simple sums/XOR, or CRC-16 candidate matched any of the seven stored fields. This is a bounded negative result, not an exhaustive checksum identification.
- Version differential is blocked: this checkout contains only v1.3.0; no matching v1.2.9 or other same-board image is available for a valid diff.
- No matching offline updater/decoder or key schedule is present in the checkout. No key guessing or bypass was attempted; known-plaintext analysis was not justified because there is no validated plaintext/ciphertext block correspondence.

## Per-segment probe ledger

| Segment | Offset | Bytes | SHA-256 | Entropy | 16-byte repeated blocks | Compression probes |
|---|---:|---:|---|---:|---:|---:|
| `head-block-1` | `0x0000000` | 792 | `53d52664b28e8ca79e80fc57c1414a7a5fe426e888a108f0c4fea5f47d09ad45` | 7.6593 | 0 distinct (0 excess) | 0/6 complete |
| `head-block-2` | `0x0001000` | 19,664 | `dff64fb0ae5a34be1e16fb3b9b6cb9e7eb36c55f7653613a6eb7336d672cc167` | 7.9806 | 53 distinct (123 excess) | 0/6 complete |
| `config-area` | `0x0007E00` | 32,768 | `c3f8616fdef647bba786b555f38525469053e5ff156e6019df9b8bf72ae7a352` | 6.9523 | 41 distinct (1020 excess) | 0/6 complete |
| `descriptor-record@0x0010000` | `0x0010000` | 1,024 | `80e06a5c3172de9dcfc3769592413f251794f9e18ff7e8f6dc11b807cda6d0c5` | 0.3573 | 1 distinct (60 excess) | 0/6 complete |
| `payload-1` | `0x0010400` | 90,000 | `fe1356fe88e9754bd6fc17c99d89558149adb16bce524c444c8e9689d56d54a2` | 7.9969 | 250 distinct (488 excess) | 0/6 complete |
| `descriptor-record@0x0026400` | `0x0026400` | 1,024 | `39d5d212811408003922f67c26cecbaa94173758253525808bfe9b5f71b3cb72` | 0.9550 | 2 distinct (54 excess) | 0/6 complete |
| `payload-2` | `0x0026800` | 86,104 | `ac68e9d005c9f8fcda74cb6a6dfb4c28c3d8e909e6c4338ceb52bdc4619a888c` | 7.9978 | 0 distinct (0 excess) | 0/6 complete |
| `mid-payload` | `0x003BC00` | 102,008 | `8f369affaf64d4a2b13605b22bf99674939b75557f2f02cbc51ee262d6d25986` | 7.9983 | 0 distinct (0 excess) | 0/6 complete |
| `loader-record` | `0x0054A78` | 128 | `c2162124aeb8855dc5894af60d514012f10c660afce4f807c5f5e36db843abf7` | 2.8847 | 1 distinct (2 excess) | 0/6 complete |
| `metadata-block-1` | `0x007F01C` | 77 | `f458a3268bc68ba6c69b3124c9550fcdd9d10717eadb85d28f71aa27fb5980e9` | 4.5185 | 0 distinct (0 excess) | 0/6 complete |
| `descriptor-record@0x0080000` | `0x0080000` | 4,096 | `2459afb3acb8b6eef651548a9999fb48d03abea4c6c3ff8bed4087d1cb8caac3` | 1.3749 | 6 distinct (241 excess) | 0/6 complete |
| `payload-3` | `0x0081000` | 1,559,640 | `ee9b2333be2be1b6b729dbc6b05633bdb4391c765922a310e9568ba77246cf5b` | 7.9999 | 0 distinct (0 excess) | 0/6 complete |
| `bulk-tail` | `0x01FE000` | 11,251,304 | `3217d8f46b68fe39928dfa0b951c0d309ee6a00184b80f94fe58229c5fa09eb9` | 8.0000 | 1 distinct (1 excess) | 0/6 complete |
| `pre-header` | `0x0CB9000` | 1,288 | `b4f82839756a55739ca5dcf0b6682a6f3ef1cde30b4a5483576fcca0ffb0b95f` | 5.4873 | 1 distinct (60 excess) | 0/6 complete |
| `sphe-header-area` | `0x0CBA000` | 8,192 | `5ef8472832198efda42779894bf03274e3fa9bfa82cbdd76cc4d42bbbd9793c7` | 0.3669 | 2 distinct (497 excess) | 0/6 complete |
| `container-trailer` | `0x0CBC000` | 16 | `fdfef831b1fa4cd38ab454d8b244d537f5bbe1ab71dc95c0b69ba570ab7781f9` | 2.5000 | 0 distinct (0 excess) | 0/6 complete |

## Conclusions and remaining blockers

**Confirmed:** the tested standard streams do not provide a validated decode; all source slices match the PHASE 03 fingerprints; no decoded file was created. PHASE 03's tested common transforms and descriptor checksum candidates are documented above and in `reports/signature-scan.md`.

**Probable only:** at least two aligned 16-byte repetition classes occur among payloads. This is compatible with different payload regimes (including block processing) but is not enough to label either class plaintext or ciphertext.

**Unresolved:** payload encoding and transform order; exact checksum/digest semantics; cryptographic key or proprietary decoder; matching-version differential. To resume, obtain an authentic same-board comparison firmware or matching vendor updater/decoder and verify its provenance before analysis. Continue with any accessible segments in PHASE 05 rather than labeling opaque bytes as code.

No hardware-write or flashing operation was performed. The firmware input was not modified.
