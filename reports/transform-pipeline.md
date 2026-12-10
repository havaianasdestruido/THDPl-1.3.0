# PHASE 04 — Transform recovery assessment

**Status: blocked on a validated transform/key or comparison oracle; no plaintext decoded.**

Artifact SHA-256: `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

This is an evidence-preserving assessment, not a decoder. Every listed input slice is re-hashed from the canonical image and compared with the PHASE 03 manifest. A decoder producing arbitrary bytes is insufficient validation; therefore `decoded/` remains untouched and no output hash is fabricated.

| Region | Source range | Entropy | Repeated 16B blocks | Standard decoder probes rejected | Assessment |
|---|---:|---:|---:|---:|---|
| head-block-1 | `0x0+0x318` | 7.6593 | 0 | 6 | no validated transform identified |
| head-block-2 | `0x1000+0x4CD0` | 7.9806 | 53 | 6 | structured-block candidate; cipher/format unresolved |
| config-area | `0x7E00+0x8000` | 6.9523 | 41 | 6 | structured-block candidate; cipher/format unresolved |
| descriptor-record@0x0010000 | `0x10000+0x400` | 0.3573 | 0 | 6 | no validated transform identified |
| payload-1 | `0x10400+0x15F90` | 7.9969 | 250 | 6 | structured-block candidate; cipher/format unresolved |
| descriptor-record@0x0026400 | `0x26400+0x400` | 0.955 | 0 | 6 | no validated transform identified |
| payload-2 | `0x26800+0x15058` | 7.9978 | 0 | 6 | no validated transform identified |
| mid-payload | `0x3BC00+0x18E78` | 7.9983 | 0 | 6 | no validated transform identified |
| loader-record | `0x54A78+0x80` | 2.8847 | 0 | 6 | no validated transform identified |
| metadata-block-1 | `0x7F01C+0x4D` | 4.5185 | 0 | 6 | no validated transform identified |
| descriptor-record@0x0080000 | `0x80000+0x1000` | 1.3749 | 4 | 6 | no validated transform identified |
| payload-3 | `0x81000+0x17CC58` | 7.9999 | 0 | 6 | no validated transform identified |
| bulk-tail | `0x1FE000+0xABAE68` | 8.0 | 1 | 6 | no validated transform identified |
| pre-header | `0xCB9000+0x508` | 5.4873 | 1 | 6 | no validated transform identified |
| sphe-header-area | `0xCBA000+0x2000` | 0.3669 | 0 | 6 | no validated transform identified |
| container-trailer | `0xCBC000+0x10` | 2.5 | 0 | 6 | no validated transform identified |

## Findings and limits

- PHASE 03 rejected six standard framed decoders per segment and found no convincing single-byte XOR or word-swap decoding. These are scoped negative tests, not proof of encryption.
- Repeated aligned 16-byte blocks in selected regions are compatible with block-cipher ECB, but are not sufficient to identify AES, prove encryption, establish mode, or recover a key.
- The descriptor checksum fields remain unvalidated; no checksum is used as a decode oracle. The required checksum algorithm and whether it covers stored or unpacked bytes are unknown.
- No matching v1.2.9 image or trusted official decoder/key is present in this repository. No online artifact was fetched or treated as a match.
- Exact next evidence needed: a board-matched second firmware image or offline official updater/service utility, plus an independently verifiable plaintext structure/checksum.

## Reproduce

```sh
python3 tools/decode_payloads assess
python3 tools/decode_payloads verify
make phase04
```

The JSON manifest records source offsets, lengths, hashes, evidence probes and explicit null output fields. A future successful decode must add parameters, output hash, and a meaningful validation oracle before claiming recovery.
