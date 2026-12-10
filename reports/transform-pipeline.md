# PHASE 04 — Transform assessment

This is an evidence report, not a claim that any bytes were decoded.

Artifact: `bin/TroyHDPlatinum_v1_3_0.bin` (13352976 bytes), SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`.

| Region | Bytes | SHA-256 | 16-byte duplicates / blocks | Entropy | Outcome |
|---|---:|---|---:|---:|---|
| `head-block-1` | 792 | `53d52664b28e8ca7…` | 0 / 49 | 7.6593 | unresolved; identity retained |
| `head-block-2` | 19664 | `dff64fb0ae5a34be…` | 123 / 1229 | 7.9806 | unresolved; identity retained |
| `payload-1` | 90000 | `fe1356fe88e9754b…` | 488 / 5625 | 7.9969 | unresolved; identity retained |
| `payload-2` | 86104 | `ac68e9d005c9f8fc…` | 0 / 5381 | 7.9978 | unresolved; identity retained |
| `mid-payload` | 102008 | `8f369affaf64d4a2…` | 0 / 6375 | 7.9983 | unresolved; identity retained |
| `payload-3` | 1559640 | `ee9b2333be2be1b6…` | 0 / 97477 | 7.9999 | unresolved; identity retained |
| `bulk-tail` | 11251304 | `3217d8f46b68fe39…` | 1 / 703206 | 8.0000 | unresolved; identity retained |
| `pre-header` | 1288 | `b4f82839756a5573…` | 60 / 80 | 5.4873 | unresolved; identity retained |
| `sphe-header-area` | 8192 | `5ef8472832198efd…` | 497 / 512 | 0.3669 | unresolved; identity retained |

## Transform and validation status

PHASE 03 tested common compression decoders, single-byte XOR and word swaps without a validated result. The per-region census here records repeated aligned 16-byte blocks as a lead only; repetition alone cannot establish ECB, encryption, or plaintext. All source ranges are hash-checked against the manifest. No decoded files are emitted because a decoder output without a structural or integrity oracle would be unsafe to accept.

**Blocker:** No matching same-board revision, official offline unpacker, key, or validated checksum algorithm is present in the repository. Repeated 16-byte blocks are evidence to prioritize, not proof of ECB or plaintext structure.

Next evidence required: obtain a verified same-board firmware revision or vendor updater/unpacker for offline analysis; alternatively identify the stored digest algorithm across multiple independent payload fields. Preserve signatures; do not modify or flash firmware.

Reproduce with `make phase04`.
