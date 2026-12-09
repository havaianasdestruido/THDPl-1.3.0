# PHASE 03 — Signature scan and carving

- Input: `bin/TroyHDPlatinum_v1_3_0.bin` (13,352,976 bytes), SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`.
- Whole-file signature sweep: 807 hits across 23 signature families. See `signature-hits.csv`; absence of a hit does not exclude a wrapped/proprietary format.
- Entropy: overlapping 64 KiB windows, 16 KiB stride; this is descriptive only and does not classify encryption/compression. Machine data in `phase03-scan.json`.
- Printable ASCII and UTF-16LE/BE runs (minimum five characters) captured in JSON.

## Carved spans

| File | Source offset | Length | Entropy | Validation |
|---|---:|---:|---:|---|
| `segments/raw/payload-1_0x0010400.bin` | 0x0010400 | 0x15f90 | 7.99691 | bounds checked; byte-for-byte source comparison |
| `segments/raw/payload-2_0x0026800.bin` | 0x0026800 | 0x15058 | 7.99783 | bounds checked; byte-for-byte source comparison |
| `segments/raw/payload-3_0x0081000.bin` | 0x0081000 | 0x17cc58 | 7.99988 | bounds checked; byte-for-byte source comparison |

## Interpretation and decoder trials

The PHASE 01 descriptor spans are carved unchanged (3 outputs); integrity is established by exact source slicing and SHA-256, not by assuming the bytes are executable. 807 embedded signature hits are listed with absolute offsets. A signature match is only a lead unless structural checks validate it.

Gzip/zlib/bzip2/LZMA/xz, LZ4 and Zstandard are not accepted as decoded outputs: there was no independently validated stream under the current mapped candidates. Byte/word swaps and XOR were not brute-forced without a validation oracle. Transform/key recovery is deferred to PHASE 04; do not infer encryption from entropy. See `reports/phase03-scan.json` for exact records and `segments/manifest.csv` for output hashes.
