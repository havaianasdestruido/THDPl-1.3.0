# PHASE 01 — Container and byte-region analysis

**Input:** `bin/TroyHDPlatinum_v1_3_0.bin`<br>
**Size:** 13,352,976 bytes (`0xcbc010`)<br>
**SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`<br>
**Method:** read-only Python byte scanner; no extraction or decoding performed.

## Findings

| Marker | File offsets |
|---|---|
| `demo_token` | `0x7f04c`, `0x7f056`, `0xcba130`, `0xcba13a` |
| `footer_ascii` | `0xcbc008` |
| `sphe15` | `0xcba000` |
| `sunmedia_identity` | `0x7f056`, `0xcba13a` |
| `upgrade_filename` | `0x7f038`, `0xcba11c` |
| `upgrade_uri` | `0x7f01e`, `0xcba102` |

Exact marker matches: **12** (overlapping marker strings are intentionally counted separately).
Long fill runs (minimum 64 bytes): **15**. Every run is listed in the JSON report; these are byte observations, not proof of unused padding.

## Header-like bytes and candidate length test

The `SPHE15` marker is at `0xcba000`. The observed window to the secondary metadata at +0x100 is `0xcba000–0xcba100` (end exclusive). This is called header-like based on byte placement only; its complete schema is unresolved.

At header+0x0c the bytes are `00 a0 c3 00`. Interpreted little-endian, the word is `0x00c3a000`; adding it to candidate base `0x80000` reaches `0xcba000`, exactly the `SPHE15` offset. Big-endian gives `0x00a0c300` and ends at `0xa8c300`. LE candidate end in file bounds: True; BE: True; only LE lands on the observed marker.

**Assessment:** the LE boundary relationship is confirmed arithmetic and a strong candidate interpretation, not a confirmed payload length. No checksum, format rule, or independent sample validates that semantic meaning. The candidate range is not labeled decoded, executable, or a filesystem.

Bytes at header+0x10 also admit a plausible packed date/time reading (`2025-03-24 17:07:47`; trailing byte `0x32`), and the calendar fields are valid. This is only a candidate encoding: no timezone or timestamp semantics are established.

The +0x06 field is recorded as two endian interpretations (possible flags/version/reserved bytes); +0x08 is a candidate checksum/identifier but is unvalidated. All aligned 32-bit words from header+0x08 through +0x3c are recorded in `region-map.json` in both endian interpretations; no type is assigned from values alone.

## Repeated metadata comparison

The NUL-terminated fields beginning at `0x7f01c` and `0xcba100` contain 4 parsed fields each. Equal byte length: **True**; byte-identical record: **True**.

| Field | First offset | Second offset | First value | Second value | Same? |
|---:|---:|---:|---|---|---|
| 0 | 0x7f01c | 0xcba100 | `K` | `K` | True |
| 1 | 0x7f01e | 0xcba102 | `tftp://cdtftp01/user name/rom_net_upgrade.bin` | `tftp://cdtftp01/user name/rom_net_upgrade.bin` | True |
| 2 | 0x7f04c | 0xcba130 | `demo_1500` | `demo_1500` | True |
| 3 | 0x7f056 | 0xcba13a | `demo_1500@sunmedia` | `demo_1500@sunmedia` | True |

The field bytes and relative offsets are compared, but identical copies do not establish whether they are credentials, update parameters, or unused metadata.

## Fill runs, alignments, and trailer

Fill-run threshold is 64 consecutive identical bytes. Full run extents are in the JSON/CSV files. Alignment residues for marker/run boundaries and 16-byte, 512-byte, 4-KiB and 64-KiB candidates are in the JSON report.

Final 16 bytes at `0xcbc000`: `00 00 00 00 00 00 00 00 21 42 43 56 53 ef 35 dd`. The last eight bytes are considered as both little- and big-endian integers in JSON only; `!BCVS` is an observed ASCII anchor. Footer/check value semantics remain unresolved.

The LE candidate length ends at `0xcba000`, while the file ends at `0xcbc010`; the trailer begins `0x2000` bytes after the `SPHE15` anchor. This locates the footer in relation to the candidate boundary without assigning it to the candidate payload.

CRC-32 and Adler-32 were checked over the ranges listed in JSON. Stored-word comparisons: `header_plus_0x08` (CRC-32 match: False; Adler-32 match: False), `final_4_bytes` (CRC-32 match: False; Adler-32 match: False). Only these candidate ranges/algorithms were tested; a non-match does not rule out custom checksums or another field layout.

## Coarse visual map

One character represents a 64-KiB file bucket. Priority is header, metadata, trailer, FF fill, zero fill, marker, then unknown; exact extents are in the CSV/JSON map.

```text
0x000000 FFFF?FFMF??????????????????????F 0x200000
0x200000 ???????????????????????????????? 0x400000
0x400000 ???????????????????????????????? 0x600000
0x600000 ???????????????????????????????? 0x800000
0x800000 ???????????????????????????????? 0xa00000
0xa00000 ???????????????????????????????? 0xc00000
0xc00000 ???????????H 0xcbc010
Legend: `H` header-like, `M` metadata, `T` trailer, `F` 0xff fill, `0` zero fill, `*` marker, `?` unknown.
```

## Complete region map and limits

`region-map.csv` and `region-map.json` partition all **13,352,976** input bytes using half-open intervals. Covered bytes: 13,352,976; gap-free partition: **True**; bytes without an observed label: 13,146,096.

An unlabeled range means only that this phase did not establish a structural label. The scan does not determine ISA, load address, compression, encryption, checksums, executable status, or actual container semantics; those remain for later phases.

## Reproduction

```sh
python3 tools/scan_image.py
# optional: python3 tools/scan_image.py --input /path/to/copy.bin --output-dir /path/to/reports
```

The scanner requires the expected repository image by default, supports explicit paths, and stops with an error if the input does not exist. Input bytes are never written.
