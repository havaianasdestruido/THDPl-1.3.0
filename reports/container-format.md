# PHASE 01 — Container survey and byte map

**Input:** `bin/TroyHDPlatinum_v1_3_0.bin`  
**Size:** 13,352,976 bytes (`0xCBC010`)  
**SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`  
**Reproduce:** `make scan` (standard library only; reads the canonical image and writes `reports/region-map.json` and `.csv`).

## Findings

The scanner identifies 10 marker occurrences and 93 maximal runs of at least 16 identical `0x00` or `0xFF` bytes. The JSON carries all marker offsets, run records, and an exhaustive partition of the file into half-open `[start,end)` intervals. Runs shorter than the configured threshold remain part of `unknown`; this is a reporting threshold, not a claim that those bytes are meaningful. `unknown` means unclassified bytes, not a proven payload type. No input bytes are changed.

| Observation | Offset(s) | Evidence / interpretation |
|---|---:|---|
| `SPHE15` | `0xCBA000` | Literal marker only; no chipset conclusion. |
| Upgrade URL | `0x7F01E`, `0xCBA102` | Both exact NUL-terminated strings are found; their enclosing records differ in layout/position and are not assumed duplicate structures. |
| `demo_1500` | `0x7F04C`, `0x7F056`, `0xCBA130`, `0xCBA13A` | Overlapping substring hits include the longer `demo_1500@sunmedia` occurrence at `0x7F056` and `0xCBA13A`. |
| `!BCVS` | `0xCBC008` | The last 8 bytes are `21 42 43 56 53 EF 35 DD`; possible footer/check value remains unresolved. |
| Long `0xFF` run | `0x54AF8`–`0x7F01C` | Consistent with fill/erased bytes; semantic classification is not asserted. |
| Long `0xFF` run | `0xCBB000`–`0xCBC000` | 4 KiB fill immediately before trailer. |

### Candidate length test at `0xCBA00C`

Raw bytes are `00 A0 C3 00`. Little-endian interpretation is `0x00C3A000`; big-endian interpretation is `0x00A0C300`. Testing the proposed start `0x80000` gives `0x80000 + 0xC3A000 = 0xCBA000`, exactly the `SPHE15` marker offset and within the file. This is a real arithmetic/bounds match, but is **not sufficient evidence that the field is a payload length**: no independent header schema, checksum, or decoder validates that interpretation. The scanner reports both endian values and preserves the hypothesis as unconfirmed.

### Metadata comparison and alignment

The URL literal occurs at `0x7F01E` and `0xCBA102` (offset delta `0xC2A0E`). The corresponding visible `demo_1500` / `demo_1500@sunmedia` strings occur at different relative offsets, so the regions are not byte-identical metadata copies. The map also exposes fill boundaries around these areas. No repeated 16/512/4096/65536-byte table or block-header interpretation is asserted: identifying a meaningful aligned container structure requires further independent evidence. The CSV/JSON are byte-offset maps, not virtual-address maps.

## Limitations / handoff

The map classifies long homogeneous fill spans and leaves all other spans explicitly unknown. It does not identify compression, encryption, executable code, checksums, load addresses, or exact container family. In particular the candidate length field remains a tested hypothesis, not a parser assumption. This satisfies PHASE 01's byte coverage and explicit-confidence criteria while leaving format semantics for subsequent analysis.

Scanner tests cover maximal fill-run detection, exhaustive interval coverage, landmark discovery, and both the arithmetic match and its deliberately unconfirmed status. Run all tests with `make test`.
