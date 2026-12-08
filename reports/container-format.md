# Container format — Troy HD Platinum v1.3.0

**PHASE 01 report — parse the container and produce a byte-accurate region map**

| Field | Value |
|---|---|
| Input | `bin/TroyHDPlatinum_v1_3_0.bin` (read-only) |
| Size | 13,352,976 bytes (`0xCBC010`, 12.734 MiB) |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` |
| Scanner | `tools/scan_image.py` (library: `tools/thdpl/`) |
| Machine-readable map | `reports/region-map.json`, `reports/region-map.csv` |
| Reproduce | `python3 tools/scan_image.py scan` then `python3 tools/scan_image.py verify` |

Confidence labels follow PLAN.md: **confirmed** (bytes/arithmetic directly verified), **probable** (structural fit with more than one independent check), **unresolved** (hypothesis not established). Nothing in this report is inferred from entropy alone.

---

## 1. Executive summary

The image is a **vendor container: an unheaded first block, three chained block headers, an outer `SPHE15` header and a trailer** — not an ELF, a filesystem image, or a bare flash dump:

* A **three-header chain** at `0x10000`, `0x26400`, `0x80000`, each header pointing to the next via a little-endian `u32` at `+0x0C` (the last contains `0`). Each header's `+0x10` LE points at its payload start, which always lands exactly on the end of a `0xFF` padding run.
* A **`SPHE15` outer header** at `0xCBA000` (256 bytes). Its `+0x0C` LE value `0x00C3A000` equals `0xCBA000 − 0x80000` exactly — the plan's central hypothesis. This is **probable** as a length field; the vendor's name for it cannot be proven from one image.
* A **16-byte trailer** at `0xCBC000`: eight zero bytes, ASCII `!BCV`, then `0x53EF35DD` big-endian. That value is **exactly CRC-32 (IEEE) of `[0, 0xCBC000)`** — the first fully confirmed integrity field in the image.
* Two **77-byte upgrade-metadata blocks** at `0x7F01C` and `0xCBA100` are **byte-identical**; only their preceding context differs.
* Every one of the 13,352,976 bytes belongs to exactly one of **48 documented regions** (no gaps, no overlaps); coverage is validated by `tools/scan_image.py verify`.

**Still unresolved:** the semantic meaning of every header field except the chain pointer, payload-start pointer, first-section length and the outer length field; the `+0x00` checksum-like values; the `+0xFC` value in the outer header; and the content of the high-entropy payloads (PHASE 03 work).

---

## 2. Container layout

```
offset        size        what
0x000000      0x010000    block 0 payload + zero padding (no inner header)
0x010000      0x000400    inner header #1  (44 bytes + 0xFF padding)
0x010400      0x015F90    block 1 payload, first section
0x026390      0x000070    0xFF padding (derived from header #1 +0x14)
0x026400      0x000400    inner header #2  (156 bytes + 0xFF padding)
0x026800      0x015058    block 2 payload, first section
0x03B858      0x0003A8    0xFF padding (derived from header #2 +0x14)
0x03BC00      0x018E78    block 2 second section
0x054A78      0x000080    small structure (echoes SPHE header fields; PHASE 03)
0x054AF8      0x02A524    0xFF padding
0x07F01C      0x00004D    metadata copy A (77 bytes)
0x07F069      0x000F97    0xFF padding
0x080000      0x001000    inner header #3  (2,200 bytes incl. table + footer)
0x081000      0x017CC58   block 3 payload, first section
0x1FDC58      0x0003A8    0xFF padding (derived from header #3 +0x14)
0x1FE000      0x0ABAE68   block 3 second section
0xCB8E68      0x000198    0xFF padding
0xCB9000      0x001000    repeated-block runs + small payload
0xCBA000      0x000100    SPHE15 outer header (256 bytes)
0xCBA100      0x00004D    metadata copy B (77 bytes)
0xCBA14D      0x000EB3    0xFF padding
0xCBC000      0x000010    trailer: 8×00 + "!BCV" + CRC32-BE
0xCBC010                  end of file
```

The three inner headers sit at `0x200` alignment (all three) and two are also 4 KiB-aligned (`0x10000`, `0x80000`); `0x26400` is `0x400`-aligned. All payload starts (`0x10400`, `0x26800`, `0x81000`) are `0x400`-aligned, and most `0xFF` padding runs end on a `0x400` boundary. The outer header, metadata copy B and trailer are 16-byte aligned; the trailer is additionally 4 KiB/8 KiB/16 KiB aligned.

---

## 3. Byte-accurate region map

48 regions cover `[0, 0xCBC010)` exactly. `sha256` per region (in the CSV/JSON) lets any row be re-verified against the image. Long `0x00`/`0xFF` runs are maximal (threshold 256 bytes).

| ID | Start | End | Length (bytes) | Type | Confidence | Notes |
| R00 | `0x0` | `0x318` | 792 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R01 | `0x318` | `0x1000` | 3,304 | zero-padding | confirmed | maximal 0x00 run; padding interpretation probable (bytes confirmed) |
| R02 | `0x1000` | `0x1010` | 16 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R03 | `0x1010` | `0x1070` | 96 | repeated-block-run | confirmed | contiguous run of 6 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R04 | `0x1070` | `0x5CD0` | 19,552 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R05 | `0x5CD0` | `0x7E00` | 8,496 | zero-padding | confirmed | maximal 0x00 run; padding interpretation probable (bytes confirmed) |
| R06 | `0x7E00` | `0x8660` | 2,144 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R07 | `0x8660` | `0x8E00` | 1,952 | repeated-block-run | confirmed | contiguous run of 122 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R08 | `0x8E00` | `0x9450` | 1,616 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R09 | `0x9450` | `0x9E00` | 2,480 | repeated-block-run | confirmed | contiguous run of 155 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R10 | `0x9E00` | `0x9F50` | 336 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R11 | `0x9F50` | `0xA5E0` | 1,680 | repeated-block-run | confirmed | contiguous run of 105 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R12 | `0xA5E0` | `0xDA30` | 13,392 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R13 | `0xDA30` | `0xFDE0` | 9,136 | repeated-block-run | confirmed | contiguous run of 571 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R14 | `0xFDE0` | `0xFE00` | 32 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R15 | `0xFE00` | `0x10000` | 512 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R16 | `0x10000` | `0x1002C` | 44 | block-header | probable | inner block header + section table (fixed 0x20 + 0x1C-stride entries); field semantics unresolved, chain/pa... |
| R17 | `0x1002C` | `0x10400` | 980 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R18 | `0x10400` | `0x10430` | 48 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R19 | `0x10430` | `0x10580` | 336 | repeated-block-run | confirmed | contiguous run of 21 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R20 | `0x10580` | `0x105C0` | 64 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R21 | `0x105C0` | `0x106B0` | 240 | repeated-block-run | confirmed | contiguous run of 15 repeats of 16-byte block d3cf326fc991d5393a3dc06bfa5942ab; role unresolved |
| R22 | `0x106B0` | `0x26240` | 88,976 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R23 | `0x26240` | `0x26280` | 64 | repeated-block-run | confirmed | contiguous run of 4 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R24 | `0x26280` | `0x26390` | 272 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R25 | `0x26390` | `0x26400` | 112 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R26 | `0x26400` | `0x2649C` | 156 | block-header | probable | inner block header + section table (fixed 0x20 + 0x1C-stride entries); field semantics unresolved, chain/pa... |
| R27 | `0x2649C` | `0x26800` | 868 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R28 | `0x26800` | `0x3B858` | 86,104 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R29 | `0x3B858` | `0x3BC00` | 936 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R30 | `0x3BC00` | `0x54AF8` | 102,136 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R31 | `0x54AF8` | `0x7F01C` | 173,348 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R32 | `0x7F01C` | `0x7F069` | 77 | metadata-block | confirmed | upgrade-metadata block (K + tftp URL + demo_1500 + demo_1500@sunmedia, NUL-terminated); two copies byte-ide... |
| R33 | `0x7F069` | `0x80000` | 3,991 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R34 | `0x80000` | `0x80898` | 2,200 | block-header | probable | inner block header + section table (fixed 0x20 + 0x1C-stride entries); field semantics unresolved, chain/pa... |
| R35 | `0x80898` | `0x81000` | 1,896 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R36 | `0x81000` | `0x1FDC58` | 1,559,640 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R37 | `0x1FDC58` | `0x1FE000` | 936 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R38 | `0x1FE000` | `0xCB8E68` | 11,251,304 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R39 | `0xCB8E68` | `0xCB9000` | 408 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R40 | `0xCB9000` | `0xCB9030` | 48 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R41 | `0xCB9030` | `0xCB9400` | 976 | repeated-block-run | confirmed | contiguous run of 61 repeats of 16-byte block 556db9bb92d37f2d9464a989b6ac7902; role unresolved |
| R42 | `0xCB9400` | `0xCB9508` | 264 | opaque-payload | unresolved | high-entropy opaque payload; content type unresolved in PHASE 01 (no decoder run) |
| R43 | `0xCB9508` | `0xCBA000` | 2,808 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R44 | `0xCBA000` | `0xCBA100` | 256 | sphe-header | probable | SPHE15 outer header (magic + length field + opaque table + zero padding + u32 at +0xFC); length-field LE re... |
| R45 | `0xCBA100` | `0xCBA14D` | 77 | metadata-block | confirmed | upgrade-metadata block (K + tftp URL + demo_1500 + demo_1500@sunmedia, NUL-terminated); two copies byte-ide... |
| R46 | `0xCBA14D` | `0xCBC000` | 7,859 | erased-padding-ff | confirmed | maximal 0xFF run; erased/padding interpretation probable (bytes confirmed) |
| R47 | `0xCBC000` | `0xCBC010` | 16 | trailer | confirmed | 16-byte trailer: 8 zero bytes + '!BCV' + CRC32-BE over [0, trailer); CRC verified |

Visual map (1 character ≈ 133,530 bytes):

```
PPPFPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP
H=block-header S=SPHE-header P=opaque-payload F=0xFF-padding Z=zero-padding
M=metadata R=repeated-run T=trailer ?=unknown
```

---

## 4. Inner block headers

All three headers share the same 32-byte fixed layout, followed by a table of `0x1C`-byte (7 × `u32`) entries. Values below are little-endian unless marked BE.

| Offset | Field | `0x10000` | `0x26400` | `0x80000` | Test result | Confidence |
|---|---|---|---|---|---|---|
| `+0x00` | `u32` checksum-like | `0x0297290C` | `0x6EC6DBD0` | `0x644738E5` | matches **no** CRC32/CRC32C/Adler-32/byte-sum of the header, its payload or the whole preceding region | unresolved |
| `+0x04` | `u32` type/flags | `0x00000001` | `0x00000001` | `0x00000001` | constant across all three headers (LE) | probable |
| `+0x08` | `u32` flags | `0x40000000` | `0x40000000` | `0x40000000` | constant across all three headers (LE) | probable |
| `+0x0C` | `u32` next-header offset | `0x00026400` | `0x00080000` | `0x00000000` | LE points exactly at the next measured header (or `0` terminator); BE points nowhere valid | **confirmed** (as a chain pointer) |
| `+0x10` | `u32` payload start | `0x00010400` | `0x00026800` | `0x00081000` | LE lands exactly on an FF-run end / payload start; BE does not | **confirmed** (as a payload pointer) |
| `+0x14` | `u32` first-section length | `0x00015F90` (90,000) | `0x00015058` (86,104) | `0x0017CC58` (1,559,640) | `payload_start + value` lands exactly on an `0xFF` run start at **all three** headers: `0x10400+0x15F90=0x26390`, `0x26800+0x15058=0x3B858`, `0x81000+0x17CC58=0x1FDC58`; BE readings do not | **probable** (length; vendor name unknown) |
| `+0x18` | `u32` | `0x8FF00000` | `0x81600000` | `0x80010000` | low half `0x0000`, high half `0x8FF0/0x8160/0x8001`; no boundary match | unresolved |
| `+0x1C` | `u32` size-like | `0x00015F90` | `0x0002F460` | `0x003E5538` | differs from `+0x14` in blocks 2–3 | unresolved |

> Note on `+0x14`: the test is `payload_start + u32le(+0x14) == start of an 0xFF run`. It passes at all three headers, including the short 112-byte run at `0x26390` that the >=256-byte run inventory does not report; the scanner derives that padding run from the header so the region map stays byte-accurate. `+0x1C` equals `+0x14` at header #1 but differs at the other two, so the pair is probably "used size" vs "allocated size" — still a hypothesis.

**Table entries** (stride `0x1C`, 7 × `u32` LE): entry `[0]` is a constant type tag (`0x80000001` in block 2 entry 0, `0x80000002` elsewhere), `[2]` is a checksum-like value, `[3]`/`[4]` are `0x400`-aligned offsets, `[5]` is flag-like (`0x81…`). Entry semantics are unresolved; the stride itself is confirmed by the marker offsets (`0x26420 + n×0x1C`, `0x80020 + n×0x1C`).

**Chain test (confirmed):** starting at `0x10000`, the LE `+0x0C` values visit `0x10000 → 0x26400 → 0x80000 → 0`. No header is visited twice, and the terminator is `0`. This is the strongest structural result in the image.

---

## 5. Outer `SPHE15` header at `0xCBA000`

256 bytes. First 32 bytes:

```
53 50 48 45 31 35 80 00  21 4d 64 29 00 a0 c3 00
e9 07 03 18 11 07 2f 32  23 10 62 00 01 00 62 00
```

| Offset | Reading | LE value | BE value | Hypothesis | Test | Confidence |
|---|---|---|---|---|---|---|
| `+0x00` | 6 bytes | `SPHE15` | — | magic | exact byte match, unique in file | **confirmed** |
| `+0x06` | `u16` | `0x0080` (128) | `0x8000` (32768) | header length / version | 128 ≠ 256-byte header; version unproven | unresolved |
| `+0x08` | `u32` | `0x29644D21` | `0x214D6429` | build timestamp or checksum | LE `0x29644D21` = 2004-03-19 / BE = 1977-01-16; neither matches the 2025-03-26 public date. No checksum match. | rejected as timestamp; checksum unresolved |
| `+0x0C` | `u32` | **`0x00C3A000`** (12,820,480) | `0x00A0C300` (10,535,680) | **length of region beginning at `0x80000`** | `0x80000 + 0xC3A000 = 0xCBA000` **exactly** — the header's own offset. BE lands at `0xA8C300`, inside opaque payload. | **probable** (value confirmed; field semantics probable) |
| `+0x10..+0x1F` | 16 bytes | `u16`s `0x07E9 0x1803 0x0711 0x322F 0x1023 0x0062 0x0001 0x0062` | — | version/date table | no date decoding matches the release date; no boundary match | unresolved |
| `+0x20..+0x63` | 68 bytes | `u32`s incl. `19, 224, 5, 224, 0x00E00000, 0x60000000, 0x10000014, 0xFF000000, 0x0105FF04, 0x00E01000, 0xB0000268, 0x044800E9` | — | entry-point/load-address/size candidates | no value equals a measured file offset or boundary | unresolved |
| `+0x64..+0xFB` | 152 bytes | all `0x00` | — | reserved / zero padding | 152 consecutive zero bytes verified | **confirmed** (as zero padding) |
| `+0xFC` | `u32` | `0xDB1E7B0A` | `0x0A7B1EDB` | checksum of header / metadata | matches no CRC32/CRC32C/Adler-32/byte-sum of the header, the metadata block or the payloads | unresolved |

**The central length-field test (PLAN.md):** the bytes at `0xCBA00C` are `00 A0 C3 00`. Read little-endian they are `0x00C3A000`, and `0xCBA000 − 0x80000 = 0xC3A000` **exactly**. The test is performed, not assumed: the scanner searches for the inner-header chain, derives `0x80000` as the last header, and checks `last_header + field_value == header_offset`. Both endian readings are tested; only LE lands on the header. The field is nevertheless labelled *probable*, because "length" is an interpretation — the arithmetic identity alone cannot prove the vendor's intent.

---

## 6. Metadata blocks

Two 77-byte blocks, byte-identical (SHA-256 `f458a3268bc68ba6c69b3124c9550fcdd9d10717eadb85d28f71aa27fb5980e9`):

```
4B 00                                   "K", NUL
74 66 74 70 3A 2F 2F ...                "tftp://cdtftp01/user name/rom_net_upgrade.bin", NUL
64 65 6D 6F 5F 31 35 30 30 00           "demo_1500", NUL
64 65 6D 6F 5F 31 35 30 30 40 ...       "demo_1500@sunmedia", NUL
FF ... FF                               padding to 77 bytes
```

| Field | Copy A (`0x7F01C`) | Copy B (`0xCBA100`) | Result |
|---|---|---|---|
| Length | 77 | 77 | equal (confirmed) |
| SHA-256 | `f458a326…5980e9` | `f458a326…5980e9` | equal (confirmed) |
| Field 0 | `K` | `K` | equal |
| Field 1 | `tftp://cdtftp01/user name/rom_net_upgrade.bin` | same | equal |
| Field 2 | `demo_1500` | same | equal |
| Field 3 | `demo_1500@sunmedia` | same | equal |
| Preceding context | `FF` run (padding) | `00 00 00 00 0A 7B 1E DB` | **different** |
| Following context | `FF` run | `FF` run | equal |

The blocks are confirmed identical; their *role* (primary vs backup copy, or two members of a list) is unresolved. The 8 bytes before copy B end with `0A 7B 1E DB` — the same bytes as the outer header's `+0xFC` (`0xDB1E7B0A` LE). That is the only occurrence of that byte sequence in the file.

---

## 7. Trailer and the `!BCV` bytes

Final 16 bytes at `0xCBC000`:

```
00 00 00 00 00 00 00 00   21 42 43 56   53 EF 35 DD
```

| Test | Result |
|---|---|
| 8-byte zero prefix | all zero — **confirmed** |
| ASCII at `+0x08` | `!BCV` (`21 42 43 56`) — **confirmed** |
| CRC-32 (IEEE) of `[0, 0xCBC000)` | `0x53EF35DD` — **matches the stored big-endian value exactly** |
| CRC-32 of `[0, 0xCBC000)` stored little-endian | `0xDD35EF53` — does not match |
| CRC-32C of `[0, 0xCBC000)` | `0xC2026742` — does not match |
| Adler-32 of `[0, 0xCBC000)` | `0x62775CA3` — does not match |
| Byte-sum, MD5, SHA-1, SHA-256 | no match |

**Interpretation:** the trailer is a footer whose last four bytes are a big-endian CRC-32 over the whole image minus the final 16 bytes. This is **confirmed** by exact recomputation. Because the covered range includes the `SPHE15` length field and both metadata copies, the CRC also proves those bytes are as-vendor-produced. The semantic meaning of the literal text `!BCV` (and whether `S` in `!BCVS` belongs to a longer tag) remains **unresolved**; it may be a vendor magic or a version tag.

Relationship to the length field: the CRC covers `[0, 0xCBC000)`, which contains `0xCBA000 + 0xC3A000` bytes; the length field is *inside* the CRC-covered range, so the trailer does not independently validate the length interpretation — it only proves the bytes are unmodified.

---

## 8. Checksum-field test matrix

Every checksum-like field was tested against CRC-32 (IEEE), CRC-32C, Adler-32 and byte-sum, in both storage endiannesses, over these ranges: the header itself, the header's payload, the whole block, `[0, header)`, `[0, 0xCBA000)`, `[0x80000, 0xCBA000)` and the metadata block.

| Field | LE value | BE value | Matches | Verdict |
|---|---|---|---|---|
| `SPHE+0x08` @ `0xCBA008` | `0x29644D21` | `0x214D6429` | none | unresolved |
| `SPHE+0xFC` @ `0xCBA0FC` | `0xDB1E7B0A` | `0x0A7B1EDB` | none | unresolved |
| `inner+0x00` @ `0x10000` | `0x0297290C` | `0x0C299702` | none | unresolved |
| `inner+0x00` @ `0x26400` | `0x6EC6DBD0` | `0xD0DBC66E` | none | unresolved |
| `inner+0x00` @ `0x80000` | `0x644738E5` | `0xE5384764` | none | unresolved |

Only the trailer CRC-32 is confirmed. No header field matches any tested algorithm/range, so the scanner does **not** claim any header checksum is understood.

---

## 9. Alignment analysis

| Alignment | Aligned boundary offsets | Remainder of file size |
|---|---|---|
| 16 bytes | `0x0, 0x1000, 0x5CD0, 0x7E00, 0xFE00, 0x10000, 0x10400, 0x26400, 0x26800, 0x3BC00, 0x80000, 0x81000, 0x1FE000, 0xCB9000, 0xCBA000, 0xCBA100, 0xCBC000, 0xCBC010` | 0 |
| 512 bytes | `0x0 … 0xCBC000` (15 offsets) | 16 |
| 4 KiB | `0x0, 0x1000, 0x10000, 0x80000, 0x81000, 0x1FE000, 0xCB9000, 0xCBA000, 0xCBC000` | 16 |
| 64 KiB | `0x0, 0x10000, 0x80000` | 49,168 |

The inner headers are `0x200`-aligned (all three) and the payload starts are `0x400`-aligned. The header-derived section end `0x26390` is 16-byte aligned (mod 512 = 400). `0xFF` run *ends* are mostly `0x400`-aligned (the two exceptions are `0x7F01C`, mod 512 = 28, and `0xCBC000`, mod 512 = 333); run *starts* are mostly unaligned, consistent with "payload ends, then erase padding to the next boundary". Zero-run boundaries are unaligned.

---

## 10. Payload character (ambiguity preserved)

* **Entropy:** block 0 averages ~6.8 bits/byte with zero padding; `0x10000–0x40000` ≈ 7.97; the `0x50000–0x7F000` band is almost entirely `0xFF` (entropy 0); `0x80000–0xCB9000` is uniformly ≈ 7.997; the `0xCBA000–0xCBC000` band is low (header + metadata + `0xFF`). High entropy is recorded as a property, **not** labelled encryption or compression.
* **Strings:** 21,653 ASCII strings ≥ 6 characters, all random-looking; **0** UTF-16LE strings. No `sunplus`, `version`, `copyright`, `linux`, `ecos` or `u-boot` keywords.
* **Signatures:** no ELF, uImage, ZIP, SquashFS, UBIFS, bzip2, XZ, LZ4, PNG, JPEG, GIF, PDF, tar, cpio or Mach-O magic. Two-byte magics (gzip `1F 8B`, zlib `78 9C/01/DA`, JFFS2 `85 19`, `MZ`) occur at rates consistent with chance in 13 MB and are reported as "no evidence", not as embedded files.
* **Repeated blocks:** a 16-byte pattern `556db9bb92d37f2d9464a989b6ac7902` occurs 1,064 times in 9 contiguous runs (longest 571 repeats at `0xDA30`); a second pattern `d3cf326fc991d5393a3dc06bfa5942ab` occurs 15 times at `0x105C0`. Their role (filler, test pattern, compressed zero block) is unresolved.

---

## 11. What PHASE 01 establishes for later phases

| Result | Confidence | Consequence |
|---|---|---|
| Image is a 4-block vendor container with an outer header and trailer | confirmed (structure) | PHASE 03 should carve at the measured block boundaries, not at signature hits |
| Inner header chain `0x10000 → 0x26400 → 0x80000 → 0` | confirmed | block list is complete; no hidden fourth header |
| `+0x10` LE = payload start | confirmed | carve payloads at `0x10400`, `0x26800`, `0x81000` |
| `+0x14` LE = first-section length | probable (3/3 exact) | section ends at `0x26390`, `0x3B858`, `0x1FDC58`; the scanner derives these padding runs for the map |
| `0xCBA00C` LE = `0xC3A000` = `0xCBA000 − 0x80000` | probable | outer header length field; do not treat as proven vendor semantics |
| Trailer CRC-32-BE over `[0, 0xCBC000)` | confirmed | any later patched/reconstructed image can be integrity-checked the same way |
| Metadata copies are byte-identical | confirmed | either copy can seed the upgrade-format investigation |
| Payload contents | unresolved | PHASE 03/04: try LZMA/gzip/zlib/LZ4/custom decoders per block; log every attempt |

---

## 12. Reproduction

```sh
python3 tools/scan_image.py scan      # writes reports/region-map.{json,csv}, appends analysis-log.jsonl
python3 tools/scan_image.py verify    # 15 checks: identity, coverage, region hashes, trailer, chain, metadata
python3 tools/scan_image.py status    # short summary
python3 -m unittest discover -s tests # 42 PHASE 01 tests + 32 PHASE 00 tests
```

The scanner never writes to the input image. All outputs record the input SHA-256 and per-region SHA-256 so any row can be re-derived from the bytes. Tool versions are recorded in `reports/tooling.json`; every scan appends a `container-scan` entry to `reports/analysis-log.jsonl`.
