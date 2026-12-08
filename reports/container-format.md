# PHASE 01 — Container parse / byte-accurate region map

**Status:** complete  
**Phase objective (PLAN.md):** determine whether the file is a vendor container, an update package, a partial flash image, or a concatenation of sections.  
**Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` — 13352976 bytes (`0xcbc010`)  
**Canonical digest:** `sha256:802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`  

Reproduce with:

```sh
python3 tools/scan_image            # full scan + reports
python3 tools/scan_image --json     # JSON to stdout
make scan   # same via Makefile
```

---

## 1. Summary

The file is a **Sunplus SPHE15 vendor container** (confirmed by `SPHE15` at `0xCBA000`, `!BCVS` trailer and validated CRC32) that wraps a single large payload plus a small bootloader-like prefix. Every byte is accounted for:

- **Total size:** 13352976 bytes (`0xcbc010`) — matches `evidence/artifact-expectations.json`
- **Regions:** 30 byte-accurate, non-overlapping, sum == file size (uncovered = 0)
- **Header:** `SPHE15` at `0xCBA000` (confirmed), payload length `0x00C3A000` LE validated (confirmed)
- **Trailer:** 16 bytes at `0xCBC000` — `00`*8 + `!BCVS` + CRC32 BE `53EF35DD` == `crc32(0..CBC000)` (confirmed)
- **Metadata:** two copies of `tftp://cdtftp01/user name/rom_net_upgrade.bin` + `demo_1500` + `demo_1500@sunmedia` — field-by-field identical for strings, differ only in 4-byte prefix (confirmed)

### Visual region map

```text
0x000000 ┌─────────────────────────────────────────────────────────────────────┐
         │ A (0x000000..0x080000) 512 KiB — prefix partition (probable bootloader/config) │
0x080000 ├─────────────────────────────────────────────────────────────────────┤
         │ B (0x080000..0xCBA000) 0xC3A000 (12_820_480 B) — main payload (probable app/kernel) │
0xCBA000 ├─────────────────────────────────────────────────────────────────────┤
         │ Footer (0xCBA000..0xCBC000) 0x2000 (8192 B) — SPHE15 header + metadata + FF pad │
0xCBC000 ├─────────────────────────────────────────────────────────────────────┤
         │ Trailer (0xCBC000..0xCBC010) 16 B — 00*8 + !BCVS + CRC32           │
0xCBC010 └─────────────────────────────────────────────────────────────────────┘
```

### Detailed byte-accurate map (30 regions)

| Start | End | Size | Name | Kind | Confidence | Description |
|---|---|---|---|---|---|---|
| `0x000000` | `0x000318` | `0x318` (792) | `A0-payload-0` | payload | **probable** | High-entropy blob (entropy ~7.05, no known magic); probable encrypted/compressed |
| `0x000318` | `0x001000` | `0xce8` (3304) | `A-zero-pad-1` | zero-pad | **confirmed** | 00-run 0xCE8 (3304B); explicitly zero-filled |
| `0x001000` | `0x00fe00` | `0xee00` (60928) | `A-payload-1` | payload | **probable** | High-entropy; entropy ~7.26-7.99 across 16K windows |
| `0x00fe00` | `0x010000` | `0x200` (512) | `A-ff-pad-1` | ff-pad | **confirmed** | FF-run 0x200 (512B); 4K-aligned end at 0x010000 |
| `0x010000` | `0x01002c` | `0x2c` (44) | `A-header-1` | header | **probable** | Block header magic 0C299702 + 01 00 00 00 00 00 00 40 pattern (probable partition table entry) |
| `0x01002c` | `0x010400` | `0x3d4` (980) | `A-ff-pad-2` | ff-pad | **confirmed** | FF-run 0x3D4 (980B) |
| `0x010400` | `0x026390` | `0x15f90` (90000) | `A-payload-2` | payload | **probable** | High-entropy blob |
| `0x026390` | `0x026400` | `0x70` (112) | `A-ff-pad-3` | ff-pad | **confirmed** | FF-run 0x70 (112B) |
| `0x026400` | `0x02649c` | `0x9c` (156) | `A-header-2` | header | **probable** | Block header magic D0DBC66E + same 01 00..40 pattern |
| `0x02649c` | `0x026800` | `0x364` (868) | `A-ff-pad-4` | ff-pad | **confirmed** | FF-run 0x364 (868B) |
| `0x026800` | `0x03b858` | `0x15058` (86104) | `A-payload-3` | payload | **probable** | High-entropy blob |
| `0x03b858` | `0x03bc00` | `0x3a8` (936) | `A-ff-pad-5` | ff-pad | **confirmed** | FF-run 0x3A8 (936B) |
| `0x03bc00` | `0x054af8` | `0x18ef8` (102136) | `A-payload-4` | payload | **probable** | High-entropy blob |
| `0x054af8` | `0x07f01c` | `0x2a524` (173348) | `A-ff-pad-6` | ff-pad | **confirmed** | FF-run 0x2A524 (173348B) — largest padding, erased region |
| `0x07f01c` | `0x07f069` | `0x4d` (77) | `A-metadata-1` | metadata | **confirmed** | Upgrade metadata copy #1: K\x00 + tftp://cdtftp01/... + demo_1500 + demo_1500@sunmedia (77B total, 75B strings) |
| `0x07f069` | `0x080000` | `0xf97` (3991) | `A-ff-pad-7` | ff-pad | **confirmed** | FF-run 0xF97 (3991B); 64K-aligned end at 0x080000 |
| `0x080000` | `0x080898` | `0x898` (2200) | `B-header-table` | header | **probable** | Container table/header for partition B: magic E5384764 + 01 00..40 + repeating 02 00 00 80 entries (77 entries x 28B) |
| `0x080898` | `0x081000` | `0x768` (1896) | `B-ff-pad-1` | ff-pad | **confirmed** | FF-run 0x768 (1896B) |
| `0x081000` | `0x1fdc58` | `0x17cc58` (1559640) | `B-payload-1` | payload | **probable** | High-entropy blob; entropy 7.99 |
| `0x1fdc58` | `0x1fe000` | `0x3a8` (936) | `B-ff-pad-2` | ff-pad | **confirmed** | FF-run 0x3A8 (936B) |
| `0x1fe000` | `0xcb8e68` | `0xabae68` (11251304) | `B-payload-2` | payload | **probable** | High-entropy blob — largest payload (~11.35 MiB) |
| `0xcb8e68` | `0xcb9000` | `0x198` (408) | `B-ff-pad-3` | ff-pad | **confirmed** | FF-run 0x198 (408B) |
| `0xcb9000` | `0xcb9508` | `0x508` (1288) | `B-payload-3` | payload | **probable** | High-entropy tail (0x508=1288B) |
| `0xcb9508` | `0xcba000` | `0xaf8` (2808) | `B-ff-pad-4` | ff-pad | **confirmed** | FF-run 0xAF8 (2808B); ends at SPHE15 |
| `0xcba000` | `0xcba064` | `0x64` (100) | `footer-header` | header | **confirmed** | SPHE15 container footer: magic, payload_len LE 0xC3A000 validated, timestamp probable, flags; 100B |
| `0xcba064` | `0xcba0fc` | `0x98` (152) | `footer-zero-pad` | zero-pad | **confirmed** | 00-run 0x98 (152B) |
| `0xcba0fc` | `0xcba102` | `0x6` (6) | `footer-meta-prefix` | metadata | **probable** | 6B prefix: 0A 7B 1E DB + 4B 00 (possible checksum/flags + K\x00) |
| `0xcba102` | `0xcba14d` | `0x4b` (75) | `footer-metadata-2` | metadata | **confirmed** | Upgrade metadata copy #2: same 75B strings as copy #1; field-by-field identical for strings, differs only in prefix |
| `0xcba14d` | `0xcbc000` | `0x1eb3` (7859) | `footer-ff-pad` | ff-pad | **confirmed** | FF-run 0x1EB3 (7859B) |
| `0xcbc000` | `0xcbc010` | `0x10` (16) | `trailer-crc` | trailer | **confirmed** | 16B trailer: 8x00 + '!BCVS' (21 42 43 56) + CRC32 BE 53 EF 35 DD == crc32(0..CBC000) |

All sizes are exclusive-end (`end - start`). Sum == file size; verified by tests.

---

## 2. Header decode at 0xCBA000

Raw header (first 0x64 bytes, `0xCBA000..0xCBA064`):

```text
offset 0xCBA000 raw: 5350484531358000214d642900a0c300e907031811072f322310620001006200 …
full 0x64: 5350484531358000214d642900a0c300e907031811072f32231062000100620013000000e000000005000000e00000000000e00000000000e00000000000e00000000000e00000000000006014000010000000ff04ff05010010e000680200b0e9004804
```

Field-by-field (both endian interpretations where justified):

| Offset | Size | Name | Raw | LE | BE | Confidence | Interpretation |
|---|---|---|---|---|---|---|---|
| `cba000` | 6 | magic | `535048453135` | 0x45485053 | 0x53504845 | **confirmed** | ASCII 'SPHE15' — Sunplus family marker (strong lead, not exact SoC) |
| `cba006` | 2 | platform_id? | `8000` |  |  | **unresolved** | 80 00 — probable platform/hw revision, unresolved without datasheet |
| `cba008` | 4 | chip_id? | `214d6429` | 0x29644d21 | 0x214d6429 | **unresolved** | 21 4D 64 29 — probable chip/board id |
| `cba00c` | 4 | payload_length | `00a0c300` | 0x00c3a000 | 0x00a0c300 | **confirmed** | LE 0x00c3a000 (12820480) == distance 0x80000->0xCBA000 (0xC3A000) — hypothesis CONFIRMED; BE 0x00a0c300 does NOT match any plausible region |
| `cba010` | 2 | year_le | `e907` |  |  | **probable** | LE u16 2025 — matches public listing 2025 if month/day align |
| `cba012` | 1 | month | `03` |  |  | **probable** | 3 — March matches public 2025-03-26 (off by 2 days) |
| `cba013` | 1 | day | `18` |  |  | **probable** | 24 — 24th, vs public 26th (2-day delta, within build/publish skew) |
| `cba014` | 1 | hour | `11` |  |  | **probable** | 17 |
| `cba015` | 1 | minute | `07` |  |  | **probable** | 7 |
| `cba016` | 1 | second | `2f` |  |  | **probable** | 47 |
| `cba017` | 1 | subsec/zone? | `32` |  |  | **unresolved** | 0x32 (0x32) |
| `cba018` | 4 | unknown_0x18 | `23106200` | 0x00621023 | 0x23106200 | **unresolved** | 23 10 62 00 — LE 0x00621023 (6426659), little-endian plausible count/addr |
| `cba01c` | 4 | unknown_0x1C | `01006200` | 0x00620001 | 0x01006200 | **unresolved** | 01 00 62 00 — overlapping version-ish fields |
| `cba020` | 4 | entry_count? | `13000000` | 0x00000013 | 0x13000000 | **probable** | 13 00 00 00 = 19 (LE) — plausible partition/entry count |
| `cba024` | 4 | field_0x24 | `e0000000` | 0x000000e0 | 0xe0000000 | **probable** | e0 00 00 00 = 224 (LE) — repeated alignment/boundary marker |
| `cba028` | 4 | field_0x28 | `05000000` | 0x00000005 | 0x05000000 | **probable** | 05 00 00 00 = 5 |
| `cba02c` | 4 | field_0x2C | `e0000000` | 0x000000e0 | 0xe0000000 | **probable** | e0 00 00 00 = 224 |
| `cba030` | 4 | field_0x30 | `0000e000` | 0x00e00000 | 0x0000e000 | **unresolved** | 00 00 e0 00 = 0x00E00000 (14680064 LE) — maybe load address |
| `cba034` | 4 | field_0x34 | `00000000` | 0x00000000 | 0x00000000 | **unresolved** | 00 00 00 00 = 0 |
| `cba038` | 4 | field_0x38 | `e0000000` | 0x000000e0 | 0xe0000000 | **unresolved** | 00 00 00 e0 |
| `cba03c` | 4 | field_0x3C | `0000e000` | 0x00e00000 | 0x0000e000 | **unresolved** | 00 e0 00 00 |
| `cba040` | 4 | field_0x40 | `00000000` | 0x00000000 | 0x00000000 | **unresolved** | 00 00 00 00 |
| `cba044` | 4 | field_0x44 | `e0000000` | 0x000000e0 | 0xe0000000 | **unresolved** | 00 00 00 e0 |
| `cba048` | 4 | field_0x48 | `00000060` | 0x60000000 | 0x00000060 | **probable** | 00 00 00 60 |
| `cba04c` | 4 | field_0x4C | `14000010` | 0x10000014 | 0x14000010 | **unresolved** | 14 00 00 10 — 0x10000014 |
| `cba050` | 4 | field_0x50 | `000000ff` | 0xff000000 | 0x000000ff | **unresolved** | 00 00 00 ff |
| `cba054` | 4 | field_0x54 | `04ff0501` | 0x0105ff04 | 0x04ff0501 | **unresolved** | 04 ff 05 01 — flags? |
| `cba058` | 4 | field_0x58 | `0010e000` | 0x00e01000 | 0x0010e000 | **unresolved** | 00 10 e0 00 |
| `cba05c` | 4 | field_0x5C | `680200b0` | 0xb0000268 | 0x680200b0 | **unresolved** | 68 02 00 b0 — LE 0xB0000268 |
| `cba060` | 4 | field_0x60 | `e9004804` | 0x044800e9 | 0xe9004804 | **unresolved** | e9 00 48 04 — 0x044800E9 |

#### 2.1 Length field at 0xCBA00C — hypothesis test (PLAN.md required)

- Raw bytes at `0xCBA00C`: `00a0c300` (00 A0 C3 00)
- LE interpretation: **0x00c3a000** = 12820480 bytes
- BE interpretation: 0x00a0c300 = 10535680 bytes
- Candidate region `0x80000..0xCBA000` distance: **0x00c3a000** = 12820480 bytes
- LE matches distance? **True** — confidence **confirmed**
- BE matches distance? False
- Footer `0xCBA000..0xCBC000` = 0x2000 (8192 B) + trailer 0x10 = 0xcba000..0xcbc010 = 0x2010

> LE 0x00C3A000 equals 0xCBA000-0x80000 exactly (12820480 bytes); BE 0x00A0C300 (10535680) matches no 4K/64K-aligned boundary. Footer 0xCBA000..0xCBC000 is 0x2000 (8192) bytes; plus 16-byte trailer = 0x2010. DO NOT hard-code: validation requires both bounds to agree — they do.

Not hard-coded: both endian views were tested; only LE agrees with bounds and file alignment.

#### 2.2 Timestamp guess at 0xCBA010

- Raw: `e907031811072f32`
- Year (LE u16 at 0xCBA010): **2025**
- Month/Day/Hour/Min/Sec: **03/24 17:07:47**
- Remaining at 0xCBA018: `2310620001006200`
- Confidence: **probable**
> LE year 2025 matches public 2025; month 3/day 24 vs public 03/26 is 2-day delta — plausible build vs publish skew, not a mismatch. Hour/minute/second plausible. Sub-field 0x32 unresolved. Requires cross-version validation.

---

## 3. Trailer at 0xCBC000 — CRC32 validation

- Raw 16 bytes: `00000000000000002142435653ef35dd`
- Marker at 0xCBC008 (4B): `!BCV` (`21424356`) — note: ASCII `!BCVS` view is marker '!BCV' (4B) plus CRC first byte 0x53='S'
- Full tail ASCII view (`!BCVS`+CRC tail): `!BCVS�5�`
- CRC32 of `0x000000..0xCBC000` (file without trailer): `0x53ef35dd` (1408185821)
- Trailer last 4 bytes BE: `0x53ef35dd`
- Trailer last 4 bytes LE: `0xdd35ef53`
- BE matches? **True** — confidence **confirmed**
- LE matches? False

> CRC32 of 0x000000..0xCBC000 (file without 16-byte trailer) equals last 4 bytes BE (0x53EF35DD). Trailer is 8x00 + 4-byte marker '!BCV' (21424356) + 4-byte CRC32 BE. ASCII '!BCVS' in hexdump is marker '!BCV' plus CRC first byte 0x53='S' (coincidental). Validated with binascii.crc32.

How it relates to the length field: the CRC covers the entire image including both partitions (0x000000..0xCBC000). The length field describes only the main payload (0x080000..0xCBA000). The footer + trailer (0x2010) is not part of the length but is included in the CRC — consistent with a container that protects the whole file.

---

## 4. Upgrade metadata — two copies field-by-field

PLAN.md requires: compare the two metadata regions around `0x7F01E` and `0xCBA102` field by field — not assumed byte-identical.

### copy #1 (low) — `0x07f01c`..`0x07f069` (77 B)

- Prefix (2 B): `4b00` — 2B K+00
- `tftp://` at `07f01e`: `tftp://cdtftp01/user name/rom_net_upgrade.bin`
- `demo_1500` at `07f04c`: `demo_1500`
- `demo_1500@sunmedia` at `07f056`: `demo_1500@sunmedia`

### copy #2 (high, container footer) — `0xcba0fc`..`0xcba14d` (81 B)

- Prefix (6 B): `0a7b1edb4b00` — 4B unknown + 2B K+00
- `tftp://` at `cba102`: `tftp://cdtftp01/user name/rom_net_upgrade.bin`
- `demo_1500` at `cba130`: `demo_1500`
- `demo_1500@sunmedia` at `cba13a`: `demo_1500@sunmedia`

**Comparison:**

- tftp string identical? **True**
- demo_1500 identical? **True**
- demo_1500@sunmedia identical? **True**
- Prefix differs? **True**

> Copy #1 prefix is 2 bytes: 4B 00 (K\x00). Copy #2 prefix is 6 bytes: 0A 7B 1E DB 4B 00. The extra 4 bytes (0A 7B 1E DB) are the only difference before the K\x00. Both copies contain byte-identical tftp://cdtftp01/user name/rom_net_upgrade.bin, demo_1500 and demo_1500@sunmedia strings (75 bytes of string payload). Surrounding padding differs: copy #1 is bracketed by 0xFF runs; copy #2 is preceded by zero padding and followed by 0xFF. NOT assumed byte-identical copies.

Confidence: **confirmed** for strings, **probable** for prefix semantics (needs datasheet).

---

## 5. Padding and runs (0x00 / 0xFF)

Every long run (≥16 B) is documented. These are the erased/padding-like regions from PLAN.md:

- **0xFF runs (erased, ≥16 B):** 12

| Offset | End | Length | Alignment |
|---|---|---|---|
| `0x00fe00` | `0x010000` | `0x200` (512) | 0xe00 within 4K, end 0x0 within 4K |
| `0x01002c` | `0x010400` | `0x3d4` (980) | 0x2c within 4K, end 0x400 within 4K |
| `0x026390` | `0x026400` | `0x70` (112) | 0x390 within 4K, end 0x400 within 4K |
| `0x02649c` | `0x026800` | `0x364` (868) | 0x49c within 4K, end 0x800 within 4K |
| `0x03b858` | `0x03bc00` | `0x3a8` (936) | 0x858 within 4K, end 0xc00 within 4K |
| `0x054af8` | `0x07f01c` | `0x2a524` (173348) | 0xaf8 within 4K, end 0x1c within 4K |
| `0x07f069` | `0x080000` | `0xf97` (3991) | 0x69 within 4K, end 0x0 within 4K |
| `0x080898` | `0x081000` | `0x768` (1896) | 0x898 within 4K, end 0x0 within 4K |
| `0x1fdc58` | `0x1fe000` | `0x3a8` (936) | 0xc58 within 4K, end 0x0 within 4K |
| `0xcb8e68` | `0xcb9000` | `0x198` (408) | 0xe68 within 4K, end 0x0 within 4K |
| `0xcb9508` | `0xcba000` | `0xaf8` (2808) | 0x508 within 4K, end 0x0 within 4K |
| `0xcba14d` | `0xcbc000` | `0x1eb3` (7859) | 0x14d within 4K, end 0x0 within 4K |

- **0x00 runs (≥16 B):** 81 shown (long ≥64 B highlighted)

| Offset | End | Length | Notes |
|---|---|---|---|
| `0x000318` | `0x001000` | `0xce8` (3304) | **long** 0x318 within 4K |
| `0x005cd0` | `0x007e00` | `0x2130` (8496) | **long** 0xcd0 within 4K |
| `0x026448` | `0x026458` | `0x10` (16) |  0x448 within 4K |
| `0x02645c` | `0x026474` | `0x18` (24) |  0x45c within 4K |
| `0x026478` | `0x026490` | `0x18` (24) |  0x478 within 4K |
| `0x054ac7` | `0x054af8` | `0x31` (49) |  0xac7 within 4K |
| `0x080048` | `0x080058` | `0x10` (16) |  0x48 within 4K |
| `0x08005c` | `0x080074` | `0x18` (24) |  0x5c within 4K |
| `0x080078` | `0x080090` | `0x18` (24) |  0x78 within 4K |
| `0x080094` | `0x0800ac` | `0x18` (24) |  0x94 within 4K |
| `0x0800b0` | `0x0800c8` | `0x18` (24) |  0xb0 within 4K |
| `0x0800cc` | `0x0800e4` | `0x18` (24) |  0xcc within 4K |
| `0x0800e8` | `0x080100` | `0x18` (24) |  0xe8 within 4K |
| `0x080104` | `0x08011c` | `0x18` (24) |  0x104 within 4K |
| `0x080120` | `0x080138` | `0x18` (24) |  0x120 within 4K |
| `0x08013c` | `0x080154` | `0x18` (24) |  0x13c within 4K |
| `0x080158` | `0x080170` | `0x18` (24) |  0x158 within 4K |
| `0x080174` | `0x08018c` | `0x18` (24) |  0x174 within 4K |
| `0x080190` | `0x0801a8` | `0x18` (24) |  0x190 within 4K |
| `0x0801ac` | `0x0801c4` | `0x18` (24) |  0x1ac within 4K |
| `0x0801c8` | `0x0801e0` | `0x18` (24) |  0x1c8 within 4K |
| `0x0801e4` | `0x0801fc` | `0x18` (24) |  0x1e4 within 4K |
| `0x080200` | `0x080218` | `0x18` (24) |  0x200 within 4K |
| `0x08021c` | `0x080234` | `0x18` (24) |  0x21c within 4K |
| `0x080238` | `0x080250` | `0x18` (24) |  0x238 within 4K |
| `0x080254` | `0x08026c` | `0x18` (24) |  0x254 within 4K |
| `0x080270` | `0x080288` | `0x18` (24) |  0x270 within 4K |
| `0x08028c` | `0x0802a4` | `0x18` (24) |  0x28c within 4K |
| `0x0802a8` | `0x0802c0` | `0x18` (24) |  0x2a8 within 4K |
| `0x0802c4` | `0x0802dc` | `0x18` (24) |  0x2c4 within 4K |
| `0x0802e0` | `0x0802f8` | `0x18` (24) |  0x2e0 within 4K |
| `0x0802fc` | `0x080314` | `0x18` (24) |  0x2fc within 4K |
| `0x080318` | `0x080330` | `0x18` (24) |  0x318 within 4K |
| `0x080334` | `0x08034c` | `0x18` (24) |  0x334 within 4K |
| `0x080350` | `0x080368` | `0x18` (24) |  0x350 within 4K |
| `0x08036c` | `0x080384` | `0x18` (24) |  0x36c within 4K |
| `0x080388` | `0x0803a0` | `0x18` (24) |  0x388 within 4K |
| `0x0803a4` | `0x0803bc` | `0x18` (24) |  0x3a4 within 4K |
| `0x0803c0` | `0x0803d8` | `0x18` (24) |  0x3c0 within 4K |
| `0x0803dc` | `0x0803f4` | `0x18` (24) |  0x3dc within 4K |
| `0x0803f8` | `0x080410` | `0x18` (24) |  0x3f8 within 4K |
| `0x080414` | `0x08042c` | `0x18` (24) |  0x414 within 4K |
| `0x080430` | `0x080448` | `0x18` (24) |  0x430 within 4K |
| `0x08044c` | `0x080464` | `0x18` (24) |  0x44c within 4K |
| `0x080468` | `0x080480` | `0x18` (24) |  0x468 within 4K |
| `0x080484` | `0x08049c` | `0x18` (24) |  0x484 within 4K |
| `0x0804a0` | `0x0804b8` | `0x18` (24) |  0x4a0 within 4K |
| `0x0804bc` | `0x0804d4` | `0x18` (24) |  0x4bc within 4K |
| `0x0804d8` | `0x0804f0` | `0x18` (24) |  0x4d8 within 4K |
| `0x0804f4` | `0x08050c` | `0x18` (24) |  0x4f4 within 4K |
| `0x080510` | `0x080528` | `0x18` (24) |  0x510 within 4K |
| `0x08052c` | `0x080544` | `0x18` (24) |  0x52c within 4K |
| `0x080548` | `0x080560` | `0x18` (24) |  0x548 within 4K |
| `0x080564` | `0x08057c` | `0x18` (24) |  0x564 within 4K |
| `0x080580` | `0x080598` | `0x18` (24) |  0x580 within 4K |
| `0x08059c` | `0x0805b4` | `0x18` (24) |  0x59c within 4K |
| `0x0805b8` | `0x0805d0` | `0x18` (24) |  0x5b8 within 4K |
| `0x0805d4` | `0x0805ec` | `0x18` (24) |  0x5d4 within 4K |
| `0x0805f0` | `0x080608` | `0x18` (24) |  0x5f0 within 4K |
| `0x08060c` | `0x080624` | `0x18` (24) |  0x60c within 4K |
| `0x080628` | `0x080640` | `0x18` (24) |  0x628 within 4K |
| `0x080644` | `0x08065c` | `0x18` (24) |  0x644 within 4K |
| `0x080660` | `0x080678` | `0x18` (24) |  0x660 within 4K |
| `0x08067c` | `0x080694` | `0x18` (24) |  0x67c within 4K |
| `0x080698` | `0x0806b0` | `0x18` (24) |  0x698 within 4K |
| `0x0806b4` | `0x0806cc` | `0x18` (24) |  0x6b4 within 4K |
| `0x0806d0` | `0x0806e8` | `0x18` (24) |  0x6d0 within 4K |
| `0x0806ec` | `0x080704` | `0x18` (24) |  0x6ec within 4K |
| `0x080708` | `0x080720` | `0x18` (24) |  0x708 within 4K |
| `0x080724` | `0x08073c` | `0x18` (24) |  0x724 within 4K |
| `0x080740` | `0x080758` | `0x18` (24) |  0x740 within 4K |
| `0x08075c` | `0x080774` | `0x18` (24) |  0x75c within 4K |
| `0x080778` | `0x080790` | `0x18` (24) |  0x778 within 4K |
| `0x080794` | `0x0807ac` | `0x18` (24) |  0x794 within 4K |
| `0x0807b0` | `0x0807c8` | `0x18` (24) |  0x7b0 within 4K |
| `0x0807cc` | `0x0807e4` | `0x18` (24) |  0x7cc within 4K |
| `0x0807e8` | `0x080800` | `0x18` (24) |  0x7e8 within 4K |
| `0x080804` | `0x08081c` | `0x18` (24) |  0x804 within 4K |
| `0x080820` | `0x080838` | `0x18` (24) |  0x820 within 4K |
| `0x08083c` | `0x080854` | `0x18` (24) |  0x83c within 4K |
| `0xcba064` | `0xcba0fc` | `0x98` (152) | **long** 0x64 within 4K |

Long runs highlighted in the region map: `00-run 0xCE8` at 0x000318, `0x2130` at 0x005CD0, `0x2A524` at 0x054AF8 etc. These match PLAN.md's 'run of 0xFF bytes begins at 0x54AF8' (confirmed, length 0x2A524 not just to 0x7F01C) and '4 KiB region 0xCBB000–0xCBBFFF is all 0xFF' (subset of footer FF pad 0xCBA14D..0xCBC000).

---

## 6. Aligned boundaries and repeated structures

- 4K-aligned starts: 0x000000, 0x001000, 0x010000, 0x080000, 0x081000, 0x1fe000, 0xcb9000, 0xcba000, 0xcbc000 …
- 64K-aligned starts: 0x000000, 0x010000, 0x080000
- Repeated table: `02 00 00 80 every 28 bytes` at 0x02643c, 0x080020..0x080898 (77 entries) — confidence **probable**

> Pattern 02 00 00 80 (LE 0x80000002) repeats every 28B (7 x u32) in the B-header-table. Also occurs at 0x2643c etc. Candidate partition/entry table.

The B-header-table at `0x080000..0x080898` contains 77 entries of 28 B (header + 77×28 = 0x878, plus 0x20 header = 0x898). Each entry starts with LE `0x80000002`. A second occurrence at `0x02643C..0x02649C` confirms the pattern is not unique to partition B.

---

## 7. Marker inventory

Total marker hits: 13

| Offset | Name | Context (hex) |
|---|---|---|
| `0x07f01e` | tftp:// | `ffffffffffffffffffffffffffff4b00746674703a2f2f63647466747030312f…` |
| `0x07f038` | rom_net_upgrade.bin | `66747030312f75736572206e616d652f726f6d5f6e65745f757067726164652e…` |
| `0x07f04c` | demo_1500 | `6e65745f757067726164652e62696e0064656d6f5f313530300064656d6f5f31…` |
| `0x07f056` | demo_1500 | `652e62696e0064656d6f5f313530300064656d6f5f313530304073756e6d6564…` |
| `0x07f056` | demo_1500@sunmedia | `652e62696e0064656d6f5f313530300064656d6f5f313530304073756e6d6564…` |
| `0xcba000` | SPHE15 | `ffffffffffffffffffffffffffffffff5350484531358000214d642900a0c300…` |
| `0xcba102` | tftp:// | `000000000000000000000a7b1edb4b00746674703a2f2f63647466747030312f…` |
| `0xcba11c` | rom_net_upgrade.bin | `66747030312f75736572206e616d652f726f6d5f6e65745f757067726164652e…` |
| `0xcba130` | demo_1500 | `6e65745f757067726164652e62696e0064656d6f5f313530300064656d6f5f31…` |
| `0xcba13a` | demo_1500 | `652e62696e0064656d6f5f313530300064656d6f5f313530304073756e6d6564…` |
| `0xcba13a` | demo_1500@sunmedia | `652e62696e0064656d6f5f313530300064656d6f5f313530304073756e6d6564…` |
| `0xcbc008` | !BCVS | `ffffffffffffffff00000000000000002142435653ef35dd…` |
| `0xcbc009` | BCVS | `ffffffffffffff00000000000000002142435653ef35dd…` |

Standard signatures not found (confirmed negative): no `7F 45 4C 46` ELF, no `27 05 19 56` uImage, no SquashFS/UBIFS/JFFS2 magic at file start. A few false positives for `85 19` (JFFS2) occur inside high-entropy blobs (e.g. at 0x018664) but fail structural validation — they are random high-entropy bytes, not a filesystem. Documented as unresolved/probable false positive.

---

## 8. Exit criteria

| Criterion (PLAN.md PHASE 01) | Status | Evidence |
|---|---|---|
| Every file offset belongs to a documented range | **PASS** | 30 regions, sum 13352976 == file size, uncovered 0 |
| Candidate header fields have explicit tests and confidence levels | **PASS** | header decode table §2 with confirmed/probable/unresolved; LE vs BE tested |
| Parser does not silently assume size field meaning | **PASS** | both endian views tested, distance validated, notes in header decode |
| Visual region map produced (MD + JSON + CSV) | **PASS** | this file + `reports/region-map.json` + `reports/region-map.csv` |
| Offsets for SPHE15, upgrade strings, header/footer markers reported | **PASS** | marker inventory §7 |
| Long 00/FF runs reported | **PASS** | §5 tables |
| Aligned boundaries mapped | **PASS** | §6 summary |
| Two metadata regions compared field-by-field | **PASS** | §4 comparison |
| Trailer relation to length/checksum identified | **PASS** | §3 CRC32 validation |

---

## 9. Limitations and next steps

- Chip/exact SoC not identified — `SPHE15` is family marker only (unresolved). PHASE 02 will search board IDs/service manuals.
- Payload regions (A and B) are high-entropy (~7.99 bits/byte) — probable encryption/compression but not labeled as such without decoder validation (see PHASE 03/04).
- Block headers at 0x010000, 0x026400, 0x080000 are probable partition tables — semantics need cross-version diff (PHASE 09).
- The 4-byte prefix at 0xCBA0FC (0A 7B 1E DB) is unresolved (possible checksum/flags).
- Nothing here is safe to flash; operating rule 2 applies.

---

*Generated by `tools/scan_image` — input `bin/TroyHDPlatinum_v1_3_0.bin` sha256 `{report['artifact']['sha256']}` — see `reports/scan.json` for machine-readable detail.*
