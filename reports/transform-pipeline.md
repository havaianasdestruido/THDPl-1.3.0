# PHASE 04 — Transform & integrity-layer pipeline

- **Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` (13,352,976 bytes / `0x0CBC010`)
- **SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`
- **Tool:** `tools/decode_payloads` (Python 3.11+ standard library only; read-only on `bin/`)
- **Checks:** 19/19 passed

## Verdict

The image has **two separable protection layers**, and PHASE 04 solves one of them:

1. **Stored-range integrity — solved and verified.** In addition to the
   PHASE 01 `!BCV` big-endian CRC-32/ISO-HDLC over the whole file, the
   `SPHE15` main header and `LOADER` record carry **CRC-32/MPEG-2**
   (`poly=0x04C11DB7`, `init=0xFFFFFFFF`, MSB-first, no reflection, `xorout=0`)
   over exact stored spans. All four recomputed values match the image.
2. **Payload confidentiality / obfuscation — still blocked.** Seven
   structural/plaintext regions need no cipher transform and are validated
   verbatim into `decoded/`. The remaining **nine regions** reject every
   stdlib compressor at offset 0 and remain inaccessible: four show strong
   16-byte block repetition (`PATTERN_A` / `PATTERN_B`, consistent with an
   ECB-style layer over zero/fill) and five are non-repeating high entropy.
   No unvalidated bytes are written to `decoded/`; each inaccessible region
   lists its exact blocker, missing requirement, ruled-out transforms and
   acceptance oracle below.

High entropy alone is never treated as proof of encryption. Where structure
is inferred (`PATTERN_A` as probable `E_K(00*16)`), that interpretation is
labelled *probable*; the block counts and alignments themselves are *confirmed*.

## 1. Solved integrity layers (recomputed on every run)

| Field | Endianness | Algorithm | Covered stored range | Stored | Computed | Status |
|---|---|---|---|---|---|---|
| `SPHE+0xFC` | LE u32 | CRC-32/MPEG-2 | `SPHE[0:0xFC]` (`0x0CBA000`..`0x0CBA0FC`) | `0xDB1E7B0A` | `0xDB1E7B0A` | verified |
| `SPHE+0x08` | LE u32 | CRC-32/MPEG-2 | `[0x0080000, 0x0CBA000)` (12,820,480 B) | `0x29644D21` | `0x29644D21` | verified |
| `LOADER+0x0E` | LE u32 (unaligned) | CRC-32/MPEG-2 | `[0x0026400, 0x0054A78)` (190,072 B) | `0x358E66DF` | `0x358E66DF` | verified |
| `size-4` (`!BCV`) | BE u32 | CRC-32/ISO-HDLC | `[0x0000000, 0x0CBC000)` (13,352,960 B) | `0x53EF35DD` | `0x53EF35DD` | verified |

### Cross-validation

- **Standard check vector:** `crc32_mpeg2(b"123456789") == 0x0376E6E7`,
  `crc32_mpeg2(b"") == 0xFFFFFFFF`. `crc32_mpeg2` uses slicing-by-4 over
  big-endian words with a bytewise tail; unit tests cross-check it against
  the literal single-table recurrence on every tail length.
- **Independent unencrypted SPHE15 sample:** the same three fields verify
  on the ECHOLINK S1+ reference image (`SPHE+0xFC = 0x747FAE40`,
  `SPHE+0x08 = 0x3E12D876` over `[0x80000, 0x770000)`,
  `LOADER+0x0E = 0x8BAACCF6` over `[0x10000, 0x59A9D)`).
- **In-firmware code:** reference `rec2_main` `0x80098620` (`+0x88620`) and
  `rec1_sub0` `0x817B7FD0` (`+0x68B78`) implement the exact bytewise
  table recurrence; `CheckCRC` (`0x817B9E3C`, `+0x6A9E4`) is called at
  `+0x6B20C` for `MAIN_HEAD.crc32` (`+0x08`, length `+0x0C`) and at `+0x6B300`
  for `LOADER_HEAD.crc32` (unaligned `lwl/lwr` at `+0x0E`, length `+0x12`).
  Header checks at `rec1_sub0+0x6AB98` / `rec2_main+0x6EB24` pass length
  `0xFC` and compare against `SPHE+0xFC`.
- **Parser/repair source:** `takitr/mycode:rom_parse/rom_header.cpp` uses
  the same polynomial table and repair order. Its `MAIN_HEAD_t` declaration
  packs one byte short in `reserve[]`; the firmware's own `calc_crc(hdr, 0xFC)`
  / `lwl/lwr 0xFC` check fixes `ui32HeaderCrc` unambiguously at **`+0xFC`**.

### Parsed plaintext headers

- **`SPHE15` @ `0x0CBA000`:** `bootloader_pages=128` (`128 * 0x1000 = 0x0080000`), `file_len=0x0C3A000` (ends exactly at the `SPHE15` header), build RTC `2025-03-24T17:07:47`, OUI `322310`, `sw_model=98`, `sw_version=1`, `hw_model=98`, `hw_version=19`.
- **`LOADER` @ `0x0054A78` (`0x80` B):** `main_ver=266`, `sub_ver=0`, `app_ver=1`, `bootloader_type=2`, `file_len=0x002E678` (reaches back to descriptor `0x0026400`), RTC `2025-03-24T17:07:47`, OUI `322310`, models `98/98/19` — all matching `SPHE15`.
- **TFTP net block @ `SPHE+0x100` (`0x0CBA100`):** `u16le = 75` (`0x4B`), exactly `75` body bytes containing `tftp://cdtftp01/user name/rom_net_upgrade.bin`, `demo_1500`, `demo_1500@sunmedia` (3 NUL terminators).
  Note that `+0x100..+0x14C` lies **after** the `0xFC`-byte header CRC; it is
  validated by its length prefix, NUL layout, exact duplicate below, and `!BCV`.
- **Secondary copy @ `0x007F01C`:** byte-identical 77-byte block starting with `u16le(0x004B)`, bounded before and after by erased `0xFF` flash.

### Coverage and safe repack order

- `LOADER+0x0E` authenticates descriptor 2, `payload-2` and `mid-payload`
  (including inter-payload `0xFF` padding) up to the `LOADER` record.
- `SPHE+0x08` authenticates descriptor 3, `payload-3`, `bulk-tail` and
  `pre-header` up to the `SPHE15` header.
- **Gap in inner coverage:** the pre-descriptor area (`0x0`..`0x10000`) and
  record 1 / `payload-1` (`[0x10000, 0x26400)`) are covered **only** by the
  outer `!BCV` CRC-32; neither inner MPEG-2 span includes them.
- Dependency order after any authorised scratch edit: update moved module
  offsets/sizes -> `LOADER+0x0E` -> `SPHE+0x08` -> `SPHE+0xFC` -> `!BCV` BE CRC.
  `repack_verified_crcs()` implements this **in memory only** for round-trip
  tests. It does **not** resolve descriptor `+0x00` / sub-entry `+0x08` words
  and does not create or bypass any authenticity signature. Nothing produced
  by this repository is safe to flash.

## 2. Region-by-region transform decision

Every one of the 16 PHASE 03 sections is classified independently. Multiple
layers are tracked separately: outer `!BCV`, inner `LOADER`/`SPHE` MPEG-2
range CRC, per-module digest, block framing, and inner compression.

| Region | Offset | Length | LMA / unpacked | Classification | Inner range CRC | Output |
|---|---|---|---|---|---|---|
| `head-block-1` | `0x0000000` | `0x0000318` | — | opaque-nonrepeating (encrypted, descrambled, or compressed-then-encrypted) | no (`!BCV` only) | none (`B-head-block-1`) |
| `head-block-2` | `0x0001000` | `0x0004CD0` | — | opaque-block-structured (probable 128-bit ECB layer) | no (`!BCV` only) | none (`B-head-block-2`) |
| `config-area` | `0x0007E00` | `0x0008000` | — | opaque-block-structured (probable 128-bit ECB layer) | no (`!BCV` only) | none (`B-config-area`) |
| `descriptor-record@0x0010000` | `0x0010000` | `0x0000400` | — | plaintext-descriptor-structural | no (`!BCV` only) | `decoded/descriptor-record-0x0010000.bin` |
| `payload-1` | `0x0010400` | `0x0015F90` | `0x8FF00000` / `0x0015F90` | opaque-block-structured (probable 128-bit ECB layer) | no (`!BCV` only) | none (`B-payload-1`) |
| `descriptor-record@0x0026400` | `0x0026400` | `0x0000400` | — | plaintext-descriptor-range-crc-verified | yes | `decoded/descriptor-record-0x0026400.bin` |
| `payload-2` | `0x0026800` | `0x0015058` | `0x81600000` / `0x002F460` | opaque-nonrepeating (encrypted, descrambled, or compressed-then-encrypted) | yes | none (`B-payload-2`) |
| `mid-payload` | `0x003BC00` | `0x0018E78` | `0x816B8B40` / `0x003EE18` | opaque-nonrepeating (encrypted, descrambled, or compressed-then-encrypted) | yes | none (`B-mid-payload`) |
| `loader-record` | `0x0054A78` | `0x0000080` | — | plaintext-header-crc-verified | no (`!BCV` only) | `decoded/loader-record.bin` |
| `metadata-block-1` | `0x007F01C` | `0x000004D` | — | plaintext-length-prefixed-data | no (`!BCV` only) | `decoded/metadata-block-1.bin` |
| `descriptor-record@0x0080000` | `0x0080000` | `0x0001000` | — | plaintext-descriptor-range-crc-verified | yes | `decoded/descriptor-record-0x0080000.bin` |
| `payload-3` | `0x0081000` | `0x017CC58` | `0x80010000` / `0x03E5538` | opaque-nonrepeating (encrypted, descrambled, or compressed-then-encrypted) | yes | none (`B-payload-3`) |
| `bulk-tail` | `0x01FE000` | `0x0ABAE68` | `0x81EBC170` / `0x3EAB290` | opaque-nonrepeating (encrypted, descrambled, or compressed-then-encrypted) | yes | none (`B-bulk-tail`) |
| `pre-header` | `0x0CB9000` | `0x0000508` | `0x85D67400` / `0x0000400` | opaque-block-structured (probable 128-bit ECB layer) | yes | none (`B-pre-header`) |
| `sphe-header-area` | `0x0CBA000` | `0x0002000` | `0x9E000000` / `0x0002000` | plaintext-header-crc-verified | no (`!BCV` only) | `decoded/sphe-header-area.bin` |
| `container-trailer` | `0x0CBC000` | `0x0000010` | — | plaintext-trailer-crc-verified | no (`!BCV` only) | `decoded/container-trailer.bin` |

### Validated decoded outputs (`decoded/manifest.{csv,json}`)

| File | Source | Size | Transform | SHA-256 (first 16) | Validation |
|---|---|---|---|---|---|
| `decoded/fixtures/synthetic-lzma-mips-fixture.lzma` | synthetic | 414 | `lzma-alone-encode (synthetic input)` | `2e6f4c2f3b602df3…` | deterministic stdlib LZMA1(lc=3,lp=0,pb=2,dict=8MiB) known-size stream; header bytes 5d 00 00 80 00 match the reference SPHE15 LZMA-Alone form |
| `decoded/fixtures/synthetic-lzma-mips-fixture.bin` | synthetic | 2,048 | `lzma-alone-strict-decode` | `e30a31ac04beeea3…` | strict EOF + 0 trailing + declared size == 0x800 + round-trip SHA-256 == encoder input + MIPS32 LE prologue/epilogue/banner/CRC check word |
| `decoded/descriptor-record-0x0010000.bin` | `0x0010000`+`0x0000400` | 1,024 | `none (verbatim verified slice)` | `80e06a5c3172de9d…` | flags=1 / sentinel=0x40000000 / next=0x26400 / data bounds + outer !BCV; no inner MPEG-2 range covers [0x10000, 0x26400) |
| `decoded/descriptor-record-0x0026400.bin` | `0x0026400`+`0x0000400` | 1,024 | `none (verbatim verified slice)` | `39d5d21281140800…` | flags=1 / sentinel=0x40000000 / chain & sub-entry geometry + stored bytes covered by LOADER+0x0E MPEG-2 [0x0026400, 0x0054A78) = 0x358E66DF |
| `decoded/loader-record.bin` | `0x0054A78`+`0x0000080` | 128 | `none (verbatim verified slice)` | `c2162124aeb8855d…` | LOADER tag + LOADER+0x0E unaligned u32le MPEG-2 over [0x0026400,0x0054A78) = 0x358E66DF + file_len reaches descriptor@0x0026400 + RTC/OUI/model match SPHE15 |
| `decoded/metadata-block-1.bin` | `0x007F01C`+`0x000004D` | 77 | `none (verbatim verified slice)` | `f458a3268bc68ba6…` | u16le(0x004B) + byte-identical copy of SPHE+0x100 (75-byte body: URL/user/secret, 3 NUL terminators), bounded by erased 0xFF flash + outer !BCV |
| `decoded/descriptor-record-0x0080000.bin` | `0x0080000`+`0x0001000` | 4,096 | `none (verbatim verified slice)` | `2459afb3acb8b6ee…` | flags=1 / sentinel=0x40000000 / chain & sub-entry geometry + stored bytes covered by SPHE+0x08 MPEG-2 [0x0080000, 0x0CBA000) = 0x29644D21 |
| `decoded/sphe-header-area.bin` | `0x0CBA000`+`0x0002000` | 8,192 | `none (verbatim verified slice)` | `5ef8472832198efd…` | SPHE15 tag + SPHE+0xFC MPEG-2 (0xDB1E7B0A) + SPHE+0x08 MPEG-2 over [0x0080000,0x0CBA000) (0x29644D21) + self-referential file_len + 0x4B-byte 3-string net block + 0xFF tail |
| `decoded/container-trailer.bin` | `0x0CBC000`+`0x0000010` | 16 | `none (verbatim verified slice)` | `fdfef831b1fa4cd3…` | 8x00 + '!BCV' + BE CRC-32/ISO-HDLC 0x53EF35DD over [0,0x0CBC000) |

Full input/output SHA-256 **and** MD5 digests, decoder parameters, validation
strings and blocker IDs are in `decoded/manifest.csv`, `decoded/manifest.json`
and `reports/transform-pipeline.json`. Generated `.bin`/`.lzma` files are
git-ignored (like `segments/raw/*.bin`) and regenerate byte-for-byte with
`make decode`; CI hashes every materialised file against the manifest.

### Non-carve constant fill

10 gaps between carved sections total 194,851 bytes; each is pure `0x00` or pure `0xFF`.
Together with the 16 sections they partition all 13,352,976 bytes exactly.

| After -> before | Range | Length | Fill |
|---|---|---|---|
| `head-block-1` -> `head-block-2` | `[0x0000318, 0x0001000)` | `0x0000CE8` | `0x00` |
| `head-block-2` -> `config-area` | `[0x0005CD0, 0x0007E00)` | `0x0002130` | `0x00` |
| `config-area` -> `descriptor-record@0x0010000` | `[0x000FE00, 0x0010000)` | `0x0000200` | `0xFF` |
| `payload-1` -> `descriptor-record@0x0026400` | `[0x0026390, 0x0026400)` | `0x0000070` | `0xFF` |
| `payload-2` -> `mid-payload` | `[0x003B858, 0x003BC00)` | `0x00003A8` | `0xFF` |
| `loader-record` -> `metadata-block-1` | `[0x0054AF8, 0x007F01C)` | `0x002A524` | `0xFF` |
| `metadata-block-1` -> `descriptor-record@0x0080000` | `[0x007F069, 0x0080000)` | `0x0000F97` | `0xFF` |
| `payload-3` -> `bulk-tail` | `[0x01FDC58, 0x01FE000)` | `0x00003A8` | `0xFF` |
| `bulk-tail` -> `pre-header` | `[0x0CB8E68, 0x0CB9000)` | `0x0000198` | `0xFF` |
| `pre-header` -> `sphe-header-area` | `[0x0CB9508, 0x0CBA000)` | `0x0000AF8` | `0xFF` |

## 3. Block structure and framing evidence

- **`PATTERN_A` (`556db9bb92d37f2d9464a989b6ac7902`):** 1064 occurrences whole-image, **all** at `offset % 16 == 0` — `head-block-2` 11, `config-area` 953, `payload-1` 39, `pre-header` 61. Longest runs: `config-area` 571 blocks at `+0x5B30`, `config-area` 155 at `+0x1650`, `config-area` 122 at `+0x0860`, `pre-header` 61 at `+0x30`, `payload-1` 21 at `+0x30`.
- **128-bit, not two 64-bit halves:** on 8-byte alignment, `A[0:8]` occurs 1064 times and `A[8:16]` 1064 times, paired as `A[0:8]||A[8:16]` 1064 times (0 half-only hits). Under a block-cipher reading that points to one 16-byte zero/fill block, not independent 8-byte blocks.
- **`PATTERN_B` (`15cd6fdefe60ce92c0a58c2efabc9b3e`):** 37 blocks, all inside `head-block-2` (`0x0001340`..`0x0001BD0`), 16-byte aligned within `0x30`-byte records based at `0x0001330` (`head-block-2+0x330`): lane `+0x00` x16, `+0x10` x16, `+0x20` x5 across 47 record slots (indices [0, 46]). A constant encrypted field in a 48-byte record table is probable; its plaintext is unknown.
- **Mod-16 == 8 framing:** `head-block-1` (`0x318`), `payload-2` (`0x15058`), `mid-payload` (`0x18E78`), `payload-3` (`0x17CC58`), `bulk-tail` (`0xABAE68`) and `pre-header` (`0x508`) all satisfy `(len - 8) % 16 == 0`, consistent with an 8-byte prefix/trailer around 16-byte blocks or block-aligned scrambler framing; alignment alone does not prove a block cipher.
- **Split:** `head-block-2`, `config-area` and `payload-1` each have >= 40 distinct non-fill repeated 16-byte blocks; `pre-header` has 1 (`PATTERN_A`); `head-block-1`, `payload-2`, `mid-payload`, `payload-3` have 0 and `bulk-tail` has 1 (`9c5e685f…` x2, chance level in 703k blocks).

## 4. Reference format & updater/service-tool study

### Unencrypted SPHE15 reference contract (ECHOLINK S1+ NEW)

Source: `FrenchPythonLover/echolink_hacking`, sample SHA-256
`a99772d0b3c3b2d7287a7b3fd09576d30cc5ecd962cc28cb83306c0f11ef9424`
(15,007,744 bytes). It shares `SPHE15`, `LOADER`, `demo_1500@sunmedia`
`rom_net_upgrade.bin` metadata and the `0x20` + `0x1C` descriptor geometry,
but has no `PATTERN_A`/`PATTERN_B` and no `!BCV` trailer. No bytes from this
third-party sample are copied into `decoded/` or committed.

- Three modules are **known-size LZMA-Alone** streams decoded by stdlib
  `lzma.FORMAT_ALONE`: `rec1_sub0` `[0x25800,+0x3429D)` -> `0x88570` B
  (VMA `0x8174F458`, header `5d 00 00 80 00`), `rec2_main` `[0x81000,+0x7D041)`
  -> `0x13DFD8` B (VMA `0x80010000`, header `5d 00 00 80 00`), and `rec2_sub0`
  `[0xFF000,+0x66FFDE)` -> `0x285C240` B (VMA `0x8249A5C0`, header
  `5d 00 00 00 01`, 16 MiB dictionary). All use `lc=3, lp=0, pb=2`.
- `rec1_sub0` `system_others.c` (`bootLambo86`, `+0x681F8..+0x68540`) shows
  the loader contract: `m_info` is `0x1C` bytes; low type bits select raw
  copy (0), LZMA unzip `0x81620244` from staging `0x83800000` (1), or
  HWGZIP unzip `0x81621938` (2), followed by cache flush and `jr m_info.vma`.
  Sunplus HWGZIP is a hardware-assisted deflate path, not plain gzip framing.
- Even in this unencrypted reference, `rec1_boot` (`[0x10400,+0x15244)` @
  `0x81600000`) begins `53 50 00 C0` (`SP\0\xC0`, H=7.9973) and rejects
  stdlib zlib/raw-deflate/bzip2/LZMA; and descriptor `+0x00` / sub `+0x08`
  match no tested stored or unpacked CRC permutation.

### Synthetic positive control (stdlib)

`decode_payloads` builds a deterministic **non-vendor** 2 KiB MIPS32-LE buffer (prologue/epilogue, `0x0376E6E7` MPEG-2 check constant, banner and table), packs it with stdlib `FILTER_LZMA1` (`lc=3, lp=0, pb=2`, `dict=8 MiB`) and a known-size `u64le` header (`5d000080000008000000000000`), then decodes it through `decode_lzma_alone`. Acceptance requires complete EOS, zero trailing bytes, declared size `== 0x800`, round-trip SHA-256 `e30a31ac04beeea3…`, and all MIPS/banner/check-word assertions (status: **PASS**).

### Tools and offline findings

- **takitr/mycode:rom_parse (rom_header.cpp, insert_file.cpp, lzma_op.py, g8.sh)** (https://github.com/takitr/mycode/tree/master/rom_parse):
  Defines MAIN_HEAD_t / LOADER_HEAD_t (rtc_head <H5B, OUI[3], model/version words), bytewise CRC-32/MPEG-2, stdlib-compatible FORMAT_ALONE lzma_op.py, and fix order module lma_size -> LOADER.crc32 & MAIN_HEAD.crc32 -> MAIN_HEAD.ui32HeaderCrc. Note: its module_header_t(0x10)/module_info_t(0x1C) table is a later layout variant; THDPl/reference descriptors use the 0x20-byte header + (type,rsvd,cksum,off,len,vma,unpacked) 0x1C-byte subentries parsed in PHASE 03, and firmware disassembly proves ui32HeaderCrc at +0xFC.
  *Limit/blocker:* g8.sh calls proprietary '../tools/m_config fileencrypt 000012 <in> <out> en|de'; neither m_config nor its cipher/key derivation is present in any public takitr repository.
- **xlghost90-sudo/ashraf-studio-web (app.py)** (https://github.com/xlghost90-sudo/ashraf-studio-web):
  Patches 5 customer-ID bytes at SPHE+0x17 (OUI[3]+sw_model) and rewrites LE CRC-32/MPEG-2 at SPHE+0xFC; contains no payload decryptor.
  *Limit/blocker:* Confirms header CRC only; cannot open THDPl payloads.
- **Team-Proton/linux-sunplus-15xx regfile.h + vicyap/sony-xav-ax100 regmap_1506.inc** (https://github.com/Team-Proton/linux-sunplus-15xx):
  Names SPI_SCRAMBLE1..3 at 0xBFFE0BAC/0xBB0/0xBB4, HB_OTP_DATA0..7 at 0xBFFE0380..0x39C, and CPS_* key/protection registers at 0xBFFE3B10..0x3CAC. Reference rec2_main contains no 0xBFFE accesses to these blocks.
  *Limit/blocker:* No public register-level descramble algorithm or THDPl OTP/key values; any SPI/CPS descramble happens in ROM/zeroBoot/secondBoot/hardware before eCos.
- **PHASE 04 key/CRC research probes (scratch only, stdlib deliverables independent)**:
  14,177-key AES/SM4/Camellia/ARIA/SEED ECB sweep vs PATTERN_A (00*16 / FF*16) -> 0 hits; multi-polynomial MSB/LSB CRC sweep and GF(2) linear solves over >=3 independent fields -> no fit for descriptor +0x00 / sub +0x08 (2-item linear fits rejected as underdetermined).
  *Limit/blocker:* Does not rule out OTP-derived keys, non-ECB modes, byte/word-permuted cipher conventions, or hardware scrambling.
- **Matching-version search (Troy HD Platinum v1.2.9 / same-board samples)** (https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum):
  Public listings reference v1.2.9 (2025-03) and v1.3.0 (2025-03-26); GitHub code/repository search finds only this repository (and archive URL indexes), not a v1.2.9 binary.
  *Limit/blocker:* Absent same-board v1.2.9 binary in the offline/allowed source set: differential block-diff analysis awaits a user-supplied, hash-recorded v1.2.9 image.

## 5. Per-module digest audit (still unresolved)

Unlike the four verified container/range CRCs above, the per-descriptor
`+0x00` word and non-zero sub-entry `+0x08` words do **not** equal
CRC-32/MPEG-2 or CRC-32/ISO-HDLC (LE or BE) over their stored payload
bytes. Earlier blind multi-polynomial sweeps and GF(2) linear solves over
three or more independent fields also found no consistent linear CRC
(two-item linear 'fits' have 64 unknowns for <=32 equations and were
rejected as underdetermined). In the reference eCos image, `calc_crc`
verifies `SPHE`/`LOADER` ranges and `DB_SYS` `+0x1C` record CRCs rather
than descriptor `+0x00`, leaving a word-oriented, salted, packer-side or
hardware-assisted digest as open possibilities.

| Segment / slot | Field | Stored digest | Stored MPEG-2 (LE) | Stored ISO-HDLC (LE) | Verified |
|---|---|---|---|---|---|
| `empty-slot@0x0026400#sub1` | `sub1+0x08 (file_off=0, file_len=0)` | `0x80EFD916` | `n/a` | `n/a` | no (unresolved) |
| `empty-slot@0x0080000#sub1` | `sub1+0x08 (file_off=0, file_len=0)` | `0xA645B9CC` | `n/a` | `n/a` | no (unresolved) |
| `bulk-tail` | `descriptor@0x0080000 sub0+0x08` | `0x969A46B2` | `0xF8BC6D9E` | `0xB2E7EC49` | no (unresolved) |
| `mid-payload` | `descriptor@0x0026400 sub0+0x08` | `0xFB91043A` | `0x334375AE` | `0x97BB8578` | no (unresolved) |
| `payload-1` | `descriptor@0x0010000+0x00` | `0x0297290C` | `0xAD0804BA` | `0x9DE830D2` | no (unresolved) |
| `payload-2` | `descriptor@0x0026400+0x00` | `0x6EC6DBD0` | `0xCB88C8A3` | `0x8FE1E279` | no (unresolved) |
| `payload-3` | `descriptor@0x0080000+0x00` | `0x644738E5` | `0xDB797379` | `0x30FD1CCC` | no (unresolved) |

Practical consequence: edits inside `[0x26400, 0x54A78)` or `[0x80000,
0xCBA000)` still have solved outer range checks, but standalone per-module
verification and any edit to record 1 / `payload-1` still need this digest
algorithm (or boot-code confirmation that it is ignored).

## 6. Inaccessible regions — exact blockers and acceptance oracles

### `B-head-block-1` — `head-block-1` (`0x0000000` + `0x0000318`)

- **Subclass:** non-repeating high entropy; `(len-8)%16==0`: `True`
- **Stored-byte integrity:** !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** 0x318-byte pre-descriptor prefix has 49 unique aligned 16-byte blocks (0 repeats), mod-16 == 8 framing, and no plaintext tag; role (zeroBoot/patch/secure-header) and key or hardware descramble step are unknown.
- **Missing requirements:**
  - boot/security header format and cipher/SPI descramble key (ROM/zeroBoot/OTP)
  - matching unencrypted dump of the same board's pre-0x10000 area for comparison
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
- **Validation oracle for any future decode:** Structurally valid MIPS32 LE boot/patch prologue at the SPHE boot vector or a self-checking header with verified internal length/CRC fields.
- **Raw evidence:** `segments/raw/head-block-1.bin (sha256 53d52664b28e8ca79e80fc57c1414a7a5fe426e888a108f0c4fea5f47d09ad45)`

### `B-head-block-2` — `head-block-2` (`0x0001000` + `0x0004CD0`)

- **Subclass:** block-structured (PATTERN_A/B repeats); `(len-8)%16==0`: `False`
- **Stored-byte integrity:** !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** 0x4CD0-byte pre-descriptor block carries 11 PATTERN_A blocks (6-run at +0x10), 37 PATTERN_B blocks inside 0x30-stride records (base +0x330; lanes +0x00 x16, +0x10 x16, +0x20 x5 across 47 record slots) and 51 other repeated blocks: structured 16-byte block cipher output, key and record semantics unresolved.
- **Missing requirements:**
  - block-cipher key+mode for PATTERN_A / PATTERN_B (PATTERN_B probable constant record field)
  - same-board earlier firmware (v1.2.9) to separate constant vs changing 48-byte records
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
  - 14,177 candidate keys under AES/SM4/Camellia/ARIA/SEED-128 ECB against PATTERN_A as E_K(00*16) or E_K(FF*16) (0 hits; does not exclude derived/OTP keys, non-ECB modes, byte/word permutations, or hardware SPI scramble)
- **Validation oracle for any future decode:** One key/mode that decrypts PATTERN_A to fill and yields a consistent 48-byte record table (pointers/IDs/dates in range) across the 47 slots at +0x330..+0xC00.
- **Raw evidence:** `segments/raw/head-block-2.bin (sha256 dff64fb0ae5a34be1e16fb3b9b6cb9e7eb36c55f7653613a6eb7336d672cc167)`

### `B-config-area` — `config-area` (`0x0007E00` + `0x0008000`)

- **Subclass:** block-structured (PATTERN_A/B repeats); `(len-8)%16==0`: `False`
- **Stored-byte integrity:** !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** 32 KiB pre-descriptor area holds 953 PATTERN_A blocks (longest run 571 at +0x5B30) plus 40 other repeated blocks: default NVRAM/settings image under a 16-byte block transform; key and record schema are unknown.
- **Missing requirements:**
  - NVRAM/settings block-cipher key+mode (probable ECB zero-fill = PATTERN_A)
  - settings schema / checksum convention from decrypted main app or m_config
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
  - 14,177 candidate keys under AES/SM4/Camellia/ARIA/SEED-128 ECB against PATTERN_A as E_K(00*16) or E_K(FF*16) (0 hits; does not exclude derived/OTP keys, non-ECB modes, byte/word permutations, or hardware SPI scramble)
- **Validation oracle for any future decode:** Decrypting PATTERN_A runs to erased/zero defaults while exposing plausible setting records (bounded integers, flags, MAC/serial defaults, valid per-record or area CRC) without corrupting adjacent non-PATTERN_A blocks.
- **Raw evidence:** `segments/raw/config-area.bin (sha256 c3f8616fdef647bba786b555f38525469053e5ff156e6019df9b8bf72ae7a352)`

### `B-payload-1` — `payload-1` (`0x0010400` + `0x0015F90`)

- **Subclass:** block-structured (PATTERN_A/B repeats); `(len-8)%16==0`: `False`; LMA `0x8FF00000`, unpacked `0x0015F90`
- **Stored-byte integrity:** !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** 39 PATTERN_A blocks (21-run at +0x30) show a 16-byte block transform over zero/fill, but no tested key or SPI-descramble convention recovers it; rec1/payload-1 sits outside both inner MPEG-2 spans, so only outer !BCV authenticates it.
- **Missing requirements:**
  - key/mode K with probable E_K(00*16) = PATTERN_A (or equivalent SPI_SCRAMBLE/CPS seed)
  - Sunmedia m_config fileencrypt 000012 algorithm/profile (proprietary tool not published)
  - same-board Troy v1.2.9 image for chosen/differential block comparison
  - resolved descriptor@0x10000 +0x00 digest (0x0297290C) for standalone rec1 verification
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
  - 14,177 candidate keys under AES/SM4/Camellia/ARIA/SEED-128 ECB against PATTERN_A as E_K(00*16) or E_K(FF*16) (0 hits; does not exclude derived/OTP keys, non-ECB modes, byte/word permutations, or hardware SPI scramble)
- **Validation oracle for any future decode:** One transform that maps PATTERN_A runs to constant fill AND turns the remaining blocks at LMA 0x8FF00000 into self-consistent MIPS32 LE boot/pre-loader code or structured tables, with descriptor@0x10000 +0x00 verifying under the recovered per-module digest.
- **Raw evidence:** `segments/raw/payload-1.bin (sha256 fe1356fe88e9754bd6fc17c99d89558149adb16bce524c444c8e9689d56d54a2)`

### `B-payload-2` — `payload-2` (`0x0026800` + `0x0015058`)

- **Subclass:** non-repeating high entropy; `(len-8)%16==0`: `True`; LMA `0x81600000`, unpacked `0x002F460`
- **Stored-byte integrity:** LOADER+0x0E MPEG-2 [0x0026400, 0x0054A78) = 0x358E66DF; !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** Stored loader stage at LMA 0x81600000 (unpacked 0x2F460 vs stored 0x15058) has zero repeated aligned 16-byte blocks and rejects every stdlib compressor; reference SPHE15 loads either LZMA-Alone, HWGZIP, or raw code here, so a cipher/SPI-descramble layer precedes decompression (or masks raw MIPS).
- **Missing requirements:**
  - payload cipher / hardware SPI descramble key+parameters (zeroBoot/secondBoot/OTP/CPS)
  - proprietary m_config fileencrypt 000012 en/de contract
  - sub-entry type/compression flag semantics once decrypted (raw vs LZMA vs HWGZIP)
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
- **Validation oracle for any future decode:** MIPS32 LE code at VMA 0x81600000 with valid prologues/branches and string xrefs to the 'LZMA Unzip module' / 'HWGZIP Unzip module' / 'bootloader m_info.vma' loader messages, or a nested LZMA-Alone stream passing decode_lzma_alone plus MIPS xref checks.
- **Raw evidence:** `segments/raw/payload-2.bin (sha256 ac68e9d005c9f8fcda74cb6a6dfb4c28c3d8e909e6c4338ceb52bdc4619a888c)`

### `B-mid-payload` — `mid-payload` (`0x003BC00` + `0x0018E78`)

- **Subclass:** non-repeating high entropy; `(len-8)%16==0`: `True`; LMA `0x816B8B40`, unpacked `0x003EE18`
- **Stored-byte integrity:** LOADER+0x0E MPEG-2 [0x0026400, 0x0054A78) = 0x358E66DF; !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** Sub0 of record 2 (type 0x80000001, LMA 0x816B8B40, stored 0x18E78 -> unpacked 0x3EE18) is non-repeating high entropy; no stdlib LZMA/deflate stream starts at +0 and its +0x08 digest (0xFB91043A) matches neither MPEG-2 nor ISO-HDLC over stored bytes.
- **Missing requirements:**
  - same outer payload key/descramble transform as payload-2
  - inner compressor parameters (LZMA-Alone dict/size vs Sunplus HWGZIP) after outer decode
  - per-module digest algorithm for sub0 +0x08
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
- **Validation oracle for any future decode:** Valid inner LZMA-Alone/HWGZIP stream expanding to 0x3EE18 bytes (or exact raw copy if type selects uncompressed), yielding MIPS32 LE code at 0x816B8B40 with valid string xrefs (e.g. system_others.c bootLambo86 in the reference) and a matching sub0 digest.
- **Raw evidence:** `segments/raw/mid-payload.bin (sha256 8f369affaf64d4a2b13605b22bf99674939b75557f2f02cbc51ee262d6d25986)`

### `B-payload-3` — `payload-3` (`0x0081000` + `0x017CC58`)

- **Subclass:** non-repeating high entropy; `(len-8)%16==0`: `True`; LMA `0x80010000`, unpacked `0x03E5538`
- **Stored-byte integrity:** SPHE+0x08 MPEG-2 [0x0080000, 0x0CBA000) = 0x29644D21; !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** Main eCos/platform module at LMA 0x80010000 (stored 0x17CC58 -> unpacked 0x3E5538) has 0 repeated 16-byte blocks in 97,477 blocks and rejects all stdlib compressors; unlike the unencrypted SPHE15 reference, it is not an LZMA-Alone stream or raw MIPS.
- **Missing requirements:**
  - main-code cipher / SPI descramble key+mode (likely board/customer bound: OUI 322310, model 0x0062)
  - m_config fileencrypt 000012 transform or official Troy updater/offline service tool
  - resolved descriptor@0x80000 +0x00 digest (0x644738E5) for standalone module edits
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
- **Validation oracle for any future decode:** Complete LZMA-Alone (or HWGZIP) stream expanding to exactly 0x3E5538 bytes whose MIPS32 LE image at 0x80010000 contains valid xrefs to SPHE15/upgrade strings and the table-driven MPEG-2 routine, or raw MIPS32 LE at 0x80010000 passing the same xref/branch checks.
- **Raw evidence:** `segments/raw/payload-3.bin (sha256 ee9b2333be2be1b6b729dbc6b05633bdb4391c765922a310e9568ba77246cf5b)`

### `B-bulk-tail` — `bulk-tail` (`0x01FE000` + `0x0ABAE68`)

- **Subclass:** non-repeating high entropy; `(len-8)%16==0`: `True`; LMA `0x81EBC170`, unpacked `0x3EAB290`
- **Stored-byte integrity:** SPHE+0x08 MPEG-2 [0x0080000, 0x0CBA000) = 0x29644D21; !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** Largest module (sub0 type 0x80000002, 11,251,304 B stored -> 0x3EAB290 unpacked at 0x81EBC170) has 1 accidental repeat in 703,206 blocks (chance level) and no stdlib framing; outer SPHE+0x08 authenticates its stored bytes but does not reveal plaintext.
- **Missing requirements:**
  - outer payload key/descramble transform
  - inner container/filesystem/resource or application compression format after outer decode
  - per-module digest algorithm for sub0 +0x08 (0x969A46B2)
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
- **Validation oracle for any future decode:** Inner decompressor/unpacker producing exactly 0x3EAB290 bytes ending at 0x85D67400 (exactly pre-header's LMA), containing structurally valid MIPS32 LE modules, filesystem tables, or resource headers rather than chance-level strings.
- **Raw evidence:** `segments/raw/bulk-tail.bin (sha256 3217d8f46b68fe39928dfa0b951c0d309ee6a00184b80f94fe58229c5fa09eb9)`

### `B-pre-header` — `pre-header` (`0x0CB9000` + `0x0000508`)

- **Subclass:** block-structured (PATTERN_A/B repeats); `(len-8)%16==0`: `True`; LMA `0x85D67400`, unpacked `0x0000400`
- **Stored-byte integrity:** SPHE+0x08 MPEG-2 [0x0080000, 0x0CBA000) = 0x29644D21; !BCV big-endian CRC-32/ISO-HDLC = 0x53EF35DD
- **Exact blocker:** 0x508-byte sub75 slot (stored > unpacked 0x400) is 48 opaque bytes + 61 consecutive PATTERN_A blocks (+0x30..+0x3FF) + 8 zero bytes + 256 tail bytes: strongly structured 16-byte block output, but key/plaintext of the first 48 and last 256 bytes is unknown.
- **Missing requirements:**
  - key/mode mapping PATTERN_A to zero/fill (or hardware descramble seed)
  - meaning of the 48-byte prefix and +0x400..+0x507 trailer (stored 0x508 vs declared 0x400)
- **Ruled out:**
  - stdlib zlib / gzip / raw-deflate / bzip2 / xz / strict LZMA-Alone at offset 0
  - raw ARM32 / MIPS32 LE/BE and swap16/swap32 (PHASE 02/03)
  - single-byte XOR (all 255 non-zero keys) and PATTERN_A/B repeating-XOR (PHASE 03)
  - standard container/filesystem magics >= 4 bytes (PHASE 03, whole image + recursive)
  - 14,177 candidate keys under AES/SM4/Camellia/ARIA/SEED-128 ECB against PATTERN_A as E_K(00*16) or E_K(FF*16) (0 hits; does not exclude derived/OTP keys, non-ECB modes, byte/word permutations, or hardware SPI scramble)
- **Validation oracle for any future decode:** A single transform that decrypts all 61 PATTERN_A blocks to constant fill and turns +0x00..+0x2F / +0x400..+0x507 into coherent header words or MIPS32 LE setup code consistent with LMA 0x85D67400 and declared 0x400-byte size.
- **Raw evidence:** `segments/raw/pre-header.bin (sha256 b4f82839756a55739ca5dcf0b6682a6f3ef1cde30b4a5483576fcca0ffb0b95f)`

### Cross-cutting unknowns

- **Stale empty-slot digests:** `record@0x26400 sub1+0x08 = 0x80EFD916` and
  `record@0x80000 sub1+0x08 = 0xA645B9CC` have `off=len=0`; preserved as
  retired/stale metadata, never carved.
- **`SPHE15` LMA:** sub76 declares `0x9E000000` in THDPl (`0x98000000` in the
  reference); the header bytes themselves are plaintext and verified, while
  the runtime mapping waits for decrypted loader code.
- **Matching version:** differential analysis against Troy v1.2.9 requires a
  same-board v1.2.9 binary supplied with size and SHA-256; none is bundled or
  fetched silently.

## 7. Evidence ledger

| ID | Offsets / anchors | Observation | Method | Confidence |
|---|---|---|---|---|
| T01 | `0x0CBC000` | 8x00 + !BCV + BE CRC-32/ISO-HDLC 0x53EF35DD over [0, 0x0CBC000) | struct.unpack '>I' + zlib.crc32 over all preceding bytes | confirmed |
| T02 | `0x0CBA0FC` | SPHE+0xFC = 0xDB1E7B0A equals CRC-32/MPEG-2(SPHE[0:0xFC]) | MPEG-2 table CRC + target rec1_sub0 0x817B7FD0 / rec2_main 0x80098620 callers (+0x6AB98, +0x6EB24) | confirmed |
| T03 | `0x0080000`, `0x0CBA000`, `0x0CBA008` | SPHE+0x08 = 0x29644D21 over [0x0080000, 0x0CBA000) (12,820,480 B) | MPEG-2 over stored main span + CheckCRC caller rec1_sub0 +0x6B20C + rom_header.cpp | confirmed |
| T04 | `0x0026400`, `0x0054A78`, `0x0054A86` | LOADER+0x0E (unaligned u32le) = 0x358E66DF over [0x0026400, 0x0054A78) (190,072 B) | MPEG-2 over stored loader span + CheckCRC caller rec1_sub0 +0x6B300 (lwl/lwr unaligned +0x0E/+0x12) + rom_header.cpp | confirmed |
| T05 | `0x0026400` | LOADER span covers payload-2 + mid-payload; SPHE span covers payload-3 + bulk-tail + pre-header; [0x10000, 0x0026400) and pre-descriptor blocks have outer !BCV only | interval containment of all 16 carved segments against verified CRC ranges | confirmed |
| T06 | `0x0CBA100`, `0x007F01C` | u16le(75) + URL/user/secret block at SPHE+0x100 duplicated byte-for-byte at 0x007F01C (bounded by 0xFF flash) | length-prefix + 3 NUL-terminated ASCII strings + exact cross-copy comparison | confirmed |
| T07 | `0x0001340` | PATTERN_A x1064 all 16-aligned; 8-byte halves occur 1064x and are paired 100% of the time; PATTERN_B x37 in 0x30-stride records | whole-image exact match + 8-byte half pairing + 48-byte lane census | confirmed (structure) / probable (ECB zero/fill interpretation) |
| T08 | `head-block-1`, `payload-2`, `mid-payload`, `payload-3`… | Six opaque regions satisfy (len - 8) % 16 == 0; four carry PATTERN_A/B repeats, five have <=1 other aligned repeat | per-region 16-byte aligned census + length congruence | confirmed (observed geometry; semantic cause unresolved) |
| T09 | `rec1_sub0+0x68B78`, `rec2_main+0x88620` | Unencrypted SPHE15 reference uses known-size LZMA-Alone (5d 00008000 / 5d 00000001) + HWGZIP/raw loader paths and bytewise MPEG-2 | offline stdlib FORMAT_ALONE unpack + Capstone MIPS32 LE disassembly + string xrefs | confirmed (on reference sample; THDPl payloads reject the same stdlib probes) |
| T10 | `head-block-1`, `head-block-2`, `config-area`, `payload-1`… | 9 regions remain inaccessible; per-descriptor +0x00 / sub-entry +0x08 digests unresolved across 7 audited fields | strict stdlib probes + stored digest audit + GF(2)/multi-poly and 14,177-key ECB negatives | unresolved (explicit blockers recorded per region) |
| T11 | `decoded/fixtures/synthetic-lzma-mips-fixture.lzma` | Synthetic known-size LZMA-Alone (dict 8 MiB) -> 0x800-byte MIPS32 LE fixture round-trips with strict EOF/size/digest/opcode checks | stdlib lzma encode + decode_lzma_alone + validate_synthetic_mips_payload | confirmed (positive control; not firmware bytes) |

## 8. Exit-criterion audit

- [x] **Every claimed decoded region has a reproducible transform and passes
      a meaningful validation check:** 7 verbatim plaintext regions pass
      magic + extent + length/duplicate and/or covering CRC checks; the
      synthetic LZMA-Alone fixture passes strict stream, size, round-trip
      digest and MIPS32-LE structural checks.
- [x] **Every inaccessible region is explicitly listed with precise remaining
      requirements:** all 9 opaque regions have a dedicated blocker record
      (`B-*`), negative-evidence list, covering-CRC status and validation
      oracle; per-module digests and the absent v1.2.9 sample are listed
      separately.
- [x] **No fabricated decodes / no forged signatures:** inaccessible regions
      emit no `decoded/*.bin`; `bin/` is read-only; repack math is confined
      to in-memory round-trip tests.

| Check | Expected | Observed | Result |
|---|---|---|---|
| `mpeg2-standard-check-vector` | crc32_mpeg2('123456789') == 0x0376E6E7 and empty == 0xFFFFFFFF | check=0x0376E6E7 empty=0xFFFFFFFF | PASS |
| `outer-bcv-trailer-verified` | 8x00 + '!BCV' + BE CRC-32/ISO-HDLC over [0, size-16) | magic_ok=True stored=0x53EF35DD calc=0x53EF35DD over [0,0x0CBC000) | PASS |
| `sphe-header-crc-verified` | SPHE15 found; crc32_mpeg2(SPHE[0:0xFC]) == u32le(SPHE+0xFC) | off=0x0CBA000 stored=0xDB1E7B0A calc=0xDB1E7B0A | PASS |
| `sphe-main-span-crc-and-extent-verified` | bsz*0x1000 + file_len == SPHE offset and crc32_mpeg2(main span) == u32le(SPHE+0x08) | [0x0080000, 0x0CBA000) stored=0x29644D21 calc=0x29644D21 | PASS |
| `loader-span-crc-and-extent-verified` | LOADER offset - file_len is descriptor record 2 and crc32_mpeg2(loader span) == u32le(LOADER+0x0E) | [0x0026400, 0x0054A78) stored=0x358E66DF calc=0x358E66DF | PASS |
| `main-loader-identity-fields-agree` | RTC, OUI, sw_model, hw_model, hw_version and 5 demux bytes agree between SPHE15 and LOADER; RTC plausible | main=(2025-03-24T17:07:47, 322310, 98, 98, 19, 00ff04ff05) loader=(2025-03-24T17:07:47, 322310, 98, 98, 19, 00ff04ff05) | PASS |
| `tftp-metadata-copies-verified` | SPHE+0x100 and secondary copy at 0x7F01C are length-consistent, 3-string NUL-terminated and byte-identical | sphe={'offset': '0x0CBA100', 'declared_length': 75, 'declared_length_hex': '0x000004B', 'total_size': 77, 'tftp_url': 'tftp://cdtftp01/user name/rom_net_upgrade.bin', 'login': '... | PASS |
| `all-sixteen-regions-classified` | 16 carved regions: 7 validated plaintext + 9 explicitly inaccessible, 0 failed | total=16 decoded=7 inaccessible=9 failed=0 | PASS |
| `no-unvalidated-decoded-output` | every materialised firmware output is a verified verbatim plaintext slice; opaque regions emit no output | artifacts=9 (7 firmware + 2 synthetic) | PASS |
| `opaque-regions-reject-stdlib-compressors` | all 9 opaque regions reject zlib/gzip/raw-deflate/bzip2/xz/strict LZMA-Alone | {'head-block-1': [], 'head-block-2': [], 'config-area': [], 'payload-1': [], 'payload-2': [], 'mid-payload': [], 'payload-3': [], 'bulk-tail': [], 'pre-header': []} | PASS |
| `opaque-stored-bytes-coverage-mapped` | 5 opaque regions inside verified MPEG-2 spans; 4 pre-descriptor/rec1 regions covered by !BCV only | inner=['bulk-tail', 'mid-payload', 'payload-2', 'payload-3', 'pre-header'] outer_only=['config-area', 'head-block-1', 'head-block-2', 'payload-1'] | PASS |
| `pattern-a-pairing-and-alignment` | 1,064 PATTERN_A blocks, all mod16==0, every 8-byte half paired (no independent 64-bit half blocks) | total=1064 phases=[0] h0=1064 h1=1064 paired=1064 | PASS |
| `pattern-b-stride-table-geometry` | 37 PATTERN_B blocks in head-block-2 +0x330-based 0x30-stride records, lanes +0x00:+0x10:+0x20 = 16:16:5 | count=37 lanes={'0x0000000': 16, '0x0000010': 16, '0x0000020': 5} span=[0, 46] | PASS |
| `mod16-eq-8-opaque-framing` | exactly {head-block-1, payload-2, mid-payload, payload-3, bulk-tail, pre-header} have (len-8)%16==0 | observed=['bulk-tail', 'head-block-1', 'mid-payload', 'payload-2', 'payload-3', 'pre-header'] | PASS |
| `block-structure-split-preserved` | head-block-2/config-area/payload-1 >= 40 repeated distinct blocks; pre-header == 1; non-repeating five <= 1 | structured={'head-block-2': 53, 'config-area': 41, 'payload-1': 250, 'pre-header': 1} nonrepeating={'head-block-1': 0, 'payload-2': 0, 'mid-payload': 0, 'payload-3': 0, 'bulk-ta... | PASS |
| `per-module-digests-honestly-unresolved` | 5 non-zero declared payload digests + 2 stale empty-slot digests audited; 0 falsely claimed verified | audited=7 verified=0 | PASS |
| `every-inaccessible-region-has-explicit-blocker` | 9 blockers, each with exact blocker, missing requirements, ruled-out transforms, coverage and oracle | blockers=9 complete=True | PASS |
| `full-image-partition-preserved` | sum(16 segments) + sum(non-carve gaps) == image size; every gap is pure 0x00 or 0xFF | carved=13158125 gaps=10 gap_bytes=194851 total=13352976 size=13352976 | PASS |
| `synthetic-lzma-mips-positive-control` | known-size 5d00008000 LZMA-Alone fixture decodes to 0x800 B with round-trip SHA-256 and MIPS checks | accepted=True header=5d000080000008000000000000 roundtrip=True problems=[] | PASS |

## Handoff to PHASE 05+

- Use `decoded/` for the verified `SPHE15`, `LOADER`, descriptor records,
  TFTP metadata and `!BCV` trailer structures immediately.
- Do **not** load `segments/raw/payload-{2,3}.bin`, `mid-payload.bin` or
  `bulk-tail.bin` into a disassembler as plaintext MIPS: their ISA/VMA pairs
  (`MIPS:LE:32` at `0x81600000`, `0x816B8B40`, `0x80010000`, `0x81EBC170`)
  apply **after** the blocker in section 6 is resolved.
- Highest-leverage next step for payload recovery: obtain either the
  board/OTP key or descramble path from zeroBoot/secondBoot/ROM or an
  official Troy/Sunmedia offline updater (`m_config fileencrypt 000012`
  equivalent), and/or a hash-recorded Troy v1.2.9 image for differential
  block analysis. Any candidate decoder must be added behind the per-region
  oracle above before its output enters `decoded/`.
