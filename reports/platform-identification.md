# PHASE 02 — Hardware and executable-architecture identification

**Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` — 13,352,976 bytes (`0xCBC010`)

**SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

**Status:** complete (architecture *candidates* established; ISA not yet confirmable from code because the payloads are encrypted/compressed).


Reproduce with:

```sh
python3 tools/identify_platform report   # write reports/platform-identification.md
python3 tools/identify_platform verify   # re-check every PHASE 02 invariant
python3 tools/identify_platform summary  # short machine/human summary
make phase02                             # report + verify + tests
```

## 1. Verdict

Executable code is **not** readable in the image: every candidate code region is encrypted/compressed (uniform-random), so the CPU ISA is a **candidate** backed by SoC research and structural hints, **not** by disassembly. This is the explicit PHASE 02 gating condition — no exact SoC, OS, or ABI is asserted from the six-byte `SPHE15` marker alone.


| Question PHASE 02 asks | Answer | Confidence |
|---|---|---|
| Which SoC / board? | Sunplus SPHE1500 (SPHE15xx), Duosat Troy HD Platinum | probable |
| Which CPU ISA? | ARM (ARM9-class) primary; S+core alternative | probable / hypothesis |
| Endianness? | Little-endian (all structural integers) | confirmed |
| Load addresses? | 0x80010000 / 0x81600000 / 0x8FF00000 (from descriptor field18) | hypothesis |
| Entry point? | Unresolved (no visible reset vector) | unresolved |
| Which OS/RTOS? | Proprietary RTOS (sunmedia) primary; eCos/bare-metal alt. | probable / hypothesis |

## 2. SoC / board identification (done now, does not need decoding)

The image carries several independent anchors to the Sunplus SPHE15xx family:

- `SPHE15` platform marker at offset **0xCBA000** (`SPHE15`).
- `demo_1500` model string at offset(s) 0x7F04C, 0x7F056, 0xCBA130, 0xCBA13A and `demo_1500@sunmedia` at 0x7F056, 0xCBA13A.
- TFTP upgrade URL `tftp://cdtftp01/user name/rom_net_upgrade.bin` at 0x7F01E, 0xCBA102 (identical copy in the header and in the pre-descriptor area).
- `LOADER\n` tag at 0x54A78, tying the pre-descriptor area to the same build as the platform header.

Externally, Sunplus publishes an SPHE1500/SPHE1502/SPHE1506 DVB STB family, and the SPHE1506 is documented as **ARM9 + DSP** while the SPHE2507 is **ARM Cortex-A7** (Sunplus distributor material). Retailer listings describe the Duosat Troy HD Platinum as a *32-bit RISC* FTA receiver with **16 MB flash / 256 MB DDR3** and two DVB-S/S2 tuners — consistent with an SPHE1500-class part. The `demo_1500` string lines up with the `1500` sub-family.


## 3. Descriptor records and candidate load addresses

PHASE 01 found three descriptor records. Their `field18` (offset +0x18) holds a `0x8xxxxxxx` value for each, interpreted here as a **candidate load address** (semantics unconfirmed):

| Record | Payload | field18 | field1C | note |
|---|---|---|---|---|
| 0x10000 | 0x10400 (90,000 B) | 0x8FF00000 | 0x00015F90 | candidate load base |
| 0x26400 | 0x26800 (86,104 B) | 0x81600000 | 0x0002F460 | candidate load base |
| 0x80000 | 0x81000 (1,559,640 B) | 0x80010000 | 0x003E5538 | candidate load base |

All three bases sit in a `0x80000000`-based DRAM-like band, which is the classic SDRAM mapping for an ARM9-class SoC (256 MB → 0x80000000–0x90000000, matching the retailer '256 MB DDR3' spec). This is a *hypothesis*: `field18` could also be a decompressed size or an attribute word, and none of the other fields corroborate it yet.


## 4. Platform-header structure (undecoded remainder)

The `SPHE15` header at 0xCBA000 carries the upgrade metadata and an undecoded structured table. Selected dwords (little-endian):

| Offset | dword (LE) | note |
|---|---|---|
| 0xCBA000 | 0x45485053 |  |
| 0xCBA004 | 0x00803531 |  |
| 0xCBA008 | 0x29644D21 |  |
| 0xCBA00C | 0x00C3A000 | region-length field 0x00C3A000 (PHASE 01: length of [0x80000,0xCBA000)) |
| 0xCBA010 | 0x180307E9 | BCD build-date bytes (2025-03-26 cadence) |
| 0xCBA014 | 0x322F0711 |  |
| 0xCBA018 | 0x00621023 |  |
| 0xCBA01C | 0x00620001 |  |
| 0xCBA020 | 0x00000013 |  |
| 0xCBA024 | 0x000000E0 |  |
| 0xCBA028 | 0x00000005 |  |
| 0xCBA02C | 0x000000E0 |  |
| 0xCBA030 | 0x00E00000 |  |
| 0xCBA034 | 0x00000000 |  |
| 0xCBA038 | 0x000000E0 |  |
| 0xCBA03C | 0x00E00000 |  |
| 0xCBA040 | 0x00000000 |  |
| 0xCBA044 | 0x000000E0 |  |
| 0xCBA048 | 0x60000000 |  |
| 0xCBA04C | 0x10000014 |  |
| 0xCBA050 | 0xFF000000 |  |
| 0xCBA054 | 0x0105FF04 |  |
| 0xCBA058 | 0x00E01000 |  |
| 0xCBA05C | 0xB0000268 |  |

The repeated `0x000000E0` / `0x00E00000` values between 0xCBA020 and 0xCBA060 look like a memory-region or capability descriptor but are left **undecoded** for PHASE 06 rather than guessed here.


## 5. Why the ISA cannot be confirmed from code yet

PHASE 02 ran hard statistical tests on every candidate code region. The results show the payloads are uniform-random (encrypted/compressed), not raw machine code:

| Region | Entropy (b/byte) | χ² uniform | ARM `0xEx` share |
|---|---|---|---|
| 0x0010400–0x0026390 | 7.9969 | 391 | 6.19% |
| 0x0026800–0x003B858 | 7.9978 | 258 | 6.15% |
| 0x0081000–0x01FDC58 | 7.9999 | 255 | 6.23% |
| 0x01FE000–0x0CB8E68 | 8.0000 | 295 | 6.25% |

- Entropy of the largest payload (11.25 MB) is **8.0000** bits/byte with a χ² against uniform of ~295 (the 95% critical value is ~293) — i.e. statistically indistinguishable from random.
- The ARM `0xEx` 4th-byte frequency is **~6.25% everywhere** — exactly the random expectation, with no elevation that would betray ARM code.
- The lowest-entropy 64 KiB window in the *whole* file is at 0x0060000 with entropy 0.000 b/byte — and that window is a known structural region (erased flash / header), not code.

Conclusion: there is **no readable instruction stream** in the image, so the disassembler cannot be pointed at real code in PHASE 02. The ISA will be confirmed only after PHASE 03/04 decode the payloads and PHASE 05 observes valid instruction flow.


## 6. Candidate table (ISA / endian / load / entry / OS)

Every row carries a confidence level and a cited reason, per the PLAN.md PHASE 02 exit criteria.

| Attribute | Value | Confidence | Evidence |
|---|---|---|---|
| SoC family | Sunplus SPHE1500 (SPHE15xx family) | **probable** | In-image 'SPHE15' platform marker at 0xCBA000; 'demo_1500' model strings; Sunplus publishes an SPHE1500/SPHE1502/SPHE1506 DVB STB family; retailer listings describe the Duosat Troy HD Platinum as a 32-bit-RISC, 16 MB flash / 256 MB DDR3 Sunplus-based FTA receiver. |
| Exact part / die | SPHE1500A-class (suffix unconfirmed) | **hypothesis** | 'demo_1500' matches the 1500 sub-family but the precise part suffix (A / F / G) cannot be read from the image; the platform header carries no fuller part string. |
| Target board / product | Duosat Troy HD Platinum (v1.3.0) | **probable** | Filename 'TroyHDPlatinum_v1_3_0.bin' plus external listings of the same product; the container trailer CRC-32 matches the baselined 12.73 MB / 2025-03-26 release. |
| CPU ISA (primary) | ARM (ARM9 family, ARMv5TEJ / ARM926EJ-S class), 32-bit | **probable** | The SPHE15xx roadmap is documented ARM: SPHE1506 = ARM9 + DSP, SPHE2507 = ARM Cortex-A7 (Sunplus distributor docs). The 0x80000000-based load addresses inferred from descriptor field18 are the classic ARM9 SDRAM mapping. NOT yet confirmed by disassembly because every payload is encrypted/compressed (uniform-random). |
| CPU ISA (alternative) | Sunplus S+core (32/16-bit hybrid RISC, little-endian) | **hypothesis** | Sunplus's own ISA, used in SPG290-class game SoCs and possibly the oldest SPHE parts. Little-endian matches. Less consistent with the SPHE15xx family being ARM; kept only as a documented alternative. |
| Endianness (data/code) | Little-endian | **confirmed** | Every structural integer (descriptor magic/flags/sentinel/next/payload fields, the 0xC3A000 region-length field, the 0x004B string-length prefix, the platform-header dwords) reads correctly little-endian. The only big-endian value is the trailing CRC-32, which is a per-checksum quirk, not the CPU byte order. |
| Instruction width | 32-bit (ARM) or 32/16-bit hybrid (S+core/Thumb) | **unresolved** | Follows from the ISA candidate; cannot be fixed until the payloads are decoded and one of the two ISA candidates is confirmed by actual instruction flow in PHASE 05. |
| SDRAM base / size | 0x80000000 base, ~256 MB (0x80000000-0x90000000) | **hypothesis** | Inferred from descriptor field18 values 0x8FF00000, 0x81600000, 0x80010000, all inside a 0x8xxxxxxx DRAM-like band. The 256 MB figure matches the retailer '256 MB DDR3' spec. field18 semantics are NOT independently confirmed, so this is a hypothesis. |
| Load address candidate (record@0x10000 -> payload@0x10400) | 0x8FF00000 | **hypothesis** | descriptor field18 for record@0x10000 -> payload@0x10400. Whether this is the runtime load base, a decompressed size, or an attribute word is unconfirmed; it is reported as a candidate only. |
| Load address candidate (record@0x26400 -> payload@0x26800) | 0x81600000 | **hypothesis** | descriptor field18 for record@0x26400 -> payload@0x26800. Whether this is the runtime load base, a decompressed size, or an attribute word is unconfirmed; it is reported as a candidate only. |
| Load address candidate (record@0x80000 -> payload@0x81000) | 0x80010000 | **hypothesis** | descriptor field18 for record@0x80000 -> payload@0x81000. Whether this is the runtime load base, a decompressed size, or an attribute word is unconfirmed; it is reported as a candidate only. |
| Entry point / reset vector | Unresolved (no visible reset vector) | **unresolved** | No reset vector or boot header is readable: the candidate code regions are encrypted/compressed, so no entry point can be derived without decoding them first (PHASE 03/04 -> PHASE 05). |
| OS / RTOS (primary) | Proprietary RTOS (Sunmedia firmware) | **probable** | These Sunplus/sunmedia FTA receivers run a vendor RTOS, not a general-purpose OS. The container is a proprietary single-image format with a custom '!BCV' trailer, not a Linux/UBI/SquashFS layout. |
| OS / RTOS (alternative) | eCos / bare-metal application | **hypothesis** | eCos is a historical lead in PLAN.md for older SPHE receivers and Sunplus published eCos ports; bare-metal (no OS) is also possible for a small STB image. Neither is excluded; neither is confirmed. |
| OS / RTOS (less likely) | Linux / Android | **hypothesis** | SPHE1506/2507 do support Linux/Android, but the Troy HD Platinum v1.3.0 container does not look like a Linux image (no kernel, no device-tree, no standard FS, 16 MB flash). Kept only as a residual possibility until strings are recovered. |
| Disassembler strategy | If ARM: Ghidra native ARMv5/ARM926 (LE) at 0x80010000; if S+core: custom SLEIGH module required (no native support) | **probable** | Ghidra ships ARM and Thumb support, so the ARM candidate needs no custom processor module. S+core has no Ghidra module, which would be a PHASE 05 blocker. Either way the payloads must be decoded first. |

## 7. Disassembler / runtime-model decision

- **If ARM (primary):** Ghidra has a native ARMv5/ARM926 little-endian processor module, so no custom language is needed. Load the main 1.5 MB payload at `0x80010000` (LE) and treat the other regions as additional segments at their candidate bases once decoded.
- **If S+core (alternative):** Ghidra has **no** S+core module; a custom SLEIGH processor language would be required — a PHASE 05 blocker. This is why S+core is only a secondary candidate.
- **Either way:** the payloads must be decoded first (PHASE 03/04). Pointing a disassembler at the raw encrypted bytes now would produce noise.

## 8. PHASE 02 exit criteria

| Criterion (PLAN.md) | Status | Evidence |
|---|---|---|
| SoC identified from multiple anchors, not the SPHE15 marker alone | **PASS** | SPHE15 + demo_1500 + external SPHE15xx docs + retailer specs |
| CPU ISA candidate with cited reason and confidence | **PASS** | ARM (probable) / S+core (hypothesis), each cited |
| Endianness decided with evidence | **PASS** | little-endian confirmed across all structural integers |
| Load-address candidate proposed | **PASS** | 0x80010000 / 0x81600000 / 0x8FF00000 from field18 (hypothesis) |
| Entry point status stated (resolved or blocked) | **PASS** | unresolved; blocked by encrypted payloads, owned by PHASE 05 |
| OS/RTOS candidate with confidence | **PASS** | proprietary RTOS (probable) / eCos / bare-metal / Linux |
| No exact SoC/OS/ABI asserted from SPHE15 alone | **PASS** | ISA/OS carried as candidates pending payload decode |

## 9. Handoff to PHASE 03 / PHASE 04 / PHASE 05

- **PHASE 03** should carve the three descriptor payloads (extents in §3) and sweep them for compression/encryption signatures; the uniform entropy here suggests a stream cipher or a strong block cipher with random-like output.
- **PHASE 04** must recover the decode transform (key/algorithm) before any disassembly is possible; the `demo_1500@sunmedia` + TFTP markers are data, not keys.
- **PHASE 05** will confirm the ISA by observing valid instruction flow once a payload is decoded, then finalise the load address and entry point.

---

_Generated deterministically by `tools/identify_platform` from the baselined artifact. Re-running reproduces this file exactly._

