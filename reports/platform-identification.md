# PHASE 02 — Hardware and executable architecture identification

**Status:** provisional — the evidence narrows the architecture but is not sufficient to lock a disassembler configuration.

**Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` — 13,352,976 bytes (`0x0CBC010`)
**SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`
**Decision:** MIPS32 little-endian is the leading family-level candidate, but it is **not selected for disassembly**; exact SoC, OS, ABI, load map and entry point remain unresolved.

Reproduce and verify this report with:

```sh
python3 tools/platform_id scan
python3 tools/platform_id verify
make phase02
```

## 1. What the supplied bytes establish

| Observation | Result | Confidence / limitation |
|---|---|---|
| Platform marker | `SPHE15` occurs once at `0xCBA000` | Confirmed bytes; Sunplus family interpretation is probable, not an exact SoC identification |
| Package identity | `demo_1500@sunmedia` occurs twice; `rom_net_upgrade.bin` occurs twice | Confirmed strings; the same family tokens are reported in a different receiver [R4] |
| Descriptor +0x18 words | `0x8FF00000`, `0x81600000`, `0x80010000` when read little-endian | Confirmed values; address/load semantics remain hypothesis |
| ELF / executable evidence | No ELF magic found; executable status is not established for any payload | No code has been confirmed; payloads are still PHASE 03/04 work |
| OS / toolchain strings | No direct MIPS, Linux, eCos, SPHE1506/1512, uClibc, musl, BusyBox or tested compiler/build marker found | Negative string scan only; opaque payloads can hide markers |

The marker and descriptor facts are re-derived from the immutable image. The word interpretations below are explicitly conditional; a plausible address is not proof that a field is a load address.

## 2. Candidate decision table

The CSV twin, `reports/platform-candidates.csv`, is the flat machine-readable version of this table. Confidence describes the stated candidate, not a completed disassembly decision.

| Subject | Candidate | Confidence | Evidence and limitation |
|---|---|---|---|
| platform family | Sunplus SPHE15xx family (exact chip not identified) | probable | The image has one SPHE15 marker at 0xCBA000 and repeats the Sunmedia package identity; a public SPHE15xx BSP exists. Limitation: SPHE15 is a family/platform marker, not an exact part number; the package strings also occur in a different receiver family [R4]. |
| exact SoC / board revision | Unresolved | unresolved | The supplied image contains only the broad SPHE15 marker; no exact-board identifier was found in the scanned strings, and no matching Troy board manual or trusted loader has been established. Limitation: The public SPHE15xx BSP selects SPHE1512 and explicitly excludes SPHE1506; it cannot identify this Troy board [R1; R2]. |
| CPU ISA and endian | MIPS32 little-endian (leading candidate; not yet selected for disassembly) | probable | All 3/3 descriptor +0x18 values are KSEG0-shaped as little-endian words (0x8FF00000, 0x81600000, 0x80010000); the public SPHE15xx Linux config is MIPS32R2 little-endian [R1; R7]. Limitation: The +0x18 field's meaning is still a hypothesis, and no executable instruction has been decoded from this image. |
| CPU endianness | Little-endian (leading candidate; not validated from executable instructions) | probable | The three descriptor +0x18 words are coherent as little-endian KSEG0-shaped values (0x8FF00000, 0x81600000, 0x80010000); the related SPHE15xx BSP selects little-endian [R1; R7]. Limitation: The +0x18 field's meaning is unverified, and container-field byte order does not prove executable byte order. |
| ISA revision / instruction mode | MIPS32 Release 2 is a family-level candidate; MIPS16e or vendor extensions are not ruled out | hypothesis | The public SPHE15xx Linux config selects MIPS32R2 and has MIPS support [R1; R2]. Limitation: That config targets SPHE1512, not a proven match for this firmware; no code bytes are known to be executable. |
| instruction width | 32-bit MIPS base instructions (candidate); mixed 16/32-bit mode unresolved | hypothesis | A public SPHE15xx config is MIPS32R2 [R1; R2]. Limitation: The image has no decoded instruction stream; MIPS16e or other mode switches must be checked after decoding. |
| OS / runtime | Linux is plausible for a related SPHE15xx target; eCos is an unverified community lead; target OS unresolved | unresolved | The family BSP contains Linux 4.4.7 configuration [R1]; a forum post reports eCos on similar-labelled devices [R5]. Limitation: Neither OS is named in the supplied image, and the BSP/forum reports are not matched to this Troy v1.3.0 artifact. |
| ABI | Unresolved (do not assume MIPS O32 or a vendor-specific ABI) | unresolved | No ELF header, recognizable compiler/build marker, symbol table, or decoded calling convention was identified. Limitation: ABI inference is deferred until a validated executable is available. |
| memory map / ROM-RAM layout | Conditional MIPS KSEG0-shaped address candidates only; physical RAM/ROM map unresolved | hypothesis | The three descriptor +0x18 words fall in KSEG0; the Linux MIPS header defines the segment and alias mask [R7]. Values: 0x8FF00000, 0x81600000, 0x80010000. Limitation: No physical memory size, peripheral map, flash-to-CPU mapping, or memory initialization sequence has been validated. |
| load-address candidate (0x0010000) | 0x8FF00000 (conditional MIPS KSEG0 virtual address) | hypothesis | Descriptor 0x0010000 +0x18 stores 0000f08f (LE 0x8FF00000, BE 0x0000F08F); under a MIPS32 interpretation the conditional alias is 0x0FF00000. Limitation: Descriptor field semantics are unverified; this is not an approved load address. |
| load-address candidate (0x0026400) | 0x81600000 (conditional MIPS KSEG0 virtual address) | hypothesis | Descriptor 0x0026400 +0x18 stores 00006081 (LE 0x81600000, BE 0x00006081); under a MIPS32 interpretation the conditional alias is 0x01600000. Limitation: Descriptor field semantics are unverified; this is not an approved load address. |
| load-address candidate (0x0080000) | 0x80010000 (conditional MIPS KSEG0 virtual address) | hypothesis | Descriptor 0x0080000 +0x18 stores 00000180 (LE 0x80010000, BE 0x00000180); under a MIPS32 interpretation the conditional alias is 0x00010000. Limitation: Descriptor field semantics are unverified; this is not an approved load address. |
| entry point | Unresolved | unresolved | No validated vector table, boot log, executable header, or control-flow target was found. Limitation: Do not use the start of a high-entropy region as an entry point. |
| disassembler | Ghidra's stock MIPS module is the preferred candidate if MIPS32 LE is validated | hypothesis | The upstream Ghidra repository contains a MIPS processor module [R6]. Limitation: Ghidra is not installed on this analysis host; no language variant, base address, or entry point is committed. |

## 3. Conditional load-address / memory-map candidates

The descriptor parser found three records. All three +0x18 values map into 32-bit MIPS KSEG0 **if** interpreted as little-endian MIPS virtual addresses; the big-endian readings do not. The field is still unexplained by PHASE 01, so these are leads only—not approved load addresses.

| Descriptor | Payload offset / length | Raw +0x18 bytes | LE word | BE word | KSEG0 physical alias if MIPS32 |
|---|---|---|---|---|---|
| `0x0010000` | `0x0010400` / `0x0015F90` | `0000f08f` | `0x8FF00000` | `0x0000F08F` | `0x0FF00000` |
| `0x0026400` | `0x0026800` / `0x0015058` | `00006081` | `0x81600000` | `0x00006081` | `0x01600000` |
| `0x0080000` | `0x0081000` / `0x017CC58` | `00000180` | `0x80010000` | `0x00000180` | `0x00010000` |

`KSEG0` is the 32-bit MIPS range `0x80000000–0x9FFFFFFF`; the conditional physical alias applies the MIPS `0x1FFFFFFF` mask [R7]. The mapping does **not** establish RAM capacity, peripheral space, flash mapping, or which payload is loaded where.

## 4. Payload and signature observations

| Descriptor payload | Length | Shannon entropy (bits/byte) | Interpretation |
|---|---:|---:|---|
| `0x0010400` | 90,000 (`0x0015F90`) | 7.996909 | unresolved; entropy is not a decoder or ISA test |
| `0x0026800` | 86,104 (`0x0015058`) | 7.997833 | unresolved; entropy is not a decoder or ISA test |
| `0x0081000` | 1,559,640 (`0x017CC58`) | 7.999882 | unresolved; entropy is not a decoder or ISA test |

These near-uniform entropy measurements do not distinguish encrypted, compressed, encoded, or other high-entropy data. No transform has been applied. PHASE 01's broad signature scan found no ELF, uImage, gzip, bzip2, XZ, SquashFS, UBIFS, ZIP, RAR, 7z, cramfs or romfs magic. Its 209 two-byte JFFS2 byte-pattern hits are not accepted as filesystem evidence because random/high-entropy data can produce short-magic coincidences; no filesystem structure has been validated.

The exact text scans (ASCII and UTF-16LE) and per-signature counts are in `reports/platform-identification.json`; absence is not proof when a payload may be opaque.

## 5. External research and evidence quality

- The pinned SPHE15xx Linux BSP config selects `SPHE1512`, MIPS32 Release 2 and little-endian, while explicitly leaving `SPHE1506` unset [R1, R2]. This is a useful same-family architecture lead, but the model mismatch means it cannot identify this receiver or its runtime.
- Sunplus itself announced licensing MIPS32 4KEc/4Kp cores for consumer products in 2003 [R3]. This is vendor-wide background, not proof that SPHE15 or this artifact uses those cores.
- The historical `demo_1500@sunmedia` occurrence in an Edision Apache IP discussion shows that the package tokens are shared more broadly than this Troy model [R4].
- A community thread labels similar SPHE15 devices MIPS32/eCos [R5], while the public family BSP is Linux. Neither report is matched to this firmware, so **OS remains unresolved**.
- If MIPS32 is confirmed, upstream Ghidra has a stock MIPS processor module [R6]. The current host's PHASE 00 inventory has no installed Ghidra; GNU `objdump -i` exposes only x86 targets here. No disassembly project or language variant is created in this phase.

## 6. Phase 02 exit criteria and handoff

| Exit criterion | State |
|---|---|
| Candidate table has evidence and confidence | Met (see §2) |
| Exact SoC / receiver board revision identified | **Not met** |
| ISA, endian and instruction mode validated from this artifact | **Not met** — MIPS32 LE remains a leading candidate only |
| Load address, entry point and physical memory map validated | **Not met** |
| OS, runtime and ABI identified from direct evidence | **Not met** |

Do not create a final Ghidra program or treat `0x8FF00000`, `0x81600000` or `0x80010000` as confirmed program bases yet. Continue with PHASE 03/04 carving and transform tests; once an output has a validated executable header or a stable instruction/control-flow analysis, cross-check MIPS endianness, ISA mode, address references and ABI. A matching-board dump, SoC top-marking, trusted loader or UART boot log would independently resolve the hardware/runtime unknowns.

## References

- [R1] [Team-Proton public Linux 4.4.7 SPHE15xx BSP configuration](https://github.com/Team-Proton/linux-sunplus-15xx/blob/5d783f95fb7c7f1b84fd2e3c62e61e82ff8e53ad/linux-4.4.7/.config) — family-level reference only. The config selects CONFIG_SPHE1512, CONFIG_CPU_MIPS32_R2 and CONFIG_CPU_LITTLE_ENDIAN; it explicitly does not select SPHE1506. It proves a public SPHE15xx Linux/MIPS32R2/LE port exists, not that this Troy image uses that exact chip or OS.
- [R2] [Team-Proton SPHE15xx MIPS kernel defconfig](https://github.com/Team-Proton/linux-sunplus-15xx/blob/5d783f95fb7c7f1b84fd2e3c62e61e82ff8e53ad/linux-4.4.7/arch/mips/configs/sphe15xx_defconfig) — family-level reference only. The filename is under arch/mips and its config selects SPHE1512 and MIPS32 Release 2, while leaving SPHE1506 unset.  This is a concrete counterexample to treating the broad SPHE15 label as a unique part number.
- [R3] [Sunplus press release: MIPS 32-bit core license (2003-02-18)](https://www.sunplus.com/press/press.asp?id=3383C2A4A3B2D) — vendor-wide context, not SPHE15-specific. Sunplus announced licenses for MIPS32 4KEc and 4Kp cores for consumer products.  It supports MIPS as a plausible Sunplus-family lead, but does not identify the CPU in this firmware.
- [R4] [Digital Eliteboard discussion: Edision Apache IP (2013)](https://www.digital-eliteboard.com/threads/neuer-receiver-von-edsion-apache-ip.293347/) — historical community observation; different receiver. A post reports the same rom_net_upgrade.bin / demo_1500 / demo_1500@sunmedia strings in an Edision Apache IP firmware.  The strings therefore identify a wider software/package lineage, not a unique Troy board or SoC.
- [R5] [Tunisia-Sat discussion: SPHE15 Sunplus](https://www.tunisia-sat.com/forums/threads/4518298/) — unverified community lead. Posts associate SPHE15 receivers with MIPS32 and eCos, but do not supply a verifiable mapping to this Troy image.  The OS claim is retained only as a lead and is not adopted as a finding.
- [R6] [Ghidra upstream MIPS processor module](https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Processors/MIPS) — tool capability reference. Upstream Ghidra contains a MIPS processor module.  This makes a stock MIPS language a viable candidate if MIPS is validated; it does not validate this image or select an endian/ISA variant.
- [R7] [Linux MIPS address-space definitions in the SPHE15xx BSP](https://github.com/Team-Proton/linux-sunplus-15xx/blob/5d783f95fb7c7f1b84fd2e3c62e61e82ff8e53ad/linux-4.4.7/arch/mips/include/asm/addrspace.h) — MIPS address interpretation only. Defines the 32-bit KSEG0 base as 0x80000000, KSEG1 as 0xA0000000, and CPHYSADDR as a 0x1fffffff mask.  The firmware descriptor values are only KSEG0-shaped if their +0x18 fields are addresses.

Machine-readable report schema: `thdpl/phase02-platform-identification/v1`. Generated by `tools/platform_id` 0.1.0 using only the standard library; public references are static citations and are not fetched by the tool.
