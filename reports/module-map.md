# PHASE 06 — Module and runtime boundary map

## Evidence basis

The binary's SHA-256 is `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`. PHASE 05's executable census has zero executable firmware regions and zero exact instruction-anchor hits. The memory map classifies every firmware region as non-executable/read-only; payloads are raw-only, with PHASE 04 verdicts including `ecb-block-cipher` and `undetermined-encoded`. Consequently this map distinguishes known container pieces from *unknown runtime modules*. It does not assign module names based on receiver-feature expectations.

## Region-level map

| Container item | File offset / load address | Supported interpretation | Module attribution |
|---|---|---|---|
| `head-block-1`, `head-block-2` | `0x0` / synthetic file window | Encoded container material | Unknown |
| `config-area` | `0x7E00` / synthetic file window | Encoded data region | Unknown; “config” is a carving label, not decoded contents |
| `descriptor-record@0x0010000` | `0x10000` / synthetic | Parsed descriptor structure | Metadata, not executable module |
| `payload-1` | `0x10400` / `0x8FF00000` | ECB-classified payload | Unknown |
| `descriptor-record@0x0026400` | `0x26400` / synthetic | Parsed descriptor structure | Metadata |
| `payload-2` | `0x26800` / `0x81600000` | Undetermined encoded payload | Unknown |
| `mid-payload` | `0x3BC00` / `0x816B8B40` | Undetermined encoded payload | Unknown |
| `loader-record` | `0x54A78` / synthetic | Parsed 128-byte `LOADER` structure | Loader metadata; code not recovered |
| `metadata-block-1` | `0x7F01C` / synthetic | Plaintext metadata, including upgrade strings | Configuration/template data; use unresolved |
| `descriptor-record@0x0080000` | `0x80000` / synthetic | Parsed descriptor structure | Metadata |
| `payload-3` | `0x81000` / `0x80010000` | Undetermined encoded payload | Unknown; address alone does not prove a kernel or entry point |
| `bulk-tail` | `0x1FE000` / `0x81EBC170` | Undetermined encoded payload | Unknown |
| `pre-header` | `0xCB9000` / `0x85D67400` | ECB-classified 1,288-byte region | Unknown |
| `sphe-header-area` | `0xCBA000` / `0x9E000000` | Plaintext SPHE15 header/metadata and erased area | Platform/update metadata, not executable code |
| `container-trailer` | `0xCBC000` / synthetic | 16-byte trailer | Container metadata; semantics not established |

Addresses and region verdicts are from `analysis/memory-map.json`, `reports/executable-map.json`, and PHASE 04 transform results. “Synthetic” addresses are navigation conveniences, not device addresses.

## Functional categories under investigation

Bootloader, kernel/RTOS, tuner/demodulator, transport-stream, audio/video, UI, remote, storage, network, upgrade/recovery, and configuration implementations are **not individually identified**. They may be present inside opaque payloads, but no attribution is supported by decoded code, strings, or xrefs. No RTOS/library fingerprint is asserted. No function-pointer tables, hardware-register map, globals, or inter-module ABI could be recovered.

## Upgrade-string cross-reference ledger

| File offset | Bytes | Context / conclusion |
|---|---|---|
| `0x7F01E` (URL begins) / `0x7F038` (`rom_net_upgrade.bin`) | TFTP URL in metadata block | First occurrence; no executable xref available |
| `0x7F04C` (`demo_1500`), `0x7F056` (`demo_1500@sunmedia`) | Adjacent metadata tokens | First occurrence; not established as credentials |
| `0xCBA102` (URL begins) / `0xCBA11C` (`rom_net_upgrade.bin`) | Same sequence in SPHE header area | Second occurrence; exact duplicated template, no executable xref |
| `0xCBA130` (`demo_1500`), `0xCBA13A` (`demo_1500@sunmedia`) | Adjacent metadata tokens | Second occurrence; semantics unresolved |

The strings are data, not proof of a live endpoint or of a network-upgrade code path. A future code recovery pass should search for pointers/references to these exact file-backed strings after establishing the relevant segment mapping. Until then the call graph and data-flow graph are empty by evidence, rather than omitted.

## Phase 07 handoff

Priorities: resolve payload transforms/keys or obtain a matching decrypted image; establish actual load/entry mapping; then disassemble and build xrefs before attempting OS, driver, or module attribution. Keep decoder-control listings (the PHASE 05 synthetic controls) separate from firmware-derived listings; these control modules are synthetic, not firmware.
