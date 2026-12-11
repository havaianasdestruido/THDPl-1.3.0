# PHASE 06 — Boot-flow reconstruction (static evidence)

## Scope and confidence

This is a container/metadata reconstruction, **not** a recovered execution trace. The input is `bin/TroyHDPlatinum_v1_3_0.bin` (13,352,976 bytes; SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`). PHASE 05 identifies 16 firmware regions; all are non-executable in the current evidence, and nine payload regions remain encoded or otherwise undecoded. There is therefore no defensible instruction-level entry point, call graph, exception path, or scheduler initialization to report.

## What can be reconstructed

The plaintext descriptor records and loader record describe a multi-region firmware container. Descriptor load addresses place payloads at (among others) `0x8FF00000`, `0x81600000`, `0x816B8B40`, and `0x80010000`; these are descriptor claims, not proof that the regions are code or independently loaded modules. The address map deliberately marks file-only container structures with a synthetic `0xE0000000` navigation window. PHASE 05's `analysis/memory-map.json` marks every region read-only/non-executable pending transform and code evidence.

The platform header at file offset `0x0CBA000` starts with `SPHE15` and contains upgrade-template metadata. A second copy occurs in metadata near `0x007F01E`. The ordered strings include `tftp://cdtftp01/user name/rom_net_upgrade.bin`, `demo_1500`, and `demo_1500@sunmedia`. This establishes presence and duplication only. No static reference from code can be resolved because no corresponding code is currently exposed. It remains unknown whether these are active boot parameters, an update configuration, diagnostic/template data, or unused residue. Do not treat the host or tokens as reachable/live credentials.

## Conservative boot-flow model

1. A platform ROM or earlier boot stage (outside this image or not identified) consumes an SPHE-family image/container. This is an architectural hypothesis, not established by executable bytes here.
2. Container descriptors and a `LOADER` record provide region metadata, including load-address claims. Exact validation, transform, selection, and handoff logic are blocked.
3. The firmware payloads would be transformed/loaded by an unidentified stage. PHASE 04 found encoded payloads and did not recover executable plaintext; the mapping from payload to bootloader, kernel/RTOS, drivers, or application is unresolved.
4. A later runtime/application entry, exception vectors, initialization sequence, and recovery/update control flow cannot be located in current plaintext.

## Unresolved checkpoints / evidence needed

| Question | Current result | Evidence needed |
|---|---|---|
| Boot entry and first-stage handoff | Unresolved | Decrypt/decompress relevant payload, trustworthy reset-vector mapping or device trace |
| Memory initialization and exception/interrupt vectors | Unresolved | Executable image plus validated load map |
| OS/RTOS and scheduler | Unresolved; no attributable strings or code | Runtime code patterns, symbols, or controlled serial/runtime evidence |
| Update selection / TFTP behavior | Metadata strings only; semantics unresolved | Xrefs to recovered strings and validated update parser/control flow |
| Failure/recovery path | Unresolved | Recovered branches or safe, documented runtime observation |
| Independent module boundaries | Multiple descriptors/regions, but module semantics unproven | Decrypted contents, internal headers/symbols, or verified loader behavior |

No firmware was executed or flashed. The synthetic MIPS/ARM listings in `disassembly/` are decoder controls and are not firmware code.
