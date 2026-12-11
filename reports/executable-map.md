# PHASE 05 — Executable inventory and disassembly project

**Status:** inventory complete; disassembly blocked by PHASE 04 (no validated decoded payload).
**Input:** `bin/TroyHDPlatinum_v1_3_0.bin` — `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

## Result

Scanned 30 mapped regions against the PHASE 01 region map and PHASE 04 decoded/blocked manifest. Confirmed executable ranges: **0**. No raw bytes are promoted to code based on the provisional MIPS hypothesis.

The supported processor hypothesis remains MIPS little-endian, 32-bit, but is not verified by instruction decoding. All encoded regions remain blocked; runtime addresses and entry point are intentionally blank. `analysis/firmware-project.json` is an equivalent, tool-neutral project specification, not a fabricated Ghidra project.

## Reproduction

```sh
python3 tools/phase05 scan
python3 tools/phase05 verify
make phase05
```

## Handoff

To continue into actual disassembly, obtain a valid decoder/key or matching plaintext sample, then validate instruction stream and load address. Only then populate runtime addresses, vector/entry candidates, code/data permissions, and Ghidra memory blocks. No safe vector, branch-target or prologue claims can be made from encoded bytes.

## Region ledger

See `reports/executable-map.csv` for file ranges, classification, per-range SHA-256 and blockers.
