# The PHASE 05 disassembly project (`analysis/firmware.gpr`)

This document describes the project file that `python3 tools/build_disassembly scan`
produces, why it is JSON rather than a binary Ghidra `.gpr`, and how to open the
image in Ghidra with exactly the mapping the report describes.

The report that goes with this file is
[`reports/disassembly-report.md`](../reports/disassembly-report.md); the
tabular form of the same mapping is
[`reports/executable-map.csv`](../reports/executable-map.csv).

---

## 1. Why JSON

PHASE 05's deliverable is "a Ghidra project (or equivalent) with explicit base
addresses, memory blocks, permissions, endianness, processor variant".  No
Ghidra, rizin, radare2 or MIPS-capable `objdump` is installed in the analysis
environment (PHASE 05 report §9), so a binary `.gpr` cannot be created *here*
— and committing a binary blob that no tool in the repository can regenerate
would break the reproducibility rule of every earlier phase.

Instead the project is written as deterministic JSON with the schema
`thdpl/disassembly-project/v1`.  It contains everything a project needs:

| Field | Contents |
|---|---|
| `processor.language_id` | `MIPS:LE:32:default` (PHASE 02's primary ISA candidate) |
| `processor.fallbacks` | `ARM:LE:32:v5t`, `ARM:LE:32:v7` with their confidence |
| `blocks[]` | one memory block per carved region: `name`, `address`, `length`, `file_offset`, `permissions`, `executable`, `transform_verdict`, `address_source`, `address_confidence`, `raw_only` |
| `block_summary` | counts: total, descriptor-addressed, container-window, executable, raw-only |
| `listing_index[]` | per region: file offset, address, listing status, listing file |
| `ghidra` | import settings (`BinaryLoader`, language, analysis options) and an explicit `unavailable_in_this_environment: true` |

`analysis/memory-map.json` is the same block list without the project wrapper,
for tools that only want to place bytes.  `disassembly/index.json` is the
listing index with hashes.

---

## 2. Address model

Every block has an address and an honest provenance:

- **`descriptor load address (PHASE 02/03 corroborated)`** — the seven payloads
  whose descriptor `LMA` fields PHASE 02/03 validated, including the exact
  `bulk-tail` → `pre-header` adjacency (`0x85D67400`).  `address_confidence:
  probable`.
- **`synthetic container window`** — sections with no load address (the three
  descriptor records, the `LOADER` record, the metadata block, the trailer,
  and the pre-descriptor head blocks).  They are placed at their file offset
  inside a clearly-labelled `0xE0000000` window, 4 KiB apart.
  `address_confidence: hypothesis`.  `0xE0000000` lies outside the 256 MiB
  KSEG0 DRAM window PHASE 02 established and outside every observed register
  window, so it cannot be confused with a real address.
- The `SPHE15` header area keeps its descriptor LMA `0x9E000000` even though
  that window is outside the DRAM map (the PHASE 03 E09 anomaly); the block
  comment says the field may not be a load address.

`container_window` in `analysis/memory-map.json` documents the synthetic
window explicitly so nobody mistakes navigation addresses for runtime ones.

---

## 3. Permissions and the executable flag

- `permissions: "r"` + `raw_only: true` — every block that is **not**
  evidence-supported code.  That includes all nine encoded regions and the
  seven data regions in this image.
- `permissions: "rx"` + `raw_only: false` — reserved for blocks the anchor
  census supports as code.  This set is empty for this image (report §4–5).

The rule is deliberate: a user opening the project cannot disassemble
ciphertext by accident.  The `transform_verdict` field on each block records
why (`ecb-block-cipher` / `undetermined-encoded` / `none-plaintext`), and the
report's §7 carries PHASE 04's blocker and requirement for each encoded
region.

---

## 4. Opening the image in Ghidra

The `ghidra` block records these settings; the steps below are the manual
equivalent.  Any Ghidra ≥ 10.x with the MIPS module works.

1. **Import** `bin/TroyHDPlatinum_v1_3_0.bin` with the *Raw Binary* loader
   (`BinaryLoader`).
2. **Language**: `MIPS: LE: 32 default` (`MIPS:LE:32:default`), i.e. MIPS32
   little-endian.  Enable *delay slott* handling (default) and 4-byte
   instruction alignment.
3. Set the **base address** to `0x80000000` (or any value; the block list
   overrides it).
4. **Create the memory blocks** from `blocks[]`.  For each entry:
   file offset → address, length, and the permission string.  The block name
   is the region name used in every report.
5. **Mark data** for every block with `raw_only: true`.  Only blocks with
   `executable: true` may be disassembled; there are none in this image yet.
6. Add the block comments from `comment` (they carry the PHASE 04 verdict).

Because the payloads are still encoded, a Ghidra analysis pass run over the
raw bytes **will** produce instructions — they are noise.  That is exactly the
failure mode the `raw_only` rule exists to prevent; PHASE 05 report §4 shows
why they must not be trusted (`jr $ra` expected at random: 0.0008 in 3.3 M
words, observed: 0).

### Automated import (optional)

On a host with Ghidra installed, the JSON is enough to script the import:

```sh
python3 - <<'PY'
import json
project = json.load(open("analysis/firmware.gpr"))
for block in project["blocks"]:
    print(block["name"], block["file_offset"], block["address"],
          block["length"], block["permissions"], block["raw_only"])
PY
```

Feed those rows to a Ghidra script that creates blocks at the given addresses
from the given file offsets.  `tests/test_phase05.py` only requires the JSON
to regenerate, not Ghidra to exist.

---

## 5. When a region decodes

`tools/build_disassembly scan` is idempotent and data-driven:

- a region whose PHASE 04 verdict changes from `blocked` to a decoded
  plaintext transform is re-classified on the next run;
- if its anchor census then finds code, its block flips to
  `permissions: "rx"`, `raw_only: false`, and a listing file appears under
  `disassembly/<region>.jsonl`;
- `disassembly/index.json` changes the entry from `blocked (…)` to `listed`.

No code change is needed: the project is a view of the evidence, not a
snapshot of this phase's negatives.

---

## 6. Reproducing the project

```sh
make decode          # PHASE 04 products (the verdicts the project consumes)
make project05       # analysis/firmware.gpr + analysis/memory-map.json + disassembly/
make verify05        # deep verification: PHASE 04 re-run + PHASE 05 checks + product audit
```

`tools/build_disassembly scan` fails loudly if `reports/transform-pipeline.json`
is missing — it never invents a verdict.  `verify` re-derives the PHASE 04
verdicts from the image and checks that the committed ones still match.
