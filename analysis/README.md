# PHASE 05 analysis project

`firmware-project.json` is the current declarative project specification. It is
not a Ghidra `.gpr`: the baseline environment did not have Ghidra installed, and
PHASE 04 has not produced any validated code bytes to load. The spec records the
probable `MIPS:LE:32:default` language, byte order, instruction alignment,
descriptor-derived candidate load windows, unresolved entry point, and a
no-mapping/no-executable-permissions policy.

Do **not** import the stored encoded payload slices as raw MIPS or enable
automatic disassembly. A payload label and a probable load address do not prove
that the contents are instructions. The current memory-block list is therefore
empty by design.

When a decoded stream becomes available, update the inventory only after its
transform and output hash pass the PHASE 04 validation oracle. Then create
separate memory blocks using the corresponding file-offset-to-runtime-address
mapping in `reports/executable-map.csv`; leave data/resource ranges non-executable
unless instruction-level cross-checks support the permission. Keep the entry
point unresolved until a vector, branch target, loader handoff, or equivalent
byte-backed anchor identifies it.

Rebuild and verify the specification with:

```sh
python3 tools/inventory_executables scan
python3 tools/inventory_executables verify
```
