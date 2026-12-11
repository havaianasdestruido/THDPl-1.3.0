# PHASE 05 disassembly scorecard

Artifact: `bin/TroyHDPlatinum_v1_3_0.bin` — `sha256:802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

Sweep: 25673 windows scored (1024 B / stride 512 B) + 6 row-fallback scores; 407 padding-dominated windows skipped; engines: mips32-le, mips32-be, mips32-micro-le, arm-le, thumb-le.

## Per-row best scores (per engine)

`best valid` is the highest instruction-validity rate any window in the row reached under that engine; `best in-win` is the highest in-window branch-target rate.  A row is only ever a code candidate when a single window passes *all* gate anchors under a nominating engine (see `reports/executable-map.md` §2).

| row | range | classification | windows | | mips32-le valid / in-win | mips32-be valid / in-win | mips32-micro-le valid / in-win | arm-le valid / in-win | thumb-le valid / in-win
|---|---|---|---| |--- |--- |--- |--- |---
| 0 | `0x0000000`+`0x0000318` | encoded-undetermined | 1 | 0.727 / 0.043 | 0.699 / 0.000 | 0.723 / 0.000 | 0.938 / 0.000 | 0.959 / 0.545 |
| 2 | `0x0001000`+`0x0004CD0` | encoded-ecb | 38 | 0.738 / 0.000 | 0.738 / 0.000 | 0.748 / 0.000 | 0.930 / 0.000 | 0.971 / 0.731 |
| 4 | `0x0007E00`+`0x0008000` | encoded-ecb | 63 | 1.000 / 0.071 | 0.758 / 0.100 | 0.765 / 0.043 | 1.000 / 0.000 | 1.000 / 0.781 |
| 6 | `0x0010000`+`0x000002C` | container-structure | 1 | 0.818 / 0.000 | 0.818 / 0.000 | 0.625 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 |
| 8 | `0x0010400`+`0x0015F90` | encoded-ecb | 175 | 0.727 / 0.100 | 0.707 / 0.053 | 0.765 / 0.000 | 0.957 / 0.000 | 0.982 / 0.794 |
| 10 | `0x0026400`+`0x000009C` | container-structure | 1 | 0.465 / 0.000 | 0.379 / 0.000 | 0.825 / 0.000 | 0.516 / 0.000 | 0.523 / 0.500 |
| 12 | `0x0026800`+`0x0015058` | encoded-undetermined | 168 | 0.699 / 0.056 | 0.699 / 0.077 | 0.779 / 0.000 | 0.902 / 0.000 | 0.973 / 0.767 |
| 14 | `0x003BC00`+`0x0018E78` | encoded-undetermined | 199 | 0.703 / 0.045 | 0.699 / 0.069 | 0.736 / 0.000 | 0.922 / 0.000 | 0.977 / 0.829 |
| 15 | `0x0054A78`+`0x0000080` | container-structure | 1 | 0.812 / 0.000 | 0.750 / 0.000 | 0.756 / 0.000 | 0.875 / 0.000 | 1.000 / 0.000 |
| 17 | `0x007F01C`+`0x000004D` | container-metadata | 1 | 0.368 / 0.000 | 0.316 / 0.000 | 0.767 / 0.000 | 0.947 / 0.000 | 1.000 / 0.000 |
| 19 | `0x0080000`+`0x0000898` | container-structure | 4 | 1.000 / 0.000 | 0.859 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 | 1.000 / 1.000 |
| 21 | `0x0081000`+`0x017CC58` | encoded-undetermined | 3046 | 0.738 / 0.100 | 0.727 / 0.087 | 0.784 / 0.000 | 0.941 / 0.053 | 0.981 / 0.867 |
| 23 | `0x01FE000`+`0x0ABAE68` | encoded-undetermined | 21975 | 0.754 / 0.118 | 0.746 / 0.118 | 0.778 / 0.059 | 0.941 / 0.059 | 0.984 / 0.889 |
| 25 | `0x0CB9000`+`0x0000508` | encoded-ecb | 3 | 0.992 / 0.000 | 0.738 / 0.000 | 0.788 / 0.000 | 0.996 / 0.000 | 1.000 / 0.636 |
| 27 | `0x0CBA000`+`0x0000064` | container-header | 1 | 0.400 / 0.000 | 0.800 / 0.400 | 0.636 / 0.000 | 0.920 / 0.000 | 1.000 / 0.000 |
| 29 | `0x0CBA0FC`+`0x0000051` | container-header | 1 | 0.400 / 0.000 | 0.350 / 0.000 | 0.774 / 0.000 | 0.950 / 0.000 | 1.000 / 1.000 |
| 31 | `0x0CBC000`+`0x0000010` | container-structure | 1 | 0.750 / 0.000 | 1.000 / 0.000 | 0.800 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 |

## Gate controls (re-derived each run)

| control | engine | expect | observed | valid | branches | in-win | result |
|---|---|---|---|---|---|---|---|
| trid-front-block | mips32-le | candidate | candidate | 1.000 | 9 | 0.67 | PASS |
| trid-front-block | mips32-be | rejected | rejected | 0.519 | 13 | 0.08 | PASS |
| trid-front-block | mips32-micro-le | rejected | rejected | 0.679 | 12 | 0.08 | PASS |
| trid-front-block | arm-le | rejected | rejected | 0.712 | 0 | 0.00 | PASS |
| trid-front-block | thumb-le | rejected | rejected | 0.942 | 9 | 0.89 | PASS |
| synthetic-mips-function | mips32-le | candidate | candidate | 1.000 | 6 | 1.00 | PASS |
| synthetic-mips-function | mips32-be | rejected | rejected | 0.833 | 10 | 0.10 | PASS |
| synthetic-mips-function | mips32-micro-le | rejected | rejected | 0.533 | 0 | 0.00 | PASS |
| synthetic-mips-function | arm-le | rejected | rejected | 0.933 | 0 | 0.00 | PASS |
| synthetic-mips-function | thumb-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| pattern-a-run@0xDA30 | mips32-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| pattern-a-run@0xDA30 | mips32-be | rejected | rejected | 0.750 | 64 | 0.00 | PASS |
| pattern-a-run@0xDA30 | mips32-micro-le | rejected | rejected | 0.714 | 0 | 0.00 | PASS |
| pattern-a-run@0xDA30 | arm-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| pattern-a-run@0xDA30 | thumb-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| zero-run@0x318 | mips32-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| zero-run@0x318 | mips32-be | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| zero-run@0x318 | mips32-micro-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| zero-run@0x318 | arm-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| zero-run@0x318 | thumb-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| ff-run@0x54AF8 | mips32-le | rejected | rejected | 0.000 | 0 | 0.00 | PASS |
| ff-run@0x54AF8 | mips32-be | rejected | rejected | 0.000 | 0 | 0.00 | PASS |
| ff-run@0x54AF8 | mips32-micro-le | rejected | rejected | 1.000 | 0 | 0.00 | PASS |
| ff-run@0x54AF8 | arm-le | rejected | rejected | 0.000 | 0 | 0.00 | PASS |
| ff-run@0x54AF8 | thumb-le | rejected | rejected | 0.000 | 0 | 0.00 | PASS |
| descriptor-table@0x80000 | mips32-le | rejected | rejected | 0.981 | 0 | 0.00 | PASS |
| descriptor-table@0x80000 | mips32-be | rejected | rejected | 0.836 | 0 | 0.00 | PASS |
| descriptor-table@0x80000 | mips32-micro-le | rejected | rejected | 0.962 | 1 | 0.00 | PASS |
| descriptor-table@0x80000 | arm-le | rejected | rejected | 0.992 | 0 | 0.00 | PASS |
| descriptor-table@0x80000 | thumb-le | rejected | rejected | 1.000 | 1 | 1.00 | PASS |
| payload-1-head@0x10400 | mips32-le | rejected | rejected | 0.727 | 7 | 0.00 | PASS |
| payload-1-head@0x10400 | mips32-be | rejected | rejected | 0.707 | 32 | 0.00 | PASS |
| payload-1-head@0x10400 | mips32-micro-le | rejected | rejected | 0.718 | 11 | 0.00 | PASS |
| payload-1-head@0x10400 | arm-le | rejected | rejected | 0.957 | 10 | 0.00 | PASS |
| payload-1-head@0x10400 | thumb-le | rejected | rejected | 0.982 | 15 | 0.60 | PASS |
| bulk-tail-head@0x1FE000 | mips32-le | rejected | rejected | 0.688 | 30 | 0.00 | PASS |
| bulk-tail-head@0x1FE000 | mips32-be | rejected | rejected | 0.609 | 27 | 0.00 | PASS |
| bulk-tail-head@0x1FE000 | mips32-micro-le | rejected | rejected | 0.669 | 25 | 0.00 | PASS |
| bulk-tail-head@0x1FE000 | arm-le | rejected | rejected | 0.910 | 14 | 0.00 | PASS |
| bulk-tail-head@0x1FE000 | thumb-le | rejected | rejected | 0.957 | 37 | 0.51 | PASS |
| sphe-header@0xCBA000 | mips32-le | rejected | rejected | 0.219 | 1 | 1.00 | PASS |
| sphe-header@0xCBA000 | mips32-be | rejected | rejected | 0.254 | 6 | 0.50 | PASS |
| sphe-header@0xCBA000 | mips32-micro-le | rejected | rejected | 0.931 | 1 | 0.00 | PASS |
| sphe-header@0xCBA000 | arm-le | rejected | rejected | 0.312 | 0 | 0.00 | PASS |
| sphe-header@0xCBA000 | thumb-le | rejected | rejected | 0.323 | 1 | 1.00 | PASS |
| config-area@0x7E00 | mips32-le | rejected | rejected | 0.594 | 21 | 0.00 | PASS |
| config-area@0x7E00 | mips32-be | rejected | rejected | 0.641 | 32 | 0.00 | PASS |
| config-area@0x7E00 | mips32-micro-le | rejected | rejected | 0.689 | 19 | 0.00 | PASS |
| config-area@0x7E00 | arm-le | rejected | rejected | 0.879 | 15 | 0.00 | PASS |
| config-area@0x7E00 | thumb-le | rejected | rejected | 0.963 | 38 | 0.63 | PASS |

## Seeded random band (chance statistics, re-derived)

Seed `0x50A5E`, 256 windows per engine:

| engine | validity mean | validity max | in-win mean | in-win max | gate passes |
|---|---|---|---|---|---|
| mips32-le | 0.6158 | 0.7031 | 0.0047 | 0.5000 | 0 |
| mips32-be | 0.6171 | 1.0000 | 0.0022 | 0.0714 | 0 |
| mips32-micro-le | 0.6859 | 1.0000 | 0.0000 | 0.0000 | 0 |
| arm-le | 0.8664 | 1.0000 | 0.0000 | 0.0000 | 0 |
| thumb-le | 0.9406 | 0.9775 | 0.5796 | 0.7660 | 0 |

Candidate windows nominated by the sweep: **0**. Near-miss exemplars kept as listings: **8** (see `rejected/`).
