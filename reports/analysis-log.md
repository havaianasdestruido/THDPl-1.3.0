# PHASE 00 — Reproducible analysis log

Chronological record of every operation performed during PHASE 00. Each entry gives the exact command, the tool and version that executed it, its input, and its result. Nothing in this log writes to `bin/TroyHDPlatinum_v1_3_0.bin`.

**Case date:** 2026-12-08 (UTC) · **Input:** `bin/TroyHDPlatinum_v1_3_0.bin` · **Baseline SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

---

### 00-1 · Survey repository state

- **Command:** `ls -la && git log --oneline -10 && git status`
- **Tool:** `bash`, `git 2.39.5`
- **Input:** repository root
- **Result:** clean tree on branch `arena/3e72f7b6-thdpl-1-3-0`; single commit `605e024` "Add files via upload"; files present: `LICENSE`, `PLAN.md`, `README.md`, `bin/` (image + `readme.txt`).

### 00-2 · Read the plan and inputs

- **Command:** read `PLAN.md`, `README.md`, `bin/readme.txt`
- **Tool:** file reader
- **Result:** PHASE 00 scope confirmed: evidence preservation, hash verification, case directories, tool-version recording. Expected baseline: size `13352976`, SHA-256 `802879fc…13b258`, MD5 `7f07fdeb…f6b6e`.

### 00-3 · Hash and stat the input (primary)

- **Command:** `sha256sum bin/TroyHDPlatinum_v1_3_0.bin && md5sum bin/TroyHDPlatinum_v1_3_0.bin && stat -c '%n size=%s mtime=%y mode=%a' bin/TroyHDPlatinum_v1_3_0.bin`
- **Tool:** GNU coreutils 9.1 (`sha256sum`, `md5sum`, `stat`)
- **Input:** `bin/TroyHDPlatinum_v1_3_0.bin`
- **Result:**
  - SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` → matches PLAN.md ✅
  - MD5 `7f07fdeb2a83dbd7aeef00f8c96f6b6e` → matches PLAN.md ✅
  - size `13352976` → matches PLAN.md ✅
  - mtime `2026-12-08 18:51:30.917722007 +0000`, mode `644`

### 00-4 · Hash the input independently (cross-check)

- **Command:** Python script using `hashlib.sha256` / `hashlib.md5`, 1 MiB chunks
- **Tool:** Python 3.11.2
- **Input:** `bin/TroyHDPlatinum_v1_3_0.bin`
- **Result:** identical size and both digests → independent confirmation ✅

### 00-5 · Record git provenance

- **Command:** `git rev-parse HEAD && git log -1 --format='%H %ci %s' 605e024e3f38e0995cdcfea2c5c993c88420f141 && git remote -v`
- **Tool:** `git 2.39.5`
- **Result:** file added in commit `605e024e3f38e0995cdcfea2c5c993c88420f141` (2026-12-08 15:39:03 -0300, "Add files via upload") on `origin/main` of `https://github.com/havaianasdestruido/THDPl-1.3.0.git`. Direct external download URL: unknown.

### 00-6 · Inventory tools and versions

- **Command:** `command -v` probe for `file strings xxd sha256sum md5sum python3 binwalk rizin radare2 ghidra od perl git gh cmp` plus each tool's `--version`
- **Tool:** `bash`
- **Result:** present — `strings` (Binutils 2.40), `sha256sum`/`md5sum`/`od` (coreutils 9.1), `python3` 3.11.2, `perl` 5.036, `git` 2.39.5, `gh` 2.23.0, `cmp` (diffutils 3.8). **Absent** — `file`, `xxd`/`hexdump`, `binwalk`, `rizin`/`radare2`, `ghidra`. Recorded in `reports/baseline.md` §5 with the plan to substitute Python tooling (PHASE 01) and to resolve disassembler availability before PHASE 05.

### 00-7 · Create case directories

- **Command:** `mkdir -p evidence reports segments/raw decoded analysis disassembly decompilation/auto decompilation/reviewed resources reconstruction/src reconstruction/include tests tools work && touch …/.gitkeep`
- **Tool:** GNU coreutils 9.1
- **Result:** full case layout created per PLAN.md's suggested repository layout; empty directories marked with `.gitkeep` so git tracks them; `work/` added to `.gitignore` (mutable working copy, not tracked).

### 00-8 · Write baseline tooling

- **Files written:** `tools/setup_evidence.sh`, `tests/test_baseline.sh`, `.gitignore`
- **Result:** setup script embeds the expected size/SHA-256/MD5, refuses to run on missing/mismatched input, verifies (never overwrites) an existing evidence copy, enforces mode `0444` on evidence, creates the working copy only if absent, and regenerates `reports/hashes.txt` deterministically.

### 00-9 · Run evidence setup (first run)

- **Command:** `tools/setup_evidence.sh`
- **Tool:** `bash` (script), GNU coreutils 9.1 (`stat`, `sha256sum`, `md5sum`, `cp`, `chmod`)
- **Input:** `bin/TroyHDPlatinum_v1_3_0.bin` (SHA-256 `802879fc…13b258`)
- **Output:**
  - `evidence/TroyHDPlatinum_v1_3_0.bin` — created, mode `0444`, SHA-256 `802879fc…13b258` ✅
  - `work/TroyHDPlatinum_v1_3_0.bin` — created, mode `0644`, SHA-256 `802879fc…13b258` ✅
  - `reports/hashes.txt` — generated (file SHA-256 `0e68774911baf529ac2583b6747484ab2ba976f3c1a34e3d0e95d6ee05cc38e1`)
- **Exit status:** 0 ("PHASE 00 baseline OK")

### 00-10 · Idempotence check

- **Command:** `tools/setup_evidence.sh` run twice more; `sha256sum reports/hashes.txt` after each
- **Result:** evidence copy verified-not-overwritten; working copy left untouched; `reports/hashes.txt` byte-identical across runs (`0e687749…38e1`) ✅

### 00-11 · Baseline test

- **Command:** `tests/test_baseline.sh`
- **Tool:** `bash`, GNU coreutils 9.1
- **Result:**
  ```
  PASS  input  : size=13352976 sha256=802879fc…13b258 md5=7f07fdeb…f6b6e
  PASS  evidence: size=13352976 sha256=802879fc…13b258 md5=7f07fdeb…f6b6e
  PASS  evidence mode: 444 (read-only)
  RESULT: PASS
  ```
- **Exit status:** 0

### 00-12 · Write reports

- **Files written:** `reports/baseline.md` (artifact identification, verification table, evidence rules, directory map, tool inventory, commands, traceability, exit criteria, limitations), `reports/analysis-log.md` (this file).
- **Traceability:** every value in both reports derives from commands 00-3 … 00-11 above.

---

## Not performed in PHASE 00 (by design)

No content inspection of the image occurred: no `strings` extraction, no signature/entropy scan, no hex-dump survey, no disassembly. Those belong to PHASE 01+ (`tools/scan_image`, region mapping) and later. This keeps the baseline a pure integrity/preservation step.

## Reproduce PHASE 00 from a clean checkout

```bash
git clone https://github.com/havaianasdestruido/THDPl-1.3.0.git
cd THDPl-1.3.0
tools/setup_evidence.sh     # verifies input, creates evidence/ (0444) + work/, writes reports/hashes.txt
tests/test_baseline.sh      # must print RESULT: PASS
```

Expected: `setup_evidence.sh` exits 0 and the test reports `RESULT: PASS` with all three checks green. Any mismatch prints an `ERROR:` line on stderr and exits non-zero without modifying `evidence/`.
