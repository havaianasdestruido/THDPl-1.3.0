# PHASE 00 — Evidence preservation and baseline

**Status:** complete
**Phase objective (PLAN.md):** ensure every later conclusion can be traced to the original file.
**Artifact:** `bin/TroyHDPlatinum_v1_3_0.bin` — Troy HD Platinum v1.3.0 (Duosat / Sunplus-family receiver firmware)
**Canonical digest:** `sha256:802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

Reproduce everything in this report with:

```sh
make init      # case tree + read-only evidence copy + reports
make tooling   # record analysis tool versions
make verify    # re-check all 21 baseline invariants
make test      # PHASE 00 unit + integration tests
```

---

## 1. Measured identity of the supplied image

Everything in this table was re-measured from the bytes on disk during PHASE 00, not copied from the plan.

| Property | Value | How it was measured |
|---|---|---|
| Path in repository | `bin/TroyHDPlatinum_v1_3_0.bin` | tracked in Git since `605e024` ("Add files via upload") |
| Size | `13,352,976` bytes = `0xCBC010` = `12.734 MiB` | `os.stat().st_size` |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `tools/baseline.py` (streamed, 1 MiB chunks) |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `tools/baseline.py` |
| SHA-1 | `cbdcbf29b1221bd27a47e0941ee339d2aacd7895` | `tools/baseline.py` (recorded for completeness, not for integrity claims) |
| Mode of canonical file | `0644` (writable) | `os.stat().st_mode` |
| mtime / ctime | `2026-12-08T18:51:35Z` | `os.stat()` — **ingest time of the analysis host, not the vendor build date** |
| First 16 bytes | `00000000 00 00 00 00 00 00 00 00 cd d5 0b e7 3e 39 a5 2a` | boundary sample in `reports/provenance.json` |
| Last 16 bytes | `00 00 00 00 00 00 00 00 21 42 43 56 53 ef 35 dd` at `0xCBC000` | boundary sample in `reports/provenance.json` |

Both digests match the values recorded in `PLAN.md` (SHA-256, MD5) and the file size matches the public listing's 12.73 MB, so the bytes in `bin/` are the sample the plan was written against. **No interpretation of the content is made here**; the `SPHE15` marker, the `0x00C3A000` field and the `!BCVS` trailer stay uninterpreted until PHASE 01 tests them.

### Evidence for "the file is unmodified since the baseline was recorded"

`make verify` re-derives all of the above on every run and fails loudly (exit code 1) on any drift, and (exit code 2) if the image is absent. The check list is the automated form of the phase exit criteria:

```text
[PASS] artifact size: measured 13352976 (0xCBC010), expected 13352976
[PASS] artifact sha256/md5/sha1
[PASS] evidence copy present / read-only / size / sha256
[PASS] reports/hashes.txt parses and matches artifact
[PASS] reports/provenance.json sha256 + size match artifact
[PASS] evidence/manifest.json matches artifact
[PASS] case directory layout
21/21 checks passed
```

---

## 2. Storage model and immutability policy

The plan asks for "the original under a read-only/evidence path and a separate working copy". This repository already tracks the supplied image at `bin/`, so the policy is split in two:

| Role | Location | Git | Mode | Rule |
|---|---|---|---|---|
| Canonical artifact | `bin/TroyHDPlatinum_v1_3_0.bin` | tracked | `0644` | never modified; the only path the tooling reads by default |
| Evidence copy | `evidence/TroyHDPlatinum_v1_3_0.bin` | ignored | `0444` (read-only) | created from the canonical file, digest-checked, never edited in place |
| Working copies | `work/` | ignored | free | disposable scratch for PHASE 01+ transforms |
| Expectations record | `evidence/artifact-expectations.json` | tracked | `0644` | the committed claim of what the artifact *is* |
| Evidence manifest | `evidence/manifest.json` | tracked | `0644` | generated inventory of the evidence copies |

**Why the evidence copy is not committed:** it would duplicate the same 13 MB blob in Git history and add nothing that the digest check does not already prove. The copy is *materialised* by `make init`, forced to `0444`, and verified byte-identical before any phase relies on it. If the copy ever diverges from the canonical file, `init` refuses to overwrite it (exit code 3) unless `--replace` is passed, and that replacement is written to the analysis log.

**No tool writes to the canonical image.** The only mutation performed by PHASE 00 against a firmware file is `chmod 0444` on the evidence copy.

`evidence/artifact-expectations.json` is the single source of truth for the expected identity. `init` and `verify` both read it, and both **stop** instead of proceeding when the image does not match:

```text
ERROR: the supplied image does not match the committed baseline record.
  - sha256 mismatch: measured …, expected …
Refusing to establish evidence for an unexpected artifact.
```

Re-baselining a genuinely new sample therefore requires an explicit, reviewable change to that record — it can never happen as a side effect of running a script.

---

## 3. Byte-boundary evidence snapshot

Recorded in `reports/provenance.json` under `artifact.boundary_samples` so that later phases can detect a silently different image even if a full-file digest is not to hand.

```text
first 64 bytes (offset 0x0)
00000000 00 00 00 00 00 00 00 00 cd d5 0b e7 3e 39 a5 2a  >............>9.*<
00000010 db 4c 66 db 29 ce 8a 30 0e 65 a6 2b 65 99 7b 4e  >.Lf.)..0.e.+e.{N<
00000020 77 5c 35 6e 9c e7 05 58 9a a5 d8 9e 95 fc 3d 03  >w\5n...X......=.<
00000030 53 d1 d3 5d bc d8 b8 6a 8f 60 d9 1a 04 41 78 87  >S..]...j.`...Ax.<

last 64 bytes (offset 0xCBBFD0 .. 0xCBC00F)
00cbbfd0 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff  >................<
00cbbfe0 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff  >................<
00cbbff0 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff  >................<
00cbc000 00 00 00 00 00 00 00 00 21 42 43 56 53 ef 35 dd  >........!BCVS.5.<
```

Observations only — the `0xFF` run before the final 16 bytes and the `!BCVS` tail are named in `PLAN.md` as unconfirmed and are **deferred to PHASE 01** ("identify how the final `!BCVS`-like bytes relate to the possible length field and any candidate checksums"). Nothing here asserts they are padding, a checksum, or a footer.

Header bytes also confirm the plan's warning: the file does **not** begin with an `ELF`, `uImage`, SquashFS or archive magic. The first 8 bytes are zero, which is why the tooling never trusts a filename extension or a magic-byte guess in later phases.

---

## 4. Reproducibility record

### Tooling

Full inventory: `reports/tooling.md` (human) and `reports/tooling.json` (machine). Summary of the host used for this baseline:

| Category | Version |
|---|---|
| Python | CPython 3.11.2 (`hashlib`, `zlib`, `bz2`, `lzma`, `struct` available) |
| OS / kernel | Linux 6.1.158+, x86_64, 2 vCPU, ~4 GB RAM |
| Git | 2.39.5 |
| coreutils | 9.1 (`od`, `sha256sum`, `md5sum`) |
| binutils | 2.40 (`strings`, `objdump`, `readelf`) |
| Others | OpenSSL 3.0.20, gcc 12.2.0, GNU Make 4.3, jq 1.6, xz 5.4.1, bzip2 1.0.8, unzip 6.00 |
| **Missing** | `file`, `binwalk`, `rizin`, `radare2`, `ghidra`, `7z`, `zstd`, `lz4` |

The missing tools matter, so they are recorded rather than assumed:

- no `file` / `binwalk` → signature scanning and carving in PHASE 01/03 are implemented in `tools/` with the Python standard library (feasible: `zlib`, `bz2`, `lzma`, `struct` are present);
- no `rizin` / `radare2` / `ghidra` → PHASE 05 and PHASE 07 cannot use a stock disassembler until one is installed or a minimal disassembler is written. This is a **tooling gap to resolve before PHASE 05**, not something to paper over with unverified output.

### Commands

```sh
make init          # python3 tools/baseline.py init
make tooling       # python3 tools/baseline.py tooling --log
make verify        # python3 tools/baseline.py verify
make test          # python3 -m unittest discover -s tests -v
python3 tools/baseline.py status   # short human summary
```

All commands are pure standard-library Python 3.11 and require no network access.

`.github/workflows/phase00-baseline.yml` runs `make tooling`, `make init`, `make verify` and
`make test` on every push and pull request, so a changed or truncated image, or a
report that no longer traces to the artifact, fails CI rather than a later phase.

### Traceability of every generated file

`reports/analysis-log.jsonl` is the append-only evidence ledger (schema `thdpl/analysis-log/v1`). Each entry records timestamp, phase, action, exact command, tool version, host/commit, the input digest and the digest of every output it produced — so any generated file can be traced back to the input hash without trusting the filename. A test (`test_analysis_log_traces_every_output_to_the_input`) re-hashes each recorded output and fails if any drifted.

| Generated file | Produced by | Traceable via |
|---|---|---|
| `reports/hashes.txt` | `make init` | header line `generated by: …`; digest of the artifact |
| `reports/provenance.json` | `make init` | `command`, `artifact.digests.sha256`, `environment`, `repository.commit` |
| `evidence/manifest.json` | `make init` | `input_sha256`, `generated_by` |
| `reports/analysis-log.jsonl` | `make init`, `make tooling` | appends one entry per run (idempotent runs are de-duplicated) |
| `reports/tooling.md` / `.json` | `make tooling` | header `Input reference: … sha256=…` |
| `evidence/TroyHDPlatinum_v1_3_0.bin` | `make init` | `evidence/manifest.json` + `reports/hashes.txt` |
| `reports/baseline.md` (this file) | authored | states the canonical digest in the header |

`reports/hashes.txt` is grouped per algorithm; each block is directly accepted by the corresponding coreutils checker:

```sh
awk '/^# --- sha256 ---/{getline; print}' reports/hashes.txt | sha256sum -c -
```

### Notes on reproducibility and drift

- Re-running `make init` refreshes the `timestamp_utc`, `stat.mtime/ctime` and repository snapshot inside `reports/provenance.json`; the digests, sizes and boundary samples are stable by construction.
- `reports/provenance.json` deliberately contains **no machine-specific absolute paths** (enforced by a test): paths are repository-relative, so the report stays valid on any clone.

---

## 5. PHASE 00 exit criteria

| Criterion (PLAN.md) | Status | Evidence |
|---|---|---|
| Byte count and SHA-256 match the supplied artifact | **PASS** | `13,352,976` bytes / `0xCBC010`; `sha256 802879fc…b258` — table in §1, re-checked by `make verify` and `test_artifact_matches_committed_baseline` |
| Original stored under a read-only/evidence path, separate working copy | **PASS** | `evidence/TroyHDPlatinum_v1_3_0.bin` (`0444`, digest-verified) + `work/` scratch |
| SHA-256 and MD5 recalculated and compared to the plan's table | **PASS** | §1; values also stored in `evidence/artifact-expectations.json` |
| Exact size, mtime-as-supplied, external provenance recorded | **PASS** | `reports/provenance.json` (`artifact.stat`, `provenance_notes`) |
| Case directories created | **PASS** | `evidence/ reports/ segments/ decoded/ disassembly/ decompilation/ reconstruction/ resources/ analysis/ tests/ work/` (`make init`) |
| Tool versions and commands recorded for every operation | **PASS** | `reports/tooling.md`, `reports/tooling.json`, `reports/analysis-log.jsonl` |
| `reports/baseline.md` and `reports/hashes.txt` delivered | **PASS** | this file; `reports/hashes.txt` |
| Every generated file traceable to the input hash and a documented command | **PASS** | §4 table + `reports/analysis-log.jsonl`; enforced by tests |
| Tooling stops with a clear error when the image is missing | **PASS** | exit code 2, `ArtifactError`, no fallback path; `test_cli_verify_fails_loudly_for_missing_image` |
| No writes to the supplied image | **PASS** | canonical file remains `0644`, digest unchanged; only the evidence copy is re-moded |

Test suite: **32 tests, all passing** (`make test`).

---

## 6. Provenance and authenticity caveats

Recorded now so no later phase quietly upgrades a hypothesis into a fact:

1. **Download provenance is secondary.** The image was supplied in the repository, not fetched by this workspace. The public listing (v1.3.0, 12.73 MB, 2025-03-26) corroborates the family, version and size — it does not prove byte-for-byte identity with the vendor download.
2. **Authenticity is unverified.** No vendor signature, key or signing chain has been examined yet. A matching hash proves *this repository's* artifact is stable, not that it is an unmodified official release. See PHASE 04 (checksums/signatures) and PHASE 09 (controlled validation).
3. **Timestamps are meaningless as build dates.** `mtime`/`ctime` are the workspace ingest time; the only date evidence is the external listing.
4. **Nothing is interpreted yet.** The `SPHE15` marker at `0xCBA000`, the `0x00C3A000` field at `0xCBA00C`, the TFTP/Sunmedia strings and the `!BCVS` trailer are untouched observations from `PLAN.md`. PHASE 01 must test them before the region map treats them as structure.
5. **This is not a flashable artifact and this phase does not make it one.** No image produced by these tools may be written to hardware; see the plan's operating rules 2 and 9.

---

## 7. Handoff to PHASE 01

The baseline is fixed, so PHASE 01 can build the region map on it:

- input for every scanner: `bin/TroyHDPlatinum_v1_3_0.bin` (digest-checked), never a copy of unknown origin;
- read-only evidence copy available at `evidence/TroyHDPlatinum_v1_3_0.bin`, mode `0444`, for tooling that must not be able to modify its input;
- machine-readable expectations in `evidence/artifact-expectations.json` — any later report should cite the `sha256` it was produced from;
- helpers already in place to reuse: `thdpl.artifact.sample_bytes`, `thdpl.artifact.hexdump`, `thdpl.artifact.digests`, `thdpl.provenance.log_entry`/`append_log`;
- PHASE 01 must produce `tools/scan_image`, `reports/region-map.{csv,json}` and `reports/container-format.md`, and must test (not assume) that `0xC3A000` describes a region starting at `0x80000`.
