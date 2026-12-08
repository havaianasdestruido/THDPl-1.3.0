# THDPl-1.3.0 — PHASE 00 baseline

**Phase:** PHASE 00 — Preserve the evidence and establish a baseline (see `PLAN.md`).

**Generated (UTC):** 2026-12-08T18:53:38Z

**Input SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

**Generator:** `tools/phase00_baseline.py` v1.0.0

**Reproduce:** `python3 tools/phase00_baseline.py --make-working-copy`

> Every generated file in this phase traces to the input SHA-256 above and
> to the documented command. The evidence image is treated as read-only;
> analysis must run on copies (see §7).

## 1. Input identification

| Field | Value |
|---|---|
| Repository-relative path | `bin/TroyHDPlatinum_v1_3_0.bin` |
| Absolute path (this run) | `/home/user/THDPl-1.3.0/bin/TroyHDPlatinum_v1_3_0.bin` |
| Size (bytes) | 13352976 |
| Size (MiB) | 12.734 |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` |
| Modification time (environment-supplied, UTC) | 2026-12-08T18:51:23.374352Z (epoch 1796755883.3743525) |
| File mode (octal) | 0o444 |

The modification time above is supplied by the environment and may reflect
checkout/upload time; it is **not** evidence of a vendor release date. The vendor release
context in `PLAN.md` (public listing: v1.3.0, ~12.73 MB, 2025-03-26) is a
lead, not proof of this file's internal format.

`bin/readme.txt` contents: `.bin file`

## 2. Verification against configured expected values

| Check | Configured expected value | Observed | Result |
|---|---|---|---|
| Size (bytes) | 13352976 | 13352976 | PASS |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | PASS |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | PASS |
| **Overall** | — | — | **PASS** |

Compare configured values to `PLAN.md` when using custom expectations.

## 3. Provenance

- HEAD commit: `605e024e3f38e0995cdcfea2c5c993c88420f141`
- HEAD message: Add files via upload
- HEAD author: PatoFlamejanteTV
- HEAD date (author, ISO 8601): 2026-12-08T15:39:03-03:00
- Evidence file tracked by git: True

- Direct download URL for this exact file: **unknown**. `PLAN.md` lists
  public update pages as leads; they are not proof that the attached bytes
  are the public release. See `evidence/provenance.json` for the
  machine-readable record.
- External context leads from `PLAN.md` (leads only, not proof):

- [Duosat Troy HD Platinum update listing](https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum) — Lists v1.3.0, ~12.73 MB, dated 2025-03-26. Lead only.
- [Earlier Troy HD Platinum v1.1.9 firmware listing](https://eletronicabr.com/en/files/file/44838-firmware-duosat-troy-hd-platinum-v119-receiver/) — Different release (v1.1.9). Product-family context only.
- [Historical discussion with same TFTP/Sunmedia marker](https://www.multimediaforum.de/threads/462877-betriebssystem-fuer-den-ml-bp-fta-und-weitere-erkenntnisse) — Older Sunplus/SPHE-based receivers. Lead only.
- [Sunplus file-format reverse-engineering notes](https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html) — Another product family. Background only.

## 4. Case directory layout

| Directory | Purpose | PHASE 00 status |
|---|---|---|
| `bin/` | Immutable evidence original (`TroyHDPlatinum_v1_3_0.bin`) | Present; read-only policy |
| `evidence/` | Provenance, tool versions, analysis log | This phase |
| `reports/` | `baseline.md`, `hashes.txt` | This phase |
| `tools/` | `phase00_baseline.py` (this tool) | This phase |
| `tests/` | `test_phase00.py` | This phase |
| `working/` | Local working copies (git-ignored, never commit) | Created on demand |
| `segments/raw/` | Carved raw segments (PHASE 03) | Reserved, empty |
| `decoded/` | Validated decoded outputs (PHASE 04) | Reserved, empty |
| `disassembly/` | Instruction listings (PHASE 05) | Reserved, empty |
| `decompilation/auto/`, `decompilation/reviewed/` | Pseudocode (PHASE 07) | Reserved, empty |
| `reconstruction/src/`, `reconstruction/include/`, `reconstruction/resources/` | Source-level reconstruction (PHASE 10) | Reserved, empty |
| `analysis/`, `resources/` | Disassembler project / extracted resources | Reserved, empty |

## 5. Tool versions

| Tool | Version |
|---|---|
| python | 3.11.2 (main, Apr  8 2026, 01:58:00) [GCC 12.2.0] (/usr/bin/python3) |
| platform | Linux-6.1.158+-x86_64-with-glibc2.36 |
| git | git version 2.39.5 |
| sha256sum | sha256sum (GNU coreutils) 9.1 |
| md5sum | md5sum (GNU coreutils) 9.1 |
| strings | GNU strings (GNU Binutils for Debian) 2.40 |
| file | file: not found in PATH |
| binwalk | binwalk: not found in PATH |

Full record: `evidence/tool-versions.txt`. Missing tools are recorded as
"not found" rather than assumed; PHASE 00 needs only Python + hashing.

## 6. Commands to reproduce

```sh
# Verify only (writes nothing):
python3 tools/phase00_baseline.py --check-only

# Regenerate reports/hashes.txt, reports/baseline.md, evidence/*:
python3 tools/phase00_baseline.py

# Create a local working copy (refuses to overwrite an existing copy):
python3 tools/phase00_baseline.py --make-working-copy

# Run PHASE 00 tests (stdlib unittest, no extra dependencies):
python3 -m unittest discover -s tests -v
```

## 7. Evidence policy

- Treat `bin/TroyHDPlatinum_v1_3_0.bin` as evidence: never overwrite, patch, or flash it.
  All analysis runs on copies. A read-only mode is a safeguard, not immutable
  storage; Git does not preserve write permissions on checkout. Reapply them
  locally (`chmod a-w bin/TroyHDPlatinum_v1_3_0.bin`) and protect backups.
- Working copy: `working/TroyHDPlatinum_v1_3_0.bin` (SHA-256 match: True, size: 13352976 bytes)
- Working copies and other generated artifacts under `working/`,
  `segments/raw/`, and `decoded/` are git-ignored; only manifests,
  reports, and hashes are committed.
- Never flash, patch, or write an experimental image to a receiver during
  static-analysis phases (see `PLAN.md` operating rules).

## 8. Exit criteria checklist

The checks below describe this run; compare configured expectations with PLAN.md.

- [x] Byte count and SHA-256 match the configured expectations (§2).
- [x] Evidence input identified (`bin/TroyHDPlatinum_v1_3_0.bin`) with read-only policy (§7).
- [x] `reports/baseline.md` (this file) and `reports/hashes.txt` written.
- [x] Reproducible analysis log: `evidence/analysis-log.md`.
- [x] Every generated file traces to the input SHA-256 and the command in
      the header of this file.

## 9. Limitations and unknowns (PHASE 00 scope)

- No architecture, container-format, or payload claims are made in this
  phase. `SPHE15` and the `0x00C3A000` field in `PLAN.md` remain
  hypotheses for PHASE 01–02.
- Direct download URL / vendor provenance for the exact bytes is unknown;
  public listings are leads only (§3).
- The environment-supplied mtime is not a vendor date (§1).

---
*Traceability: input SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` · script `tools/phase00_baseline.py` v1.0.0 · generated 2026-12-08T18:53:38Z (UTC).*
