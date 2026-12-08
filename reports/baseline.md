# Phase 00 baseline report

**Status:** PASS

**Generated (UTC):** 2026-12-08T18:56:30Z

**Input SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

## Scope

This report preserves and identifies the supplied firmware image. It does not classify the container, identify a CPU, decode payloads, or claim source recovery. Those questions belong to later phases.

## Artifact identity

| Property | Expected | Observed | Result |
|---|---|---|---|
| Size (bytes) | 13352976 | 13352976 | PASS |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | PASS |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | PASS |

The input was hashed before and after copying and was not modified.

## Filesystem and provenance

| Field | Value |
|---|---|
| Repository input | `bin/TroyHDPlatinum_v1_3_0.bin` |
| Source mode | `0644` |
| Source modification time (UTC, nanosecond precision) | `2026-12-08T18:51:27.589028919Z` |
| Source modification time (epoch nanoseconds) | 1796755887589028919 |
| Git commit at baseline creation | `605e024e3f38e0995cdcfea2c5c993c88420f141` |
| Git branch at baseline creation | `arena/dc87e8e1-thdpl-1-3-0` |
| Git blob for input | `1439f04611d3a45a6cda45607f3e0f2f78f0d615` |
| Git remote | `https://github.com/havaianasdestruido/THDPl-1.3.0.git` |
| External download URL | Not provided |
| Public listing context | https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum |

The public listing is recorded only as provenance context from `PLAN.md`; it is not evidence for the image's internal format.

## Evidence handling

| Path | Bytes | SHA-256 | MD5 | Mode | Modification time (UTC) |
|---|---:|---|---|---|---|
| `bin/TroyHDPlatinum_v1_3_0.bin` | 13352976 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `0644` | `2026-12-08T18:51:27.589028919Z` |
| `evidence/original/TroyHDPlatinum_v1_3_0.bin` | 13352976 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `0444` | `2026-12-08T18:51:27.589028919Z` |
| `evidence/working/TroyHDPlatinum_v1_3_0.bin` | 13352976 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` | `0644` | `2026-12-08T18:51:27.589028919Z` |

- `evidence/original/` is the read-only evidence copy (mode `0444`).
- `evidence/working/` is a separate writable copy (mode `0644`) for later transformations.
- Existing evidence is verified and never overwritten when its hash differs.
- The binary copies are generated locally and ignored by Git; the canonical input remains `bin/TroyHDPlatinum_v1_3_0.bin`.

## Reproduction

From the repository root:

```sh
python3 tools/establish_baseline.py
python3 tools/establish_baseline.py --verify
python3 -m unittest discover -s tests -v
```

The baseline script uses only the Python standard library. Hash-only equivalents for the input are:

```sh
sha256sum bin/TroyHDPlatinum_v1_3_0.bin
md5sum bin/TroyHDPlatinum_v1_3_0.bin
```

## Tool inventory

| Tool | Available | Path | Version / status |
|---|---:|---|---|
| `python3` | yes | `/usr/bin/python3` | Python 3.11.2 |
| `git` | yes | `/usr/bin/git` | git version 2.39.5 |
| `file` | no | `—` | not installed or not on PATH |
| `strings` | yes | `/usr/bin/strings` | GNU strings (GNU Binutils for Debian) 2.40 |
| `sha256sum` | yes | `/usr/bin/sha256sum` | sha256sum (GNU coreutils) 9.1 |
| `md5sum` | yes | `/usr/bin/md5sum` | md5sum (GNU coreutils) 9.1 |
| `binwalk` | no | `—` | not installed or not on PATH |
| `rizin` | no | `—` | not installed or not on PATH |
| `rz-bin` | no | `—` | not installed or not on PATH |
| `analyzeHeadless` | no | `—` | not installed or not on PATH |

Tools marked unavailable were not used. No `file`, `strings`, signature-scanner, binwalk, Rizin, or Ghidra analysis was performed during Phase 00; their versions/paths are inventoried for later reproducible phases.

## Operation log

| Operation | Implementation | Result |
|---|---|---|
| Hash and stat input | `tools/establish_baseline.py` (`identify_file`) | PASS |
| Verify expected size/SHA-256/MD5 | `tools/establish_baseline.py` (`establish_baseline`) | PASS |
| Create/validate read-only evidence copy | `prepare_copy(..., immutable=True)` | PASS |
| Create separate working copy | `prepare_copy(..., immutable=False)` | PASS |
| Re-hash input after copying | `tools/establish_baseline.py` (`identify_file`) | PASS |
| Write reports and hashes | `tools/establish_baseline.py` (`_write_text`) | PASS |

The machine-readable record is `reports/baseline.json`; the command-oriented record is `reports/analysis-log.md`.

## Limitations

- The exact external download URL was not supplied.
- The source modification time is the timestamp exposed by this environment, not a verified vendor release timestamp.
- MD5 is recorded for compatibility with the plan, not as a security guarantee.
- Phase 00 makes no claim about firmware contents beyond the confirmed identity and preservation of the supplied bytes.
