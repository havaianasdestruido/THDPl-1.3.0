# Phase 00 reproducible analysis log

**Generated (UTC):** 2026-12-08T18:56:30Z

**Input:** `bin/TroyHDPlatinum_v1_3_0.bin`

**Input SHA-256:** `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

**Input size:** 13352976 bytes

## Command

Run from the repository root:

```sh
python3 tools/establish_baseline.py
```

This single command performed the operations below using `tools/establish_baseline.py` (SHA-256 `7133dfabbd87e93fd67603d97aa22058765553bb17edce65c697053cde25bc3a`).

## Operations

1. Stat and hash the input with Python `hashlib` (`SHA-256`, then `MD5`).
2. Compare size, SHA-256, and MD5 with the Phase 00 expected values; stop on mismatch.
3. Create `evidence/original/TroyHDPlatinum_v1_3_0.bin` as an atomic byte-for-byte copy and set mode `0444`.
4. Create `evidence/working/TroyHDPlatinum_v1_3_0.bin` as a separate atomic byte-for-byte copy and set mode `0644`.
5. Hash both copies and re-hash the input to prove preservation.
6. Record filesystem metadata, Git metadata, Python/platform details, and optional tool versions.
7. Write `reports/hashes.txt`, `reports/baseline.md`, `reports/analysis-log.md`, and `reports/baseline.json`.

Equivalent external hash commands:

```sh
sha256sum bin/TroyHDPlatinum_v1_3_0.bin
md5sum bin/TroyHDPlatinum_v1_3_0.bin
```

Independent metadata and Git cross-check commands:

```sh
stat --printf='path=%n\nsize=%s\nmode=%a\nmtime=%y\n' bin/TroyHDPlatinum_v1_3_0.bin
git ls-files -s -- bin/TroyHDPlatinum_v1_3_0.bin
```

Exact version-query commands and exit statuses are recorded in `reports/baseline.json`.

## Verification

```sh
python3 tools/establish_baseline.py --verify
python3 -m unittest discover -s tests -v
```

`--verify` is non-mutating: it checks the baseline script hash, source, evidence copy, working copy, report hashes, expected values, and evidence read-only mode against `reports/baseline.json`.

## Environment

- Python: `3.11.2`
- Platform: `Linux-6.1.158+-x86_64-with-glibc2.36`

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

## Result

PASS — source size 13352976, SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`, MD5 `7f07fdeb2a83dbd7aeef00f8c96f6b6e`. Evidence and working copies have the same SHA-256. No analysis beyond evidence preservation was performed.
