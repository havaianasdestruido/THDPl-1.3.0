# PHASE 00 — Traceability manifest

Generated: `2026-12-08T18:53:54+00:00`

## Root of trust

| Field | Value |
|---|---|
| Artifact | `TroyHDPlatinum_v1_3_0.bin` |
| Analysed path | `evidence/TroyHDPlatinum_v1_3_0.bin` |
| Size | 13352976 (`0xCBC010`) |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` |
| Baseline match | yes |

Every file below is generated from, or documents, the artifact with this exact SHA-256. If the artifact hash changes, this manifest is void.

## Ledger

* Ledger: `reports/analysis-log.jsonl`
* Entries: 2
* Integrity: OK
* Input hashes re-checked: 2

## Generated and tracked files

| Path | Size | SHA-256 |
|---|---|---|
| `reports/analysis-log.jsonl` | 2217 | `0caac147d22e5ec22d8d3408d01e5e538d4f80686e6c14a1eb56c9035582da5b` |
| `reports/baseline.json` | 1105 | `48a36b698c978005d900ba684622f4d1c4c33349944a0d7e6d74768706e9f9d1` |
| `reports/baseline.md` | 4219 | `22232e7848ba0b38af6d77264fe2935c277219fb21e5c791cc46571ad0871cdb` |
| `reports/hashes.txt` | 333 | `0191dc4cdee5f0e902d4b32fb72536690549a0d03458c348eed3e939af04335a` |
| `reports/phase00-checklist.md` | 3716 | `0f03949c424cbe40b2f2c4110fe72b4307a37558a7b702eff291e34fb36c5c05` |
| `tools/init_case.py` | 3125 | `912f2321775c6f33874a05e97e4db0493fb23dcff572a081f43ea7b0f86adfac` |
| `tools/make_manifest.py` | 11521 | `f9a041282cfe7b5d232c446122c5f155f94f27cde748dc27c8af816c3863475a` |
| `tools/seal_evidence.py` | 9967 | `48bd56dab1b0b36761763690ebb8fd6b0d09886aff5974b93e200bc07dde25c7` |
| `tools/thdpl/__init__.py` | 847 | `ce931fc3e33cfe320ca6dbf0147660848598bf32fd84bf91f30266f823c03533` |
| `tools/thdpl/clock.py` | 1028 | `40e8e56bab6e955f70208252948635f2c208b976cf4a4abf10b728ffdaadbbf8` |
| `tools/thdpl/evidence.py` | 6181 | `cd1671c65492b55f4bb69fb6a2281c4479872b8566b5721210c86ed37093e51f` |
| `tools/thdpl/ledger.py` | 7095 | `7d431184aa9f3145ac136a63da4684e87071437502eb0243ffe588e4f07f6400` |
| `tools/verify_evidence.py` | 4905 | `8a00e45fffac903ba262f03923cfec5c45fe829c2379c9fa5783dc43f03e7ecd` |
| `tools/verify_image.py` | 11308 | `1db8f4c2311f36ad3eaf09a8f732d00bbefd5085d0c1508c2f5e5ed308613103` |
| `tests/__init__.py` | 60 | `23c913fdea15d82de6456034cb59271c40368ef91b48d05abae0cc0188083769` |
| `tests/helpers.py` | 1310 | `feca5c1be302443996b034c369bdc4eba1a9d20e11657a8c136a0bcdd375726d` |
| `tests/test_phase00.py` | 16960 | `3e1b63fa1fcac08639f89628e21f5e9b07b373cf444ac6d90b530cb325bdca2e` |
| `evidence/PROVENANCE.md` | 1223 | `1b82acd84b8d1f9b584afbf7f84705abb4956b46c4c718ac5a8e73e08e4c2db6` |
| `evidence/SHA256SUMS` | 152 | `6c20ce22cc1473faa436f58d3a092edb12789bf70c7773693a4a9a750b482133` |

Total: 19 file(s).

## Tool versions

| Tool | Version |
|---|---|
| python | 3.11.2 |
| implementation | CPython |
| platform | Linux-6.1.158+-x86_64-with-glibc2.36 |
| machine | x86_64 |
| sha256sum | sha256sum (GNU coreutils) 9.1 |
| md5sum | md5sum (GNU coreutils) 9.1 |
| strings | GNU strings (GNU Binutils for Debian) 2.40 |
| git | git version 2.39.5 |
| gcc | gcc (Debian 12.2.0-14+deb12u1) 12.2.0 |

## Reproduce

```sh
python3 tools/init_case.py
python3 tools/seal_evidence.py
python3 tools/verify_image.py
python3 tools/make_manifest.py
python3 tools/verify_evidence.py --strict-outputs
python3 -m unittest -v tests.test_phase00
```

## Regeneration notes

* `reports/baseline.md`, `reports/hashes.txt` and `reports/baseline.json` embed a generation timestamp, so regenerate them from a clean tree before comparing hashes. Set `THDPL_TIMESTAMP` (ISO-8601) to pin the timestamp for byte-identical output.
* `evidence/TroyHDPlatinum_v1_3_0.bin` is always created from `bin/` by `tools/seal_evidence.py` and is never committed; only its hashes are tracked.
