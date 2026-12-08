# Evidence provenance

| Field | Value |
|---|---|
| Artifact | `TroyHDPlatinum_v1_3_0.bin` |
| Size | 13352976 bytes (`0x00CBC010`, 12.734 MiB) |
| SHA-256 | `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258` |
| MD5 | `7f07fdeb2a83dbd7aeef00f8c96f6b6e` |
| Product / version | Troy HD Platinum v1.3.0 (Duosat) |
| Supplied location | `bin/TroyHDPlatinum_v1_3_0.bin` (repository drop point) |
| Repository provenance | added in commit `605e024e3f38e0995cdcfea2c5c993c88420f141` ("Add files via upload") on branch `main` |
| Vendor context | public update listing for Troy HD Platinum v1.3.0, 12.73 MB, dated 2025-03-26 (see PLAN.md references) |
| Working copy | `evidence/TroyHDPlatinum_v1_3_0.bin` (created locally, mode 0444, not tracked by Git) |

The vendor artifact is treated as read-only evidence. It is never patched, flashed, or rewritten by any tool in this repository. All analysis operates on this copy or on derived files under `segments/`, `decoded/` and `resources/`.

## Reproduce

```sh
# re-create the immutable evidence copy from the repository drop point
python3 tools/seal_evidence.py

# verify the sealed copy against the recorded baseline
python3 tools/seal_evidence.py --check
```
