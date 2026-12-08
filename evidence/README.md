# Evidence handling

The canonical Phase 00 input is `bin/TroyHDPlatinum_v1_3_0.bin`. It must always be treated as read-only.

Run from the repository root to create the local evidence set:

```sh
python3 tools/establish_baseline.py
```

This creates:

- `original/TroyHDPlatinum_v1_3_0.bin` — byte-identical evidence copy, mode `0444`;
- `working/TroyHDPlatinum_v1_3_0.bin` — separate disposable copy, mode `0644`.

Expected identity:

- size: `13352976` bytes;
- SHA-256: `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`;
- MD5: `7f07fdeb2a83dbd7aeef00f8c96f6b6e`.

The binary copies are generated artifacts and are ignored by Git to avoid duplicating the canonical 13 MB input. The baseline script refuses to overwrite an existing evidence copy whose hash differs. Perform later transformations only on the working copy or on outputs derived from it.

Verify the preserved evidence and reports with:

```sh
python3 tools/establish_baseline.py --verify
```
