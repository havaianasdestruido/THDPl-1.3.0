# Evidence — THDPl-1.3.0

The immutable evidence original is the git-tracked file:

```
bin/TroyHDPlatinum_v1_3_0.bin
```

- **Never overwrite, patch, or flash it.** All analysis runs on copies.
- Expected identity (see `PLAN.md`): 13,352,976 bytes,
  SHA-256 `802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`,
  MD5 `7f07fdeb2a83dbd7aeef00f8c96f6b6e`.
- Verify with `python3 tools/phase00_baseline.py --check-only`.
- Create a local working copy (git-ignored, never commit) with
  `python3 tools/phase00_baseline.py --make-working-copy`.

Files in this directory (PHASE 00):

- `provenance.json` — machine-readable provenance and verification record.
- `tool-versions.txt` — tool versions used for the baseline.
- `analysis-log.md` — reproducible analysis log (input hash + command).

See `reports/baseline.md` for the full PHASE 00 baseline.

For this baseline, the supplied file was made locally read-only with
`chmod a-w bin/TroyHDPlatinum_v1_3_0.bin` before running
`python3 tools/phase00_baseline.py --make-working-copy`. Git does not
preserve write permissions on checkout, and a mode bit is not immutable
storage: reapply it locally and protect backups. The baseline command refuses
to overwrite an existing working copy; use `python3 tools/phase00_baseline.py`
to regenerate reports without replacing it.
