# THDPl-1.3.0

Troy HD Platinum v1.3.0 firmware reverse-engineering workspace.

The canonical input is `bin/TroyHDPlatinum_v1_3_0.bin`. The full multi-phase research plan is in [`PLAN.md`](PLAN.md).

## Phase 00 — evidence baseline

Phase 00 preserves the supplied image and records a reproducible integrity baseline. It requires Python 3.10+ and uses only the standard library.

From the repository root:

```sh
python3 tools/establish_baseline.py
python3 tools/establish_baseline.py --verify
python3 -m unittest discover -s tests -v
```

The baseline command:

- verifies the expected size, SHA-256, and MD5 without modifying the input;
- creates a read-only evidence copy at `evidence/original/TroyHDPlatinum_v1_3_0.bin`;
- creates a separate writable working copy at `evidence/working/TroyHDPlatinum_v1_3_0.bin`;
- records source metadata, provenance, Git identifiers, tool versions, and commands;
- creates the case directories used by later phases.

Generated binary copies are intentionally ignored by Git so the 13 MB image is not duplicated in the repository. Recreate them with the command above.

### Phase 00 deliverables

- [`reports/baseline.md`](reports/baseline.md) — human-readable baseline and provenance report
- [`reports/hashes.txt`](reports/hashes.txt) — source, evidence, and working-copy hashes
- [`reports/analysis-log.md`](reports/analysis-log.md) — reproducible operation log
- [`reports/baseline.json`](reports/baseline.json) — machine-readable baseline and verification record
- [`evidence/README.md`](evidence/README.md) — evidence handling policy

No firmware-format, architecture, decryption, or decompilation conclusions are claimed in Phase 00.
