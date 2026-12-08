# THDPl-1.3.0
Troy HD Platinum v1.3.0

## PHASE 00: evidence baseline

The supplied firmware is kept at `bin/TroyHDPlatinum_v1_3_0.bin`. Treat it as
read-only and perform analysis on a separate copy. Git does not preserve the
read-only permission bit, so protect the original locally and maintain backups:

```sh
chmod a-w bin/TroyHDPlatinum_v1_3_0.bin
python3 tools/phase00_baseline.py --make-working-copy
python3 -m unittest discover -s tests -v
```

The copy is created under `working/` and ignored by Git. The command refuses
to overwrite an existing copy; use `python3 tools/phase00_baseline.py` to
regenerate the reports without replacing it, or add `--check-only` to verify
without writing files. Python 3 is the only dependency. See
[reports/baseline.md](reports/baseline.md) and
[evidence/README.md](evidence/README.md) for results and limitations.
