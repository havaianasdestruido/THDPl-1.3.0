# decoded/ — PHASE 04 structural outputs

This directory holds what PHASE 04 could recover **without the encryption key**.

* `transform-results.json` — the full machine-readable result.
* `ecb-blockmap-*.json` — for every ECB region, the map of repeated 16-byte plaintext blocks (revealed by ciphertext-block repetition) plus the shared PATTERN_A anchor and its offsets. This is a *structural* decode: it shows which plaintext blocks are identical, but not their values.
* `digest-hunt.csv` — every (stored-digest, candidate-algorithm, range) comparison.

**No payload was byte-decrypted to plaintext.** Full inversion requires the secret key (or a matching sample such as v1.2.9 for a differential / known-plaintext attack). Those blockers are listed in `reports/transform-pipeline.md` §5.
