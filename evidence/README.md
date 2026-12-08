# evidence/ — reference copies of the artifact

This directory holds the **read-only reference copy** of the firmware image and the
committed record of what that image is supposed to be.

| File | Tracked | Purpose |
|---|---|---|
| `artifact-expectations.json` | yes | the committed claim of the expected identity (size + SHA-256 + MD5 + SHA-1) and its provenance notes |
| `manifest.json` | yes | generated inventory of the copies in this directory, with digests and modes |
| `TroyHDPlatinum_v1_3_0.bin` | **no** (`git`-ignored) | the read-only copy itself, mode `0444` |

## Why the `.bin` copy is not committed

The supplied image is already tracked once, at `bin/TroyHDPlatinum_v1_3_0.bin`.
Committing a second 13 MB copy would double the repository size while adding no
guarantee that the digest check does not already provide.

Instead the copy is *materialised* when needed and verified before use:

```sh
make init      # creates evidence/TroyHDPlatinum_v1_3_0.bin with mode 0444
make verify    # proves the copy is byte-identical to bin/ and still read-only
```

Properties the tooling guarantees:

- the copy is created by streaming from `bin/TroyHDPlatinum_v1_3_0.bin` and is
  re-hashed after copying; `init` aborts if the digest differs;
- the copy is set to `0444`, and `verify` fails if any write bit is set;
- an existing copy with **different** content is never overwritten implicitly —
  `init` exits with code 3 and requires `--replace`, which is recorded in
  `reports/analysis-log.jsonl`;
- nothing in the toolchain writes to `bin/TroyHDPlatinum_v1_3_0.bin`.

## Verifying by hand

```sh
sha256sum -c <(awk '/^# --- sha256 ---/{getline; print}' reports/hashes.txt)
# or
python3 tools/baseline.py verify
```

Expected SHA-256:
`802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258`

If this directory is ever shown to contain a copy that does not match that digest,
treat it as contaminated: delete it and re-run `make init` — do not "repair" it.
