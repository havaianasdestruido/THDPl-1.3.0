# PHASE 03 — Candidate payload carving and fingerprinting

**Status: substantially investigated; payload interpretation unresolved.** Reproduce with `make phase03`.

The scanner `tools/carve_segments` runs local, read-only analysis against the baselined image. Its JSON is the detailed evidence ledger (`signature-scan.json`); CSV gives signature and constant-run locations. It records ASCII/UTF-16LE strings, 4 KiB Shannon-entropy windows, and long zero/FF runs. The signature set covers common executable, archive, filesystem, image, and compression formats plus Sunplus markers. Gzip, zlib, raw-deflate, and bzip2 are attempted only at matching format signatures; decoder success is not treated as proof of a firmware section without structural validation.

## Findings and limits

The sweep found the `SPHE15` anchor at the platform header and 211 byte-pair `MZ` occurrences. The latter are unvalidated incidental byte patterns, not evidence of PE files; no PE header/section validation is implemented, so they are not executable findings. No standard archive/filesystem/image/compression signatures besides those anchors were identified. No gzip, zlib, raw-deflate, or bzip2 stream validated. No section is carved speculatively. The manifest is intentionally header-only until a section boundary and integrity/structure test justify extraction. The phase-01 region map remains the authoritative complete byte coverage. Payload regions remain unresolved; the PHASE 02 evidence of repeated 16-byte blocks and the negative standard-compressor probes remain leads, not proof of encryption. Entropy is reported numerically, not interpreted as encryption. Signature absence cannot exclude proprietary formats, transformed signatures, or formats without recognizable headers.

The report generator captures the exact sample SHA-256 and every hit/probe so results can be independently reproduced. No third-party firmware layout is assumed. LZMA-alone/custom compression, XOR/word transforms, and vendor-specific decoders are not claimed resolved; these require PHASE 04 investigation and a validation oracle. Candidate payload boundaries and meaningful plaintext remain unresolved.

## Carving manifest

`segments/manifest.csv` records source offset/length, transform, output size/hash, and validation method. It currently has no data rows: no candidate passed the boundary plus structural/integrity acceptance criteria, so emitting purported raw segments would imply unjustified boundaries.
