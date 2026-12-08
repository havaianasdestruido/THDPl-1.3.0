#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# PHASE 00 — Preserve the evidence and establish a baseline
#
# Reproducible setup/verification script. It:
#   1. Verifies the input image at bin/TroyHDPlatinum_v1_3_0.bin against the
#      expected size and hashes recorded in PLAN.md ("Current findings").
#      If the file is missing or does not match, it stops with a clear error
#      and never substitutes another file.
#   2. Creates the immutable evidence copy evidence/TroyHDPlatinum_v1_3_0.bin
#      (mode 0444). An existing evidence copy is verified, never overwritten.
#   3. Creates the separate mutable working copy work/TroyHDPlatinum_v1_3_0.bin
#      if it does not exist. An existing working copy is left untouched
#      (later phases transform it) and only reported on.
#   4. Regenerates reports/hashes.txt deterministically from the current
#      state of all three copies.
#
# Usage:  tools/setup_evidence.sh
# Exit:   0 = all checks passed; non-zero = a check failed (details on stderr)
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

INPUT_REL="bin/TroyHDPlatinum_v1_3_0.bin"
EVIDENCE_REL="evidence/TroyHDPlatinum_v1_3_0.bin"
WORK_REL="work/TroyHDPlatinum_v1_3_0.bin"
HASHES_REL="reports/hashes.txt"

# Expected baseline values — must match PLAN.md "Current findings from the attached file".
EXPECTED_SIZE="13352976"
EXPECTED_SHA256="802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_MD5="7f07fdeb2a83dbd7aeef00f8c96f6b6e"

INPUT="$REPO_ROOT/$INPUT_REL"
EVIDENCE="$REPO_ROOT/$EVIDENCE_REL"
WORK="$REPO_ROOT/$WORK_REL"
HASHES="$REPO_ROOT/$HASHES_REL"

err() { echo "ERROR: $*" >&2; exit 1; }

measure() { # measure <file> -> "size sha256 md5"
    local f="$1" size sha md
    size="$(stat -c %s "$f")"
    sha="$(sha256sum "$f" | cut -d' ' -f1)"
    md="$(md5sum "$f" | cut -d' ' -f1)"
    printf '%s %s %s\n' "$size" "$sha" "$md"
}

# --- 1. Verify the input image -------------------------------------------
[ -f "$INPUT" ] || err "input image not found at '$INPUT_REL'. The tooling must not substitute another file; restore it from the repository."

read -r in_size in_sha in_md <<<"$(measure "$INPUT")"
[ "$in_size" = "$EXPECTED_SIZE" ]   || err "input size mismatch: expected $EXPECTED_SIZE bytes, got $in_size bytes"
[ "$in_sha"  = "$EXPECTED_SHA256" ] || err "input SHA-256 mismatch: expected $EXPECTED_SHA256, got $in_sha"
[ "$in_md"   = "$EXPECTED_MD5" ]    || err "input MD5 mismatch: expected $EXPECTED_MD5, got $in_md"
echo "OK  input verified: $INPUT_REL (size=$in_size sha256=$in_sha)"

# --- 2. Evidence copy (immutable; verify, never overwrite) ----------------
mkdir -p "$(dirname "$EVIDENCE")"
if [ -e "$EVIDENCE" ]; then
    read -r ev_size ev_sha ev_md <<<"$(measure "$EVIDENCE")"
    if [ "$ev_sha" != "$EXPECTED_SHA256" ]; then
        err "evidence copy '$EVIDENCE_REL' exists but has SHA-256 $ev_sha (expected $EXPECTED_SHA256). Refusing to overwrite immutable evidence; investigate before continuing."
    fi
    echo "OK  evidence copy present and verified: $EVIDENCE_REL"
else
    cp -- "$INPUT" "$EVIDENCE"
    echo "OK  evidence copy created from input: $EVIDENCE_REL"
fi
chmod 0444 "$EVIDENCE"
read -r ev_size ev_sha ev_md <<<"$(measure "$EVIDENCE")"

# --- 3. Working copy (mutable; create only if missing) --------------------
mkdir -p "$(dirname "$WORK")"
if [ -e "$WORK" ]; then
    read -r wk_size wk_sha wk_md <<<"$(measure "$WORK")"
    echo "OK  working copy already exists (left untouched): $WORK_REL (size=$wk_size sha256=$wk_sha)"
else
    cp -- "$INPUT" "$WORK"
    read -r wk_size wk_sha wk_md <<<"$(measure "$WORK")"
    echo "OK  working copy created from input: $WORK_REL"
fi

# --- 4. Regenerate reports/hashes.txt (deterministic) ---------------------
mkdir -p "$(dirname "$HASHES")"
cat > "$HASHES" <<EOF
# PHASE 00 baseline hashes — Troy HD Platinum v1.3.0 firmware image
# Regenerate with: tools/setup_evidence.sh
# Expected values are fixed in PLAN.md ("Current findings from the attached file")
# and mirrored in tools/setup_evidence.sh.
# Algorithms: SHA-256 and MD5 via GNU coreutils 9.1 (sha256sum / md5sum).

expected_size=$EXPECTED_SIZE
expected_sha256=$EXPECTED_SHA256
expected_md5=$EXPECTED_MD5

input_path=$INPUT_REL
input_size=$in_size
input_sha256=$in_sha
input_md5=$in_md

evidence_path=$EVIDENCE_REL
evidence_size=$ev_size
evidence_sha256=$ev_sha
evidence_md5=$ev_md
evidence_mode=0444

# The working copy is mutable: later phases transform it. Its hash below is
# the state at the time this file was generated.
work_path=$WORK_REL
work_size=$wk_size
work_sha256=$wk_sha
work_md5=$wk_md
EOF
echo "OK  wrote $HASHES_REL"

echo "PHASE 00 baseline OK: input, evidence, and expected values all agree."
