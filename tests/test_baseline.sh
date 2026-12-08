#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# PHASE 00 baseline test: the input image and the evidence copy must both
# match the expected size and hashes recorded in PLAN.md.
#
# Usage:  tests/test_baseline.sh          (exit 0 = PASS, non-zero = FAIL)
# Note:   run tools/setup_evidence.sh first if evidence/ does not exist yet.
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

EXPECTED_SIZE="13352976"
EXPECTED_SHA256="802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_MD5="7f07fdeb2a83dbd7aeef00f8c96f6b6e"

failures=0

check() { # check <label> <file>
    local label="$1" f="$2"
    if [ ! -f "$f" ]; then
        echo "FAIL  $label: missing file ${f#"$REPO_ROOT"/} (run tools/setup_evidence.sh first)"
        failures=$((failures + 1))
        return
    fi
    local size sha md
    size="$(stat -c %s "$f")"
    sha="$(sha256sum "$f" | cut -d' ' -f1)"
    md="$(md5sum "$f" | cut -d' ' -f1)"
    if [ "$size" = "$EXPECTED_SIZE" ] && [ "$sha" = "$EXPECTED_SHA256" ] && [ "$md" = "$EXPECTED_MD5" ]; then
        echo "PASS  $label: size=$size sha256=$sha md5=$md"
    else
        echo "FAIL  $label: size=$size sha256=$sha md5=$md (expected size=$EXPECTED_SIZE sha256=$EXPECTED_SHA256 md5=$EXPECTED_MD5)"
        failures=$((failures + 1))
    fi
}

check "input  " "$REPO_ROOT/bin/TroyHDPlatinum_v1_3_0.bin"
check "evidence" "$REPO_ROOT/evidence/TroyHDPlatinum_v1_3_0.bin"

# The evidence copy must be read-only (owner write bit cleared).
ev="$REPO_ROOT/evidence/TroyHDPlatinum_v1_3_0.bin"
if [ -f "$ev" ]; then
    mode="$(stat -c %a "$ev")"
    case "$mode" in
        *[!4]*) echo "FAIL  evidence mode: $mode (expected no owner-write bit, e.g. 444)"; failures=$((failures + 1)) ;;
        *)      echo "PASS  evidence mode: $mode (read-only)" ;;
    esac
fi

if [ "$failures" -gt 0 ]; then
    echo "RESULT: FAIL ($failures check(s) failed)"
    exit 1
fi
echo "RESULT: PASS"
