# Reproducible commands for the PHASE 00–02 work.
#
# Run from the repository root. Nothing here writes to the supplied firmware
# image; `init` only creates the read-only evidence copy and the reports, and
# `scan`/`identify` only read the image to regenerate the maps and reports.

PYTHON ?= python3

.PHONY: help init tooling verify test all \
        phase01 scan verify01 markers regions summary phase01-all \
        phase02 identify verify02 candidates evidence02 psummary phase02-all \
        phase03 carve verify03 csummary phase03-all clean-work clean-reports

help:
	@echo "PHASE 00"
	@echo "  make init      - create the case tree, evidence copy (0444) and baseline reports"
	@echo "  make tooling   - record analysis-tool versions in reports/tooling.{md,json}"
	@echo "  make verify    - re-check every PHASE 00 invariant (non-zero exit on mismatch)"
	@echo "  make test      - run the unit and integration tests"
	@echo "  make all       - init + tooling + verify + test"
	@echo ""
	@echo "PHASE 01"
	@echo "  make scan      - write reports/region-map.{json,csv} and reports/container-format.md"
	@echo "  make verify01  - re-check every PHASE 01 invariant (non-zero exit on mismatch)"
	@echo "  make phase01   - scan + verify01 + tests"
	@echo "  make markers   - print the documented anchor offsets"
	@echo "  make regions   - print the byte-accurate region map"
	@echo "  make summary   - one-screen summary of the container"
	@echo ""
	@echo "PHASE 02"
	@echo "  make identify  - write reports/platform-evidence.json and reports/platform-identification.md"
	@echo "  make verify02  - re-check every PHASE 02 invariant (non-zero exit on mismatch)"
	@echo "  make phase02   - identify + verify02 + tests"
	@echo "  make candidates- print the ISA/endian/load-address/entry-point candidate table"
	@echo "  make evidence02- print the PHASE 02 evidence ledger"
	@echo "  make psummary  - one-screen summary of the platform analysis"
	@echo ""
	@echo "  make phase01-all - phase01 together with the PHASE 00 baseline checks"
	@echo ""
	@echo "PHASE 03"
	@echo "  make carve     - full signature/fingerprint survey + raw descriptor-payload carves"
	@echo "  make verify03  - verify report provenance and every raw slice against the image"
	@echo "  make phase03   - carve + verify03 + tests"
	@echo "  make csummary  - one-screen summary of the PHASE 03 survey"
	@echo ""
	@echo "  make phase02-all - phase02 together with the PHASE 00/01 checks"
	@echo "  make phase03-all - phase03 together with the PHASE 00/01/02 checks"

init:
	$(PYTHON) tools/baseline.py init

tooling:
	$(PYTHON) tools/baseline.py tooling --log

verify:
	$(PYTHON) tools/baseline.py verify

test:
	$(PYTHON) -m unittest discover -s tests -v

all: init tooling verify test

# --- PHASE 01 ---------------------------------------------------------------

scan:
	$(PYTHON) tools/scan_image scan

verify01:
	$(PYTHON) tools/scan_image verify

phase01: scan verify01 test

markers:
	$(PYTHON) tools/scan_image markers

regions:
	$(PYTHON) tools/scan_image regions

summary:
	$(PYTHON) tools/scan_image summary

phase01-all: verify scan verify01 test

# --- PHASE 02 ---------------------------------------------------------------

identify:
	$(PYTHON) tools/identify_platform scan

verify02:
	$(PYTHON) tools/identify_platform verify

phase02: identify verify02 test

candidates:
	$(PYTHON) tools/identify_platform candidates

evidence02:
	$(PYTHON) tools/identify_platform evidence

psummary:
	$(PYTHON) tools/identify_platform summary

phase02-all: verify scan verify01 identify verify02 test

# --- PHASE 03 ---------------------------------------------------------------

carve:
	$(PYTHON) tools/carve_segments scan

verify03:
	$(PYTHON) tools/carve_segments verify

phase03: carve verify03 test

csummary:
	$(PYTHON) tools/carve_segments summary

phase03-all: verify scan verify01 identify verify02 carve verify03 test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*

# Remove the *generated* PHASE 01/02 products (they are reproducible from the image).
clean-reports:
	rm -f reports/region-map.json reports/region-map.csv reports/container-format.md \
	      reports/platform-evidence.json reports/platform-identification.md \
	      reports/signature-scan.json reports/signature-scan.md
