# Reproducible commands for the PHASE 00–01 work.
#
# Run from the repository root. Nothing here writes to the supplied firmware
# image; `init` only creates the read-only evidence copy and the reports, and
# `scan` only reads the image to regenerate the region map.

PYTHON ?= python3

.PHONY: help init tooling verify test all \
        phase01 scan verify01 markers regions summary phase01-all \
        phase02 identify report02 verify02 evidence02 phase02-all \
        clean-work clean-reports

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
	@echo "  make identify   - write reports/platform-identification.md"
	@echo "  make report02   - alias of 'identify'"
	@echo "  make verify02   - re-check every PHASE 02 invariant (non-zero exit on mismatch)"
	@echo "  make evidence02 - print the in-image SoC/architecture anchors"
	@echo "  make phase02    - identify + verify02 + tests"
	@echo ""
	@echo "  make phase01-all - phase01 together with the PHASE 00 baseline checks"
	@echo "  make phase02-all - phase02 together with the PHASE 00 baseline checks"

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

# --- PHASE 02 ---------------------------------------------------------------

identify:
	$(PYTHON) tools/identify_platform report

report02: identify

verify02:
	$(PYTHON) tools/identify_platform verify

evidence02:
	$(PYTHON) tools/identify_platform evidence

phase02: identify verify02 test

markers:
	$(PYTHON) tools/scan_image markers

regions:
	$(PYTHON) tools/scan_image regions

summary:
	$(PYTHON) tools/scan_image summary

phase01-all: verify scan verify01 test

phase02-all: verify identify verify02 test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*

# Remove the *generated* PHASE 01 products (they are reproducible from the image).
clean-reports:
	rm -f reports/region-map.json reports/region-map.csv reports/container-format.md
