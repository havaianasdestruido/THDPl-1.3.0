# PHASE 00 / PHASE 01 — reproducible commands
#
# Run from the repository root. Nothing here writes to the supplied firmware
# image; `init` only creates the read-only evidence copy and the reports, and
# `scan` only writes reports/region-map.{json,csv}.

PYTHON ?= python3

.PHONY: help init tooling scan verify test all clean-work

help:
	@echo "make init     - create the case tree, evidence copy (0444) and baseline reports"
	@echo "make tooling  - record analysis-tool versions in reports/tooling.{md,json}"
	@echo "make scan     - PHASE 01: scan the container and write reports/region-map.{json,csv}"
	@echo "make verify   - re-check every PHASE 00 + PHASE 01 invariant (non-zero exit on mismatch)"
	@echo "make test     - run the PHASE 00 + PHASE 01 unit and integration tests"
	@echo "make all      - init + tooling + scan + verify + test"

init:
	$(PYTHON) tools/baseline.py init

tooling:
	$(PYTHON) tools/baseline.py tooling --log

scan:
	$(PYTHON) tools/scan_image.py scan

verify:
	$(PYTHON) tools/baseline.py verify
	$(PYTHON) tools/scan_image.py verify

test:
	$(PYTHON) -m unittest discover -s tests -v

all: init tooling scan verify test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*
