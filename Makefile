# PHASE 00–01 — reproducible evidence and container-analysis commands
#
# Run from the repository root. Nothing here writes to the supplied firmware
# image; `init` only creates the read-only evidence copy and the reports.

PYTHON ?= python3

.PHONY: help init tooling verify scan test all clean-work

help:
	@echo "make init     - create the case tree, evidence copy (0444) and baseline reports"
	@echo "make tooling  - record analysis-tool versions in reports/tooling.{md,json}"
	@echo "make verify   - re-check every PHASE 00 invariant (non-zero exit on mismatch)"
	@echo "make scan     - generate PHASE 01 region-map and container-format reports"
	@echo "make test     - run the PHASE 00–01 unit and integration tests"
	@echo "make all      - init + tooling + verify + scan + test"

init:
	$(PYTHON) tools/baseline.py init

tooling:
	$(PYTHON) tools/baseline.py tooling --log

verify:
	$(PYTHON) tools/baseline.py verify

test:
	$(PYTHON) -m unittest discover -s tests -v

scan:
	$(PYTHON) tools/scan_image.py

all: init tooling verify scan test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*
