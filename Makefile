# PHASE 00–01 — reproducible commands
#
# Run from the repository root. Nothing here writes to the supplied firmware
# image; `init` only creates the read-only evidence copy and the reports.

PYTHON ?= python3

.PHONY: help init tooling verify test all clean-work scan verify-scan

help:
	@echo "make init        - create the case tree, evidence copy (0444) and baseline reports"
	@echo "make tooling     - record analysis-tool versions in reports/tooling.{md,json}"
	@echo "make verify      - re-check every PHASE 00 invariant (non-zero exit on mismatch)"
	@echo "make scan        - run PHASE 01 container scan (reports/region-map.* + container-format.md)"
	@echo "make verify-scan - verify region map covers every offset (exit !=0 on gap)"
	@echo "make test        - run the PHASE 00-01 unit and integration tests"
	@echo "make all         - init + tooling + verify + scan + verify-scan + test"

init:
	$(PYTHON) tools/baseline.py init

tooling:
	$(PYTHON) tools/baseline.py tooling --log

verify:
	$(PYTHON) tools/baseline.py verify

scan:
	$(PYTHON) tools/scan_image

verify-scan:
	$(PYTHON) -c "import json, pathlib; m=json.loads(pathlib.Path('reports/region-map.json').read_text()); assert m['coverage']['uncovered']==0, 'uncovered bytes'; assert m['coverage']['file_size']==13352976; print(f\"region-map: {m['coverage']['region_count']} regions, {m['coverage']['file_size']} bytes, uncovered 0\")"

test:
	$(PYTHON) -m unittest discover -s tests -v

all: init tooling verify scan verify-scan test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*
