# Reproducible commands for the PHASE 00–05 work.
#
# Run from the repository root. Nothing here writes to the supplied firmware
# image; `init` only creates the read-only evidence copy and the reports, and
# `scan`/`identify` only read the image to regenerate the maps and reports.

PYTHON ?= python3

.PHONY: help init tooling verify test all \
        phase01 scan verify01 markers regions summary phase01-all \
        phase02 identify verify02 candidates evidence02 psummary phase02-all \
        phase03 carve verify03 manifest03 segments03 ssummary phase03-all \
        phase04 decode verify04 regions04 digests04 keys04 dsummary phase04-all \
        phase05 project05 verify05 regions05 census05 blocks05 listing05 summary05 phase05-all \
        phase06 bootmap verify06 stages06 entries06 modules06 xrefs06 memory06 bsummary06 phase06-all \
        clean-work clean-reports clean-segments clean-decoded clean-analysis clean-disassembly clean-bootmap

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
	@echo "PHASE 03"
	@echo "  make carve     - write reports/signature-scan.{json,md}, segments/manifest.{csv,json} + segments/raw/*.bin"
	@echo "  make verify03  - re-check every PHASE 03 invariant (non-zero exit on mismatch)"
	@echo "  make phase03   - carve + verify03 + tests"
	@echo "  make manifest03- print the carving manifest"
	@echo "  make segments03- print the carved segment table with fingerprints"
	@echo "  make ssummary  - one-screen summary of the carving analysis"
	@echo ""
	@echo ""
	@echo "PHASE 04"
	@echo "  make decode    - write reports/transform-pipeline.{json,md} + decoded/manifest.json"
	@echo "  make verify04  - re-check every PHASE 04 invariant (non-zero exit on mismatch)"
	@echo "  make phase04   - decode + verify04 + tests"
	@echo "  make regions04 - print the per-region transform verdict table"
	@echo "  make digests04 - print the checksum battery over the descriptor digest fields"
	@echo "  make keys04    - print the key-hunt candidates, oracles and hits"
	@echo "  make dsummary  - one-screen summary of the decode analysis"
	@echo ""
	@echo ""
	@echo "PHASE 05"
	@echo "  make project05 - write reports/executable-map.{json,csv}, the report, analysis/firmware.gpr,"
	@echo "                   analysis/memory-map.json and disassembly/"
	@echo "  make verify05  - re-check every PHASE 05 invariant (re-runs PHASE 04 and audits the products)"
	@echo "  make phase05   - decode + project05 + verify05 + tests"
	@echo "  make regions05 - per-region code/data table"
	@echo "  make census05  - exact-mask instruction-anchor census"
	@echo "  make blocks05  - memory blocks of the disassembly project"
	@echo "  make listing05 - list a control module (make listing05 NAME=arm)"
	@echo "  make summary05 - one-screen summary of the PHASE 05 analysis"
	@echo ""
	@echo "  make phase01-all - phase01 together with the PHASE 00 baseline checks"
	@echo "  make phase02-all - phase02 together with the PHASE 00/01 checks"
	@echo "  make phase03-all - phase03 together with the PHASE 00/01/02 checks"
	@echo "  make phase04-all - phase04 together with the PHASE 00/01/02/03 checks"
	@echo "  make phase05-all - phase05 together with the PHASE 00–04 checks"
	@echo ""
	@echo "PHASE 06"
	@echo "  make bootmap   - write reports/boot-flow.md, reports/module-map.{md,json}"
	@echo "                   and analysis/boot-{memory-map,xrefs}.json"
	@echo "  make verify06  - re-check every PHASE 06 invariant (deep: re-runs PHASE 04)"
	@echo "  make phase06   - bootmap + verify06 + tests"
	@echo "  make stages06  - the load/boot stages the image declares"
	@echo "  make entries06 - candidate entry points and their resolution status"
	@echo "  make modules06 - candidate modules and the evidence for/against each"
	@echo "  make xrefs06   - the cross-reference export"
	@echo "  make memory06  - the DRAM/aperture map"
	@echo "  make bsummary06- one-screen summary of the PHASE 06 analysis"
	@echo "  make phase06-all - phase06 together with the PHASE 00–05 checks"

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

manifest03:
	$(PYTHON) tools/carve_segments manifest

segments03:
	$(PYTHON) tools/carve_segments segments

ssummary:
	$(PYTHON) tools/carve_segments summary

phase03-all: verify scan verify01 identify verify02 carve verify03 test

# --- PHASE 04 ---------------------------------------------------------------

decode:
	$(PYTHON) tools/decode_payloads scan

verify04:
	$(PYTHON) tools/decode_payloads verify

phase04: decode verify04 test

regions04:
	$(PYTHON) tools/decode_payloads regions

digests04:
	$(PYTHON) tools/decode_payloads digests

keys04:
	$(PYTHON) tools/decode_payloads keys

dsummary:
	$(PYTHON) tools/decode_payloads summary

phase04-all: verify scan verify01 identify verify02 carve verify03 decode verify04 test

# --- PHASE 05 ---------------------------------------------------------------

project05:
	$(PYTHON) tools/build_disassembly scan

verify05:
	$(PYTHON) tools/build_disassembly verify

# `verify` is mandatory in this target: the scan layer consumes PHASE 04's
# committed verdicts, and verify is what re-derives them from the image.
phase05: decode project05 verify05 test

regions05:
	$(PYTHON) tools/build_disassembly regions

census05:
	$(PYTHON) tools/build_disassembly census

blocks05:
	$(PYTHON) tools/build_disassembly blocks

NAME ?= mips
listing05:
	$(PYTHON) tools/build_disassembly listing $(NAME)

summary05:
	$(PYTHON) tools/build_disassembly summary

phase05-all: verify scan verify01 identify verify02 carve verify03 decode verify04 project05 verify05 test

# --- PHASE 06 ---------------------------------------------------------------

bootmap:
	$(PYTHON) tools/build_bootmap scan

verify06:
	$(PYTHON) tools/build_bootmap verify

# `verify` is mandatory in this target: the scan layer consumes PHASE 04's
# committed verdicts, and verify is what re-derives them from the image.
phase06: bootmap verify06 test

stages06:
	$(PYTHON) tools/build_bootmap stages

entries06:
	$(PYTHON) tools/build_bootmap entries

modules06:
	$(PYTHON) tools/build_bootmap modules

xrefs06:
	$(PYTHON) tools/build_bootmap xrefs

memory06:
	$(PYTHON) tools/build_bootmap memory

bsummary06:
	$(PYTHON) tools/build_bootmap summary

phase06-all: verify scan verify01 identify verify02 carve verify03 decode verify04 project05 verify05 bootmap verify06 test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*

# Remove the *generated* PHASE 01–04 products (they are reproducible from the image).
clean-reports:
	rm -f reports/region-map.json reports/region-map.csv reports/container-format.md \
	      reports/platform-evidence.json reports/platform-identification.md \
	      reports/signature-scan.json reports/signature-scan.md \
	      reports/transform-pipeline.json reports/transform-pipeline.md

# Remove the carved segments (regenerate with `make carve`).
clean-segments:
	rm -f segments/manifest.csv segments/manifest.json
	find segments/raw -maxdepth 1 -name '*.bin' -delete

# Remove decoded region outputs (regenerate with `make decode` once a region
# passes its oracle; the manifest is kept as the tracked record).
clean-decoded:
	find decoded -maxdepth 1 -name '*.bin' -delete

# Remove the PHASE 05 project and listings (regenerate with `make project05`).
clean-analysis:
	rm -f analysis/firmware.gpr analysis/memory-map.json

clean-disassembly:
	rm -f disassembly/index.json
	find disassembly -maxdepth 1 -name '*.jsonl' -delete

# Remove the PHASE 06 boot-map products (regenerate with `make bootmap`).
clean-bootmap:
	rm -f reports/boot-flow.md reports/module-map.md reports/module-map.json \
	      analysis/boot-memory-map.json analysis/boot-xrefs.json
