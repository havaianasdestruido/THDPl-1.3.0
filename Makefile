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
        phase05 disassemble verify05 profile05 controls05 mnemonic05 listing05 \
        ghidra05 esummary phase05-all \
        clean-work clean-reports clean-segments clean-decoded clean-analysis \
        clean-disassembly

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
	@echo "  make phase01-all - phase01 together with the PHASE 00 baseline checks"
	@echo "  make phase02-all - phase02 together with the PHASE 00/01 checks"
	@echo "  make phase03-all - phase03 together with the PHASE 00/01/02 checks"
	@echo "  make phase04-all - phase04 together with the PHASE 00/01/02/03 checks"
	@echo ""
	@echo "PHASE 05"
	@echo "  make disassemble- write reports/executable-map.{json,csv,md}, reports/address-map.csv,"
	@echo "                    analysis/firmware-project.json + analysis/firmware.gpr, disassembly/"
	@echo "  make verify05  - re-check every PHASE 05 invariant (non-zero exit on mismatch)"
	@echo "  make phase05   - disassemble + verify05 + tests"
	@echo "  make profile05 - per-region structural profile table"
	@echo "  make controls05- decoder self-test + classifier positive/negative controls"
	@echo "  make mnemonic05- the MIPS32 decoder self-test in isolation"
	@echo "  make listing05 - linear-sweep listing (SEGMENT=payload-3)"
	@echo "  make ghidra05  - print the Ghidra import recipe"
	@echo "  make esummary  - one-screen summary of the executable inventory"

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

disassemble:
	$(PYTHON) tools/disassemble scan

verify05:
	$(PYTHON) tools/disassemble verify

phase05: disassemble verify05 test

profile05:
	$(PYTHON) tools/disassemble profile

controls05:
	$(PYTHON) tools/disassemble controls

mnemonic05:
	$(PYTHON) tools/disassemble mnemonic-test

SEGMENT ?= payload-3
MAX_LINES ?= 40
listing05:
	$(PYTHON) tools/disassemble listing --segment $(SEGMENT) --max-lines $(MAX_LINES)

ghidra05:
	$(PYTHON) tools/disassemble import

esummary:
	$(PYTHON) tools/disassemble summary

phase05-all: verify scan verify01 identify verify02 carve verify03 decode verify04 disassemble verify05 test

# Disposable scratch space for later phases (never evidence).
clean-work:
	rm -rf work/*

# Remove the *generated* PHASE 01–05 products (they are reproducible from the image).
clean-reports:
	rm -f reports/region-map.json reports/region-map.csv reports/container-format.md \
	      reports/platform-evidence.json reports/platform-identification.md \
	      reports/signature-scan.json reports/signature-scan.md \
	      reports/transform-pipeline.json reports/transform-pipeline.md \
	      reports/executable-map.json reports/executable-map.csv reports/executable-map.md \
	      reports/address-map.csv

# Remove the carved segments (regenerate with `make carve`).
clean-segments:
	rm -f segments/manifest.csv segments/manifest.json
	find segments/raw -maxdepth 1 -name '*.bin' -delete

# Remove decoded region outputs (regenerate with `make decode` once a region
# passes its oracle; the manifest is kept as the tracked record).
clean-decoded:
	find decoded -maxdepth 1 -name '*.bin' -delete

# Remove the PHASE 05 project description and stub (regenerate with `make disassemble`).
clean-analysis:
	rm -f analysis/firmware-project.json analysis/firmware.gpr

# Remove the PHASE 05 listings (regenerate with `make disassemble`).
clean-disassembly:
	find disassembly -maxdepth 1 -name '*.lst' -delete
	rm -f disassembly/index.json
