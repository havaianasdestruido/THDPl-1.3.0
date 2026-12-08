# Troy HD Platinum v1.3.0 — firmware research case
#
# Everything here is read-only with respect to the vendor artifact. See PLAN.md
# for the phase definitions and README.md for the workflow.

PYTHON ?= python3
IMAGE  ?= bin/TroyHDPlatinum_v1_3_0.bin

.PHONY: help phase00 init seal baseline verify manifest test verify-evidence clean-check

help:
	@echo "targets:"
	@echo "  init            create the case directory skeleton"
	@echo "  seal            seal the read-only evidence copy"
	@echo "  baseline        recompute hashes and write reports/baseline.*"
	@echo "  manifest        write reports/manifest.{json,md} and analysis-log.md"
	@echo "  phase00         init + seal + baseline + manifest (full PHASE 00)"
	@echo "  verify          verify evidence + ledger + strict outputs"
	@echo "  test            run the PHASE 00 acceptance tests"
	@echo "  clean-check     confirm the vendor artifact is unmodified"

init:
	$(PYTHON) tools/init_case.py

seal:
	$(PYTHON) tools/seal_evidence.py --source $(IMAGE)

baseline:
	$(PYTHON) tools/verify_image.py

manifest:
	$(PYTHON) tools/make_manifest.py

phase00: init seal baseline manifest
	@echo "PHASE 00 complete — see reports/baseline.md"

verify:
	$(PYTHON) tools/verify_evidence.py --strict-outputs

test:
	$(PYTHON) -m unittest -v tests.test_phase00

clean-check:
	@echo "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258  $(IMAGE)" \
		| sha256sum -c -
