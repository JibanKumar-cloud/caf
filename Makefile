PY ?= python3
SRC_PATH := src

.PHONY: help test adversarial adversarial-crash adversarial-tamper adversarial-throughput adversarial-consistency adversarial-concurrency example clean zip-submission

help:
	@echo "Targets:"
	@echo "  make test                     — run unit + concurrency tests"
	@echo "  make adversarial              — run all five adversarial harnesses"
	@echo "  make adversarial-crash        — SIGKILL recovery"
	@echo "  make adversarial-tamper       — 3 tamper scenarios"
	@echo "  make adversarial-concurrency  — 50 concurrent writers, linearizability"
	@echo "  make adversarial-throughput   — 60s @ 500/s sustained, latency CDF"
	@echo "                                  override: DURATION=60 RATE=500 make adversarial-throughput"
	@echo "  make adversarial-consistency  — history rewrite detection"
	@echo "  make example                  — run examples/basic_usage.py"
	@echo "  make zip-submission           — clean + zip to ../caf-submission.zip"
	@echo "  make clean                    — remove __pycache__, *.pyc, scratch dirs"

test:
	PYTHONPATH=$(SRC_PATH) $(PY) -m pytest tests/ -v

adversarial: adversarial-crash adversarial-tamper adversarial-concurrency adversarial-consistency adversarial-throughput

adversarial-crash:
	$(PY) benchmarks/adversarial_crash.py

adversarial-tamper:
	$(PY) benchmarks/adversarial_tamper.py

adversarial-concurrency:
	$(PY) benchmarks/adversarial_concurrency.py

DURATION ?= 60
RATE ?= 500
WORKERS ?= 16
adversarial-throughput:
	$(PY) benchmarks/adversarial_throughput.py \
	    --duration $(DURATION) --rate $(RATE) --workers $(WORKERS)
	-$(PY) benchmarks/plot_cdf.py

adversarial-consistency:
	$(PY) benchmarks/adversarial_consistency.py

example:
	cd examples && PYTHONPATH=../$(SRC_PATH) $(PY) basic_usage.py

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
	rm -rf .pytest_cache
	rm -rf results/*_scratch results/throughput_caflog

# Package the project into ../caf-submission.zip.
# Runs the same pre-zip hygiene every time so we can't ship .DS_Store /
# __MACOSX / __pycache__ / .venv / scratch dirs by accident again.
SUBMISSION_ZIP ?= ../caf-submission.zip
zip-submission:
	@echo "Pre-zip clean:"
	find . -name .DS_Store -delete 2>/dev/null || true
	find . -name __MACOSX -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
	rm -rf .pytest_cache
	rm -rf results/*_scratch results/throughput_caflog
	rm -f $(SUBMISSION_ZIP)
	cd .. && zip -r $(notdir $(SUBMISSION_ZIP)) $(notdir $(CURDIR)) \
	    -x '*/.venv/*' '*/.venv' \
	       '*/__pycache__/*' '*/__pycache__' \
	       '*/.pytest_cache/*' '*/.pytest_cache' \
	       '*/results/*_scratch*/*' '*/results/*_scratch*' \
	       '*/results/throughput_caflog/*' '*/results/throughput_caflog' \
	       '*/log.bin' '*/audit.jsonl' \
	       '*.DS_Store' '*/__MACOSX/*'
	@echo
	@echo "Submission zip: $(SUBMISSION_ZIP)"
	@ls -lh $(SUBMISSION_ZIP) 2>/dev/null || true
	@echo
	@echo "Sanity-check what shipped:"
	@unzip -l $(SUBMISSION_ZIP) | grep -E '\.DS_Store|__MACOSX|__pycache__|\.venv|_scratch' \
	    && echo "PROBLEM: junk in zip" \
	    || echo "Clean — no .DS_Store / __MACOSX / __pycache__ / .venv / scratch"
