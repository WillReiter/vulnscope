# Common commands. Postgres (docker compose up -d db) and Ollama must be running for eval targets.
#
#   make eval                 full suite: auto + judge sets (~16 h locally)
#   make eval SETS=judge      one set; LIMIT=5 for the first 5 items per slice
#   make eval RESUME=<run-id> continue an interrupted run
#   make overnight            full suite, detached, with crash recovery (see evals/overnight.sh)
#   make review               hand-review the judge set (evals/data/judge.jsonl)
#   make grade RUN=<run-id>   hand-grade the calibration sheet; then make calibrate RUN=<run-id>
#   make rejudge RUN=<run-id> JUDGE=<label>   after a rubric change, regrade the sheet only;
#                             then make calibrate RUN=<run-id> JUDGE=<label>
#   make rejudge-run RUN=<run-id>   regrade a whole run's judge items with the current rubric

export PATH := /usr/bin:/opt/homebrew/bin:$(PATH)  # the git and brew in /usr/local are broken here

SETS ?= auto,judge
EVAL_ARGS = --sets $(SETS) $(if $(LIMIT),--limit $(LIMIT)) $(if $(RESUME),--resume $(RESUME))

.PHONY: eval overnight smoke review sample grade calibrate rejudge rejudge-run test lint check

eval:
	uv run python -m evals.run $(EVAL_ARGS)

overnight:  # a log per launch, so a relaunch never overwrites the last one
	@log=results/overnight-$$(date +%Y%m%dT%H%M%S).log; \
	nohup evals/overnight.sh > $$log 2>&1 & \
	echo "running detached; tail -f $$log"

smoke:
	uv run python -m evals.smoke.run

review:
	uv run python -m evals.review_judge

sample:
	uv run python -m evals.calibrate sample $(RUN)

grade:
	uv run python -m evals.calibrate grade $(RUN)

calibrate:
	uv run python -m evals.calibrate score $(RUN) $(if $(JUDGE),--judge $(JUDGE))

rejudge:
	uv run python -m evals.calibrate rejudge $(RUN) --judge $(JUDGE)

rejudge-run:
	uv run python -m evals.rejudge $(RUN) $(if $(RESUME),--resume $(RESUME))

test:
	uv run pytest

lint:
	uv run ruff check . && uv run ruff format --check .

check: lint test
