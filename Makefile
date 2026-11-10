# Common commands. Postgres (docker compose up -d db) and Ollama must be running for eval targets.
#
#   make eval                 full suite: auto + judge sets (~16 h locally), baseline config
#   make eval CONFIG=configs/hybrid.yaml   the same for a Phase 3 variant
#   make eval SETS=judge      one set; LIMIT=5 for the first 5 items per slice
#   make eval RESUME=<run-id> continue an interrupted run
#   make retrieval CONFIG=... retrieval metrics only, no LLM (minutes)
#   make overnight            full suite, detached, with crash recovery (see evals/overnight.sh)
#   make review               hand-review the judge set (evals/data/judge.jsonl)
#   make grade RUN=<run-id>   hand-grade the calibration sheet; then make calibrate RUN=<run-id>
#   make rejudge RUN=<run-id> JUDGE=<label>   after a rubric change, regrade the sheet only;
#                             then make calibrate RUN=<run-id> JUDGE=<label>
#   make rejudge-run RUN=<run-id>   regrade a whole run's judge items with the current rubric
#   make agent-label          hand-label the agent eval's repos (evals/data/agent_labels.jsonl)
#   make agent-eval           osv-scanner and the triage agent on the 20 repos, then score
#                             (RUN=<run-id> to resume or rescore)
#   make ci-gate              the CI gate: the 200 questions in evals/data/ci.txt, then compare
#                             with main's scores (results/ci/main.scores.json); ~15 min
#   make main-eval            the full suite on the frozen config, then main's scores for the gate
#   make data                 download the advisories and build what v0.1 searches (~1-2 h)
#   make serve                the API and its page on :8000, with the v0.1 pipeline
#   make db-dump              the database to data/vulnscope.dump, to restore on the demo PC
#                             (DEPLOY.md)

export PATH := /usr/bin:/opt/homebrew/bin:$(PATH)  # the git and brew in /usr/local are broken here

SETS ?= auto,judge
CONFIG ?= configs/baseline.yaml
CI_CONFIG = configs/version-checks.yaml  # the frozen v0.1 pipeline, which CI guards
EVAL_ARGS = --config $(CONFIG) --sets $(SETS) $(if $(LIMIT),--limit $(LIMIT)) $(if $(RESUME),--resume $(RESUME))

.PHONY: eval retrieval overnight smoke review sample grade calibrate rejudge rejudge-run test lint \
	check agent-label agent-eval ci-gate main-eval data serve db-dump

eval:
	uv run python -m evals.run $(EVAL_ARGS)

retrieval:
	uv run python -m evals.retrieval --config $(CONFIG)

overnight:  # a log per launch, so a relaunch never overwrites the last one
	@log=results/overnight-$$(date +%Y%m%dT%H%M%S).log; \
	CONFIG=$(CONFIG) nohup evals/overnight.sh > $$log 2>&1 & \
	echo "running detached; tail -f $$log"

smoke:
	uv run python -m evals.smoke.run

review:
	uv run python -m evals.review_judge

agent-label:
	uv run python -m evals.agent_eval review

agent-eval:
	uv run python -m evals.agent_eval run $(if $(RUN),--run $(RUN))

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

ci-gate:
	uv run python -m evals.run --config $(CI_CONFIG) --ids evals/data/ci.txt
	uv run python -m evals.gate check

main-eval:
	uv run python -m evals.run --config $(CI_CONFIG)
	uv run python -m evals.gate export

data:
	ingest/fetch.sh
	uv run python -m ingest --ghsa data/advisory-database --osv data/osv/npm.zip data/osv/PyPI.zip
	uv run python -m ingest.embed --chunking fixed-size
	uv run python -m ingest.fts --chunking fixed-size
	uv run python -m ingest.threat

serve:
	VULNSCOPE_CONFIG=$(CI_CONFIG) uv run uvicorn api.main:app --port 8000

db-dump:
	docker compose exec -T db pg_dump -U vulnscope -d vulnscope -Fc -Z 6 > data/vulnscope.dump
