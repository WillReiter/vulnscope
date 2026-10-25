# VulnScope

Q&A and dependency triage over open source vulnerability advisories (GHSA + OSV npm/PyPI).
The phase plan lives in `OUTLINE.md`, which is local only and deliberately not committed.

## Running it

```sh
docker compose up -d db                       # Postgres 16 + pgvector
ollama serve                                  # local LLM; model: qwen3:8b
uv run python -m ingest                       # load advisories (idempotent; data/ is gitignored)
uv run python -m ingest.embed                 # embed chunks (incremental, ~1 h from scratch)
uv run python -m ingest.threat                # CISA KEV + FIRST EPSS, for the triage agent
uv run uvicorn api.main:app --port 8000       # POST /ask, GET /health
make smoke                                    # smoke questions against the running API
make eval                                     # full eval suite (CONFIG=, SETS=, LIMIT=, RESUME=; ~16 h)
make overnight                                # the same, detached with crash recovery
make review                                   # hand-review the judge set in the browser
make grade RUN=<run-id> && make calibrate RUN=<run-id>   # hand-grade, then judge agreement
make check                                    # ruff + pytest
```

Pipeline variants are YAML files in `configs/` (`baseline.yaml` is Phase 1). Eval runs read only
the config; the API also takes `LLM_PROVIDER`/`OLLAMA_MODEL` overrides. The default local model
costs nothing; `llm_provider: anthropic` uses Claude (see `.env.example`). The project is meant
to run for $0, so don't run evals on a paid provider without asking.

## Conventions

- Every design choice gets a dated entry in `DECISIONS.md`, with the reason. It becomes the
  write-up.
- Every smoke or eval run gets an entry in `evals/smoke/RUNS.md` (later `results/`): setup,
  score, what went wrong, what changed. Files in `outputs/` are never edited after a run;
  corrections go in the log.
- Keep the baseline naive where the outline says so. Fixes for its known failures (exact-ID
  lookup, version checks) belong to Phase 3 so they have before/after numbers.

## Machine quirks

- `/usr/local/bin/git` and `/usr/local/bin/brew` are broken Intel installs. Run tools that
  shell out to git (pre-commit) with `PATH=/usr/bin:$PATH`, and use `/opt/homebrew/bin/brew`.
- 16 GB RAM: local models stay around 8B.

## Git

- Don't add `Co-Authored-By: Claude` or any other Claude attribution to commit messages or PR
  descriptions. Commits are authored by the repo owner only.
