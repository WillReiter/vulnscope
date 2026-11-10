# VulnScope

Ask a question about an npm or PyPI security advisory ("Is npm package lodash 4.17.20 affected
by CVE-2021-23337?", "Which advisories affect PyPI package jinja2 below version 3.1.4?") and get
an answer that cites the advisories it came from. VulnScope searches 44,660 GHSA and OSV
advisories with hybrid retrieval, and computes version questions in code from each advisory's
affected ranges instead of trusting a language model to compare version strings. Every change
was measured on a 2,249-question eval set: overall exact-match accuracy went from **0.08 to
0.93** and recall@5 from **0.17 to 0.98**, on a local 8B model, for $0. A tool-using triage agent
ranks a repo's vulnerable dependencies, and CI fails any pull request that costs more than two
points of accuracy.

**Live demo:** https://willpc.tail0495a.ts.net. It's self-hosted on a home PC, so it's up when
that PC is on.

<!-- TODO: demo GIF -->

## Results

The v0.1 pipeline (`configs/version-checks.yaml`, tag `v0.1`) against the Phase 1 baseline, on
the same questions and the same model (`qwen3:8b`):

| | baseline | v0.1 |
|---|---|---|
| recall@5, all retrieval questions | 0.17 | **0.98** |
| exact match, all auto-graded questions | 0.08 | **0.93** |
| CWE of a named CVE (500) | 0.00 | **0.94** |
| "Is version X affected?", answer yes (500) | 0.16 | **1.00** |
| "Is version X affected?", answer no (500) | 0.06 | **1.00** |
| "Which advisories affect X below version Y?" (500), F1 | 0.37 | **0.92** |
| judge correctness, 1-5 (249 open-ended questions) | 2.18 | **4.92** |
| answers declined | 88% | 17% (84% of the unanswerable ones) |
| hallucinated advisory IDs | 0.3% | 0.1% |

The baseline is deliberately naive: the top 5 advisories by cosine similarity, given to the
model. It found none of the advisories for the 500 questions that name a CVE: similarity
search doesn't match an ID string to its advisory. Answers on v0.1 take 1.7 s
at the median and 4.2 s at p95 on the PC's GPU (the baseline ran on a different machine, so its
times aren't comparable). Per-slice tables, every run and what went wrong in each are in
[`results/README.md`](results/README.md).

### What changed, one experiment at a time

Each was compared with the config before it on the full suite (3 and 4 on retrieval alone), and
the reasons for each verdict are in `DECISIONS.md`.

| # | change | effect | verdict |
|---|---|---|---|
| 1 | hybrid retrieval: exact-ID lookup, then dense and full-text fused by reciprocal rank | recall@5 0.17 → 0.88, judge correctness 2.18 → 4.64 | kept |
| 2a | a metadata header (packages, CWEs, ranges) on each chunk | exact 0.33 → 0.57, judge 4.72 → 4.89 | kept |
| 2b | fixed-size windows, and search limited to a package the question names | recall@5 0.91 → 0.98 | kept |
| 5 | version questions answered from code's check of the affected ranges | exact 0.63 → 0.93 | kept |
| 3 | cross-encoder reranker | recall@5 +0.004 on one slice, for +4.7 s at p95 | reverted |
| 4 | `bge-m3` embeddings | no change on the slice it targeted | reverted |
| 6 | send lookups to a 4B model | cost per correct answer −17% (needed −25%), hallucinations 3 → 7 | reverted |

### Triage agent

`uv run python -m agent <repo>` reads a repo's lockfiles and ranks its vulnerable dependencies
with tool calls: OSV queries, CISA's Known Exploited Vulnerabilities, FIRST's EPSS scores and
version-range checks. On 20 pinned repos labelled by hand:

| | agreement with the hand-picked top 5 | false positives in the top 5 |
|---|---|---|
| osv-scanner, sorted by CVSS | 0.41 | 26 |
| the agent (`qwen3:8b`) | 0.49 | 8 |
| a fixed sort on the same signals (KEV, EPSS, severity) | 0.68 | 4 |

The agent beats the usual tool but loses to a plain sort of the signals it was given. That sort
is biased upwards, since the labels were edited from its output, but the gap is the honest
headline: on this task, a small model's judgment doesn't yet add anything over a good heuristic.

## How it works

```mermaid
flowchart LR
    src[GHSA + OSV<br/>npm, PyPI] --> ingest[ingest: parse,<br/>chunk, embed]
    ingest --> db[(Postgres + pgvector<br/>44,660 advisories)]
    q[question] --> api[FastAPI /ask]
    api --> ret[hybrid retrieval<br/>exact ID → dense + full-text]
    api --> chk[version check<br/>computed from ranges]
    ret --> db
    chk --> db
    ret --> llm[qwen3:8b<br/>on Ollama]
    chk --> llm
    llm --> ans[answer with<br/>cited advisory IDs]
    api -. OpenTelemetry .-> phx[Phoenix traces]
```

- **Retrieval** (`api/rag.py`): advisory IDs named in the question are looked up exactly; the
  rest is reciprocal-rank fusion of pgvector (`bge-small-en-v1.5`) and Postgres full-text
  search over fixed-size windows with a metadata header, limited to a package the question names.
- **Version checks** (`api/checks.py`, `api/versions.py`): npm semver and PEP 440 comparisons
  against each advisory's affected ranges. The model gets the computed result in a
  `<version_check>` block and writes the answer around it.
- **Evaluation** (`evals/`): 2,000 auto-graded questions generated from the data and 249
  open-ended ones scored by an LLM judge calibrated against hand grades. Every run records its
  full config; [`DECISIONS.md`](DECISIONS.md) has the reason for every choice.
- **CI** (`.github/workflows/`): pull requests that touch the pipeline run 200 fixed questions
  on a self-hosted runner and fail if correctness or recall@5 drops more than 2 points from
  `main`. After a merge that touches the pipeline, the full suite reruns and commits `main`'s
  new scores.
- **Demo** ([`DEPLOY.md`](DEPLOY.md)): Docker Compose on the PC that runs Ollama, with Tailscale
  Funnel for HTTPS, per-visitor rate limits, one question at a time on the GPU, and a token cap
  that applies if the model is switched to a paid one.

## Run it locally

Needs Docker, [uv](https://docs.astral.sh/uv/) and [Ollama](https://ollama.com) with
`ollama pull qwen3:8b`. Then:

```sh
docker compose up -d db   # Postgres 16 + pgvector
make data                 # download GHSA and OSV, load, chunk and embed (~1-2 h)
make serve                # the API and its page at http://localhost:8000
```

A fresh download is a newer snapshot than the one the numbers above were measured on, so scores
on it will differ a little. `make check` runs the linters and tests; `make eval` runs the full
suite (see the top of the `Makefile` for the rest).

## Layout

```
api/        the pipeline and HTTP API (retrieval, version checks, generation, tracing, limits)
ingest/     download, parse and load advisories; chunk and embed them
evals/      question generation, scoring, the LLM judge and its calibration, the CI gate
agent/      the triage agent and its tools
configs/    one YAML file per pipeline variant
results/    every eval run's summary and write-up
```
