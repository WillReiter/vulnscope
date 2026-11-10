# VulnScope design

Q&A and dependency triage over open source vulnerability advisories. This is the design as built
at `v0.1` (Phase 3) plus the Phase 4 agent, CI gate and demo. Every choice below has a dated entry
with its reason in [`DECISIONS.md`](../DECISIONS.md); numbers are from
[`results/README.md`](../results/README.md).

## 1. Goals and constraints

**Goals.** Answer developers' questions about npm and PyPI advisories with cited sources, get
version questions right every time, rank a repo's vulnerable dependencies by what to fix first,
and prove each of those with an eval rather than a demo.

**Constraints.** $0 to run: the model is `qwen3:8b` through Ollama, on a 16 GB laptop and later a
home PC with an RX 7800 XT. One developer. Every change has to be measurable before and after.

**Non-goals.** Ecosystems beyond npm and PyPI for questions (the database loads all GHSA-reviewed
advisories, but the version logic covers two); live advisory feeds; multi-tenant hosting.

## 2. Architecture

```
GHSA tarball + OSV exports ──▶ ingest (parse, flatten ranges, upsert by `modified`)
CISA KEV + FIRST EPSS ───────▶ ingest.threat                    │
                                                                ▼
                          Postgres 16 + pgvector: advisories, affected ranges,
                          aliases (GIN), 75k chunks (HNSW), full-text index, KEV, EPSS
                                 ▲                    ▲                    ▲
            POST /ask ─▶ retrieval ─┐       version check (code)     agent tools
                                    ├─▶ prompt ─▶ qwen3:8b (Ollama) ─▶ answer + citations
                                    └── <version_check> block
          triage CLI ─▶ agent loop ─▶ tool calls (parse_manifest, osv_query, kev, epss) ─▶ ranking
```

One database holds everything, so retrieval, the version check and the agent read the same
snapshot and every run is reproducible against it. The LLM is the only external call.

## 3. Data model

Modelled on the OSV schema, since both sources already publish it:

- **`advisories`**: one row per ID; `aliases text[]` with a GIN index makes exact lookup of any
  CVE, GHSA or PYSEC ID one index probe. The raw JSON is kept, so new fields never need a
  re-download. Upserts overwrite only when `modified` is newer, so re-ingesting is idempotent.
- **`affected`**: OSV range events flattened to one row per interval (`introduced`, `fixed` or
  `last_affected`), so "is version X in range" is a per-row check. **`affected_versions`** holds
  the 1,276 entries that list explicit versions with no range.
- **Duplicates are not merged.** A GHSA record and its PYSEC twin stay separate rows joined
  through aliases; everything downstream (scoring, version checks, the agent) groups them with a
  union-find over aliases. This matters because they disagree (§5).
- **Chunks** live in their own tables per chunking strategy, so an experiment never rewrites
  another's data and older configs still run as they did.

## 4. The query path

A pipeline is a YAML config (`configs/`); the API and the eval harness both read it, so what is
evaluated is what is served.

1. **Exact-ID lookup.** IDs in the question are matched against `id` and `aliases`; those
   advisories and their duplicates go first. Embeddings can't do this: the baseline retrieved
   the named advisory for 0 of 500 CWE questions.
2. **Package filter.** If the question names "<ecosystem> package <name>" and that package has
   advisories, search is limited to them (a join on `affected`, not a copy on each chunk).
   Within one package, dense search is exact rather than HNSW, since HNSW would filter its
   approximate top rows instead of ranking the package's chunks.
3. **Hybrid ranking.** Dense (`bge-small-en-v1.5`, 384-d, local) and Postgres full-text rankings,
   50 candidates each, fused by reciprocal rank (k = 60). Chunks are 1,500-character windows of
   the details with a metadata header (packages, ranges, CWEs, summary), and each advisory
   appears once, with its best window.
4. **Version check.** If the question has a version, code parses it with the ecosystem's rules
   (npm semver, PEP 440), tests it against every affected interval, and writes the verdict in a
   `<version_check>` block. A list question ("below version Y") lists every advisory group that
   applies, and those advisories are added as sources, up to 15.
5. **Generation.** Temperature 0, thinking off, 24k context, a prompt that says to answer only
   from the given advisories and cite IDs in brackets. Citations are extracted by regex and
   returned with the sources, token counts and latency.

Retrieval took 27 ms at p50 in the retrieval preview; generation dominates (1.7 s p50, 4.2 s
p95 on the PC).

## 5. Key decisions and trade-offs

| decision | alternatives | why |
|---|---|---|
| Version verdicts computed in code | let the model read ranges; give it a tool | The model got 0.53 exact on "not affected" with the right advisory in hand. Code is exact; a block in the prompt is cheaper and more reliable than a tool call on an 8B model. Cost: the check only fires for phrasings the parser knows. |
| Show disagreement between duplicate records | trust GHSA; merge ranges | 31% of PYSEC/GHSA pairs give different ranges. Picking hides real uncertainty; a merged range is a claim neither source makes. The user decides with both in view. |
| Exact-ID path before vector search | bigger embedding model; reranker | IDs are strings, not meanings. Experiments 3 (reranker) and 4 (`bge-m3`) were reverted: recall@20 was already 1.00, so nothing was left to rerank. |
| Local 8B model | Claude through the API | $0, and repeatable at temperature 0. About $140 per full eval run on a frontier API, and Phase 3 needed eight to ten runs. The provider is one config field, so a frontier comparison stays possible. |
| One Postgres for vectors, text and ranges | a vector DB plus a relational DB | 75k chunks is small for pgvector, and the package filter and version checks are SQL joins against the same rows. |
| Keep duplicates as separate rows | merge at ingest | Merging loses which source said what, and §5's disagreement policy needs both. |

## 6. Evaluation

The eval came before any improvement and decides every change.

- **2,000 auto-graded questions** generated from the data, 500 each: CWE of a named CVE, a
  version inside a range, a version outside it, and advisories below a version. Each has one
  checkable answer; questions are skipped when duplicates disagree or a range is open-ended.
- **249 open-ended questions** (explain, recent, unanswerable) graded 1–5 by a local LLM judge
  on correctness, faithfulness and citation. The judge was calibrated against hand grades (within
  one point at least 85% of the time); the harness enforces the rubric's fixed scores for
  declines instead of trusting the judge.
- **Hallucination check** in code: cited IDs that don't exist, or exist but weren't shown, and
  versions not found in the sources.
- **Process.** Each experiment wrote its hypothesis and keep rule before running, then ran the
  full suite (about 2 hours on the PC); the reranker and embedding experiments were decided on
  retrieval alone, which needs no model. Four were kept and three reverted. Run files are never
  edited; corrections go in the log.

Result, baseline → v0.1: recall@5 0.17 → 0.98, exact 0.08 → 0.93, judge correctness 2.18 → 4.92,
answers with a hallucinated ID or version 0.3% → 0.1%.

## 7. The triage agent

`qwen3:8b` with Ollama tool calling, capped at 30 calls. The tools are plain, unit-tested
functions over the same database: `parse_manifest` (lockfiles and pinned requirements),
`osv_query` (all dependencies in two SQL queries), `kev_lookup`, `epss_lookup`, and
`submit_triage`. Design points:

- **Tools hold the state.** Findings get short IDs (F1, F2…), so the model passes IDs, not
  dependency lists, and results stay inside the context window (at most 40 findings listed).
- **Code checks the model's claims.** `submit_triage` rejects a reason that claims exploitation
  for a finding not in KEV, or quotes a score that isn't the finding's own, and sends it back
  once. Dev-only dependencies can't be ranked "fix now".
- **Constrained output as a fallback.** When the model's tool call can't be parsed, it is asked
  once for the arguments as JSON under a schema that bounds their size.

On 20 hand-labelled repos it agrees with the labelled top 5 at 0.49, against osv-scanner's 0.41,
with 8 false positives to its 26. A plain sort of the same signals scores 0.68; the agent doesn't
yet beat a good heuristic.

## 8. Operations

- **CI.** A hosted job runs lint and tests on every push. Pull requests that touch the pipeline
  run 200 fixed questions on a self-hosted runner (the Mac, using the PC's GPU) and fail if
  correctness or recall@5 falls more than 2 points below `main`'s stored scores. Two runs on
  unchanged code gave identical answers; a PR that disabled the exact-ID path fell from 0.99 to
  0.67 recall and failed. After a merge that touches the pipeline, the full suite reruns and
  commits `main`'s new scores.
- **Demo.** Docker Compose on the PC (Postgres, API, Phoenix) with Tailscale Funnel for HTTPS.
  Every port is bound to localhost. Limits: one question on the GPU at a time with four queued,
  3 a minute and 30 a day per visitor, and a daily token cap that applies only to a paid
  provider.
- **Tracing.** OpenTelemetry spans per request (retrieve with the advisory IDs and scores,
  version check, generate with tokens), in OpenInference format, to a self-hosted Phoenix. Off
  unless an endpoint is set, so evals are unaffected.

## 9. Failure modes

| failure | handling |
|---|---|
| Question phrased outside the version parser's patterns | No check; the model answers from the ranges and can be wrong. Known gap, first on the list. |
| Duplicate records disagree | The check says so and lists each record's verdict. Not covered by the eval. |
| Open-ended range (no fix yet) | Every later version counts as affected, which is what the advisory says. GHSA's "last known affected" hint is stored but not used yet; the eval skips these questions. |
| Ollama down or the PC off | `/ask` returns 502 with the reason; the demo is down with it. |
| Model ignores the check or retypes an ID | Measured by the hallucination check (0.1% of answers). |
| Stale data | Snapshots are refreshed by hand (`make data`); there is no scheduled ingest. |

## 10. At larger scale

- **Throughput** is bounded by one GPU at about 2 s an answer. Serving more users needs a batching
  server (vLLM) or an API model; the config already switches provider, and the token cap exists
  for that case.
- **Data.** pgvector with HNSW is comfortable well past 75k chunks; ingest is incremental by
  `modified`. More ecosystems mostly need version comparison rules (Maven, Go and so on).
- **Freshness.** A scheduled ingest plus re-embedding of changed advisories only, and an eval
  set that is regenerated against each snapshot.
- **Next.** A broader question parser with eval questions in natural phrasing, a graded set for
  the disagreement path, and giving the agent the heuristic's ranking to improve on.
