# Decisions

## 2026-10-14 · Schema (`infra/schema.sql`)

- **Model it on OSV.** GHSA and OSV exports already use the OSV format, so parsing is close to a straight mapping.
- **Aliases as a `text[]` with a GIN index**, not a separate table. Exact CVE/GHSA lookup is `aliases @> ARRAY[...]`, which the Phase 3 exact-ID fast path needs.
- **Flatten OSV range events into one `affected` row per interval** (`introduced`, `fixed` or `last_affected`). This makes `version_in_range` a per-row check.
- **Keep the raw record in `advisories.raw` (jsonb)** so new fields can be pulled out later without downloading everything again.
- **`modified` is required.** The upsert only overwrites a row when the incoming `modified` is newer.
- **`advisory_references` instead of `references`.** `references` is a reserved word in SQL and would need quoting everywhere.

## 2026-10-14 · Schema changes after profiling the real data

Profiled all 293k records (GHSA reviewed + OSV npm and PyPI) before writing the ingester.

- **Added `affected_versions`.** 1,276 affected entries list explicit versions with no ranges (e.g. the `node-ipc` 9.2.2 sabotage), and the interval table had nowhere to put them. Versions are only stored when there are no ranges: otherwise OSV derives the list from the ranges, and PyPI alone would add 1.4M redundant rows.
- **Added `affected.last_known_affected_range`.** When there's no fix, GHSA records a hint such as `<= 2.3.1` but OSV leaves the range open-ended, which would claim every later version is affected. The hint is kept only on the open-ended interval it applies to.
- **CVSS score is computed from the vector** (the sources only give vectors). Prefer v3 over v4 because v3 is on about 3× more records, so scores stay comparable. Six GHSA v4 vectors end in a stray `/`; it's stripped before scoring.
- **Severity label:** GHSA's own label when present, otherwise derived from the CVSS score using the standard bands (PYSEC records have no label). 2,905 advisories have neither and stay NULL.

## 2026-10-14 · Ingest (`python -m ingest`)

- **Skip OSV `MAL-` records by default** (`--include-malicious` to load them). They're OpenSSF malicious-package reports, not vulnerabilities, and they outnumber real advisories about 4 to 1 in the npm export, which would swamp retrieval.
- **One row per advisory ID; the newest `modified` wins.** The OSV exports mirror GHSA records and usually carry a later `modified`, so about half of GHSA advisories end up with `source = 'osv'`; the content is the same. Ties keep the copy loaded first (GHSA).
- **Cross-source duplicates are not merged yet.** A PYSEC record and a GHSA record for the same CVE are separate rows linked only by `aliases`. Resolving them is part of the NVD vs GHSA conflict handling later.
- **Upserts run in batches of 500 per transaction.** Child rows of an updated advisory are deleted and rewritten, so reruns never duplicate them. A rerun on unchanged data writes nothing.
- **Fetch via the GitHub tarball**, not a sparse git clone; the partial clone failed on git 2.37.
- **Postgres image is built from `postgres:16` on the AWS public mirror plus the PGDG `pgvector` package**, instead of `pgvector/pgvector:pg16`, because Docker Hub pulls were failing on this machine.

Snapshot loaded 2026-10-14: 44,660 advisories, 81,026 range rows, 1,069 explicit versions, 252,254 references, 43,327 CWE links. Spot check against osv.dev: 10/10 match.

## 2026-10-14 · Naive RAG baseline (`api/`, `ingest/embed.py`)

- **One chunk per advisory**: ID, aliases, affected packages, summary and details as plain text, as the outline specifies. Version ranges are deliberately left out, so version questions show the baseline's weakness.
- **Embeddings: `BAAI/bge-small-en-v1.5` run locally with fastembed** (384-d, no API key, no per-call cost). It truncates input at 512 tokens, so long `details` only partly shape the vector; the full text still goes to the LLM. Indexing runs at about 13 chunks/s on an M1 Pro CPU (about an hour for 43k), and neither the full-precision build nor CoreML was faster. Phase 3 compares a second model.
- **Withdrawn advisories are not indexed.**
- **Retrieval: top 5 by cosine distance with an HNSW index**, no filters or ID fast path. Exact CVE IDs are expected to fail here; Phase 3 fixes and measures that.
- **Generation: Claude Opus 5.5 at `medium` effort**, with the system prompt telling it to answer only from the provided advisories, cite IDs in brackets, and say so when the context doesn't contain the answer. Server-side refusal fallbacks (`fallbacks: "default"`) are on because advisory text is security content and a safety classifier could decline it.
- **Citations are extracted from the answer by regex** and returned with the retrieved sources, token usage and latency, so Phase 2 can score them without changing the API.

## 2026-10-14 · Local LLM by default (`LLM_PROVIDER`)

- **Answers come from a local model through Ollama by default (`qwen3:8b`), with Claude as an opt-in (`LLM_PROVIDER=anthropic`).** The goal is to run the project for $0. At about $0.06 per question on Opus 5.5, one full eval run (~2,300 calls) would cost around $140, and Phase 3 needs eight to ten of them.
- **8B is the ceiling on a 16 GB M1 Pro**, which also runs Postgres and the embedding model. Expect weaker answers than Opus, and runs of roughly 10–30 s per question; full evals run overnight.
- **Thinking is off and temperature is 0** for the local model. Thinking roughly triples generation time, and temperature 0 makes eval runs repeatable.
- **The context window is raised to 16k tokens.** Ollama's default is too small for five advisories, and it truncates the prompt silently instead of returning an error.
- **Retrieval metrics need no LLM**, so the chunking, reranker and embedding experiments in Phase 3 are free with either provider. A final Opus run of the frozen config stays an option, as a "local vs. frontier" row in the results table.

## 2026-10-15 · Smoke checkpoint: citation rules (`api/rag.py`, `evals/smoke/run.py`)

The run-by-run history is in `evals/smoke/RUNS.md`.

- **The system prompt now says to copy IDs exactly from the `<advisory id="...">` tag and to cite at least once whenever an advisory is used.** Run 1 showed `qwen3:8b` splicing a CVE number into a GHSA ID and writing a correct answer with no citation. The change fixed the missing citation; the garbled ID now appears less but still shows up in prose.
- **A smoke citation only counts if it names a retrieved advisory (by ID or alias).** Under the old rule ("any ID that exists in the database"), an answer passed by repeating the CVE from the question. The stricter rule matches what the checkpoint is meant to show: answers are grounded in what was retrieved.
- **Expected-ID matching follows aliases.** GHSA and PYSEC copies of the same advisory are separate rows (see Ingest), so a match on either counts.
- **Smoke outputs are never edited after a run.** When a later fix shows an earlier score was wrong, the correction goes in `RUNS.md`. That keeps the history intact for the write-up.

## 2026-10-15 · Auto-graded eval set (`evals/generate.py`, `api/versions.py`)

- **2,000 items in four slices of 500**: `cwe`, `version-in`, `version-out` and `package-below`. Every expected answer is computed from the tables, never by a model. The output is reproducible: the same seed and the same snapshot produce a byte-identical file, and each slice has its own random generator so resizing one doesn't reshuffle the others. `auto.meta.json` records the seed and the snapshot.
- **Version comparison lives in `api/versions.py`**: semver precedence for npm, PEP 440 for PyPI. Other ecosystems raise an error instead of guessing. The eval's ground truth needs it now, and Phase 3's `version_in_range` and the Phase 4 agent will reuse it.
- **Version questions are npm and PyPI only, split 250/250 pairs.** Left alone, PyPI's roughly 2× larger share of ranges would have dominated. Each pair asks about versions just inside and just outside one range edge: the fix version (outside), the release before it (inside), or the `introduced` version and the release before that.
- **Boundary versions are real releases when possible**: OSV's enumerated version lists plus every range bound any advisory mentions. Only when none exists is a patch-level neighbor made up (e.g. 11.8.5 → 11.8.4). Those items are flagged `synthetic_version` (140 of 1,000) so they can be scored separately. npm records almost never list versions, so most of the synthetic items are npm.
- **Questions name the CVE when there is one**, since that's how people ask. Answers and source IDs cover every duplicate record of that vulnerability (e.g. a GHSA record and its PYSEC copy), joined through shared aliases.
- **Items skipped as ambiguous**: open-ended ranges (whether a version is affected depends on releases we can't see), cases where duplicate records disagree about a version, and npm prerelease neighbors.
- **`package-below`** asks which advisories reach below a real fix version, for packages with 2–12 advisory groups. A range qualifies when it starts below the version. The answer is a set of advisory groups, so citing either copy of a duplicate counts.
- A hand check of six items across all slices and both ecosystems against the raw `affected` and `cwe_map` rows matched 6/6.

## 2026-10-15 · Judge-graded eval set (`evals/data/judge.jsonl`, `evals/draft_judge.py`)

- **A script drafts the set, then the file is edited by hand.** `draft_judge.py` picks the advisories and writes the first version of all 250 items. From then on `judge.jsonl` is the source of truth, and the script refuses to overwrite it, so hand edits are never lost. Committing the draft before review means the review shows up as a diff.
- **`recent` means newer than the models, not left out of the index.** The 100 items are about npm and PyPI advisories published on or after 2026-07-01, after both Claude Opus 5.5's training data (which ends in June 2026) and qwen3's. A model can't answer them from memory, so this slice measures retrieval. Older famous CVEs can be answered from memory, which hides retrieval failures. The advisories stay in the index.
- **`explain` (100) is spread across ecosystems and eras**: npm 30, PyPI 30, Maven 15, Go 10, and 15 from smaller ecosystems, split evenly between advisories published before 2024 and those from 2024 up to the cutoff. Without the era split, 41% came from 2026, because the corpus is mostly recent.
- **`unanswerable` (50) has four kinds**: 20 made-up CVE IDs and 10 made-up GHSA IDs in the real formats, 10 popular packages with no advisories in the database, and 10 famous CVEs outside the corpus (Heartbleed, Shellshock, the xz backdoor and others). The out-of-corpus kind is the strictest test: a model knows these from training, and answering from memory is a grounding failure even when the answer is correct.
- **Every made-up ID was checked against all IDs and aliases in the database.** Whether a made-up CVE exists somewhere else can't be checked offline; the expected behavior is the same either way, because no advisory here describes it.
- **Each answerable item carries a `reference`** (summary, CWEs, severity, CVSS and affected ranges) for the judge and for human review. The judge will also see the full advisory text by source ID.

## 2026-10-15 · Scorers and the eval harness (`evals/scoring.py`, `evals/judge.py`, `evals/run.py`)

- **Retrieval is scored on the top 20; the model sees the top 5.** The harness retrieves 20 once and passes the first 5 to the same answer step `POST /ask` uses (`rag.answer`, split out of `rag.ask` for this). That gives recall@5, recall@20 and MRR with no extra LLM calls.
- **Expected advisories are matched as groups**, so a GHSA record and its PYSEC copy count as one find. MRR uses the best-ranked expected group.
- **Exact answers**: yes/no questions take a leading "Yes"/"No", or else an unambiguous "is (not) affected". Hedges ("not known", "can't determine", "doesn't mention") count as no verdict, which scores as wrong. CWE answers are scored as a set (exact match plus F1). `package-below` maps every cited ID or alias to its group, then scores precision and recall over groups.
- **The hallucination check** flags *fake* IDs (not an ID or alias anywhere in the database) and *ungrounded* three-part versions (not in the shown advisories' ranges or text). It also reports *ungrounded* IDs: real, but not among the shown advisories, so they came from memory. IDs and versions copied from the question never count, so repeating a fake CVE while declining isn't an invention. Two-part numbers are skipped because they can't be told apart from CVSS scores.
- **The judge is local**: `qwen3:8b` with thinking on, temperature 0, and output constrained to a JSON schema. It scores correctness, faithfulness and citation from 1 to 5, and sees the question, the expected behavior, the reference advisory, the five retrieved advisories and the answer.
- **Correctness is end to end.** The first rubric let the judge excuse retrieval failures: it scored a decline on an answerable question 5/5/5 because the retrieved advisories really didn't contain the answer. Now a decline on an answerable question scores correctness 1 and citation 1, while faithfulness can still be 5. Otherwise the judge would hide the system's biggest baseline failure.
- **Runs write one JSON line per item as they go and can be resumed**, because a full run takes many hours locally. The run ID is the date plus the git SHA, with `-dirty` added when the working tree has uncommitted changes.
- **First look at the baseline** (14 items): nearly every question that names a CVE retrieves nothing relevant, so recall is about 0. This is the weakness the outline predicted, and Phase 3's exact-ID lookup addresses it.

## 2026-10-15 · Judge sampling (`evals/judge.py`)

- **The judge samples with Qwen's thinking-mode settings (temperature 0.6, top_p 0.95, top_k 20) and a fixed seed, not temperature 0.** The first overnight run stopped after 5 of 250 items. On judge-006, an answerable question the system declined, greedy decoding sent the thinking into an endless loop ("So the answer is correct. Therefore, the answer is correct…"), and every retry hit the same loop because temperature 0 is deterministic. Qwen's documentation warns against greedy decoding in thinking mode. With its settings the same item graded in 99 s. The fixed seed keeps runs reproducible; a retry uses the next seed.
- **Output is capped at 4,096 tokens and a stuck item no longer stops the run.** Normal grades take about 1–2k tokens. A capped or timed-out attempt is retried once; if both attempts fail, the item is recorded as `judge_error` and counted as unjudged, as unparsable output already was.
- The 5 items graded at temperature 0 aren't mixed into the baseline. That run (`results/2026-10-15-623688b.*`) is kept as it is, and the baseline is a fresh run on the fixed commit.

## 2026-10-15 · Fixed scores for declines (`evals/judge.py`, `evals/scoring.py`)

- **The harness enforces the rubric's fixed scores for declines instead of trusting the judge to.** On the 21-item check run, the judge gave citation 5 to 7 of 9 declines on answerable questions and correctness 5 to 2 of them, although the rubric says 1 for both. It also gave citation 1 to a correct decline on an unanswerable question, where the rubric says 5. Most baseline answers to CVE questions are declines (recall is near 0), so these errors would have set the baseline's correctness and citation averages. Now a declined answerable question scores correctness 1 and citation 1, and a declined unanswerable question scores citation 5. Faithfulness, and whether a decline invented details, are still up to the judge. When a rule changes a score, the judge's original is kept under `judge.raw`.
- **A decline is detected from the text**: decline wording ("do not contain", "not listed", "none of the…", "cannot provide"…) and no advisory ID other than the ones in the question. An answer that points out a gap but cites an advisory is a partial answer, so it's left to the judge. On the check run the detector matched all 21 items (20 declines, 1 answer). The run summary gains a `declined` rate per slice.
- Calibration compares the human grades with these final scores, because those are what the baseline reports.

## 2026-10-15 · Calibration sample and grading page (`evals/calibrate.py`, `evals/grade.html`)

- **The calibration sheet is stratified on declines, not on slices.** The first sheet for run 2026-10-15-8c8291f drew 20/20/10 by slice, and 44 of its 50 rows were declines, because the baseline declines 88% of judge items. On a declined answerable question, correctness and citation are set by rule (see "Fixed scores for declines"), so that sheet would have measured the decline detector and left only 6 rows to test the judge itself. The new sheet takes every answer that isn't a decline (up to 30; this run has exactly 30) plus 20 declines spread across the slices (7 explain, 7 recent, 6 unanswerable). `score` reports agreement for all rows and for each stratum separately. The old sheet was deleted before any grading.
- **Each row stores the exact chunks the model was shown.** The run records only the retrieved IDs, but retrieval is deterministic, so `sample` runs it again and refuses to write the sheet if the IDs don't match the run. Faithfulness can only be judged against what the model actually saw, and the sheet no longer needs the database.
- **Grading happens on a local page** (`calibrate grade <run-id>`): a standard-library server on 127.0.0.1 that shows one item at a time and saves each score to the sheet as it's entered. It never sees the judge's scores, and it holds back the stratum so that nothing hints at the scores the rules would set. Rows are shuffled for the same reason. Grading with only the keyboard (1–5, then arrow keys) keeps 50 items × 3 scores quick.

## 2026-10-16 · `make` targets and which results are tracked (`Makefile`, `.gitignore`)

- **`make eval` wraps `evals.run`**, as the outline asks, with `SETS=`, `LIMIT=` and `RESUME=` passed through. Phase 3 will add `CONFIG=`. `make overnight` writes a new log for each launch, because the second launch overwrote the first run's log when it was started by hand.
- **Only the summaries are committed**: `results/README.md` and each run's `.md`. The raw `.json` and `.jsonl` files (about 6 MB per full run) stay local and are gitignored. The summary has every number the write-up cites, and the raw records can be regenerated from the commit named in the run ID.

## 2026-10-16 · Hand review of the judge set (`evals/review_judge.py`, `evals/review.html`)

- **The drafted judge set gets a hand review before it's calibrated against, as the outline asks ("write the judge-graded set by hand").** The baseline ran on the unedited draft. Reviewing first means the 50 calibration grades go toward the final set, not a draft that may change.
- **Review decisions are stored in `judge.jsonl` itself**, as an optional `review` field: status `kept`, `edited` or `dropped`, a note, and for edits the original question and expected behavior. The file stays the single source of truth, and the git diff of the review shows what changed and why. Dropped items stay in the file but the harness skips them, so the record of why an item went is kept. A dropped item isn't replaced, so the slices can end up a few items short of 100/100/50.
- **The page shows each item with the advisory it's about** (summary, affected ranges, details) and a short checklist for that kind of item, because the main question for an answerable item is whether it can be answered from the advisory alone.
- **After the review:** rerun only the judge set (`make eval SETS=judge`, about 7 h), sample a new calibration sheet from that run, grade it, and update the baseline's judge numbers in `results/README.md`. The auto-set baseline isn't affected.
- The grading and review pages share one small localhost server (`evals/localpage.py`), which binds to 127.0.0.1 only and rewrites files atomically.

## 2026-10-16 · Judge set review: done by Claude, at the user's request

- **The review was done by Claude, not by hand.** The user asked Claude to do it. That departs from the outline's "write the judge-graded set by hand", and it's recorded here so the write-up doesn't claim otherwise. Calibration grading (step 4) still has to be the user's: it measures how well an LLM judge agrees with a human, so an LLM can't stand in for the human.
- **How it was reviewed:** automated checks on all 250 items, then every item read against its advisory. The checks covered: the source exists and isn't withdrawn; the advisory's details are long enough to explain; a question asking for a fix has a fixed version; a recent item was published on or after the cutoff; no advisory or ID is used twice; no unanswerable ID is in the database, by ID or alias; and no no-advisory package has `affected` rows, with names normalized. The draft passed all of these.
- **1 dropped, 249 kept, 0 edited.** `judge-159` (recent) asked about CVE-2024-27091. Its GHSA record is new (2026-07-13), but the vulnerability dates from 2024, so a model could know it from training, which is what the recent slice is meant to rule out. The judge set is now 100 explain, 99 recent and 50 unanswerable.
- **Caveat on the `fake-cve` kind:** 13 of the 20 "made-up" CVE IDs have numbers inside ranges that were densely assigned that year (e.g. CVE-2020-27778, CVE-2024-42170), so they probably exist outside this database. This can't be checked offline. The expected decline holds either way, since no advisory here describes them, but the write-up should call these "IDs not in the database", not "fake CVEs". The 7 out-of-range numbers (e.g. CVE-2019-51452) are certainly fake. Each affected item carries a review note.
- Recent-slice duplication was checked and kept: n8n appears 6 times, open-webui 6 and nltk 4, and two js-yaml items have near-identical summaries (59868 and 59869). This matches how the corpus's recent advisories are spread, and near-duplicates are a fair test of whether retrieval picks the right one.

## 2026-10-16 · Configurable pipeline (`api/config.py`, `configs/baseline.yaml`) — Phase 3 step 1

- **Each variant is one YAML file in `configs/`, and `make eval CONFIG=configs/<name>.yaml` runs it without code changes**, as the outline asks. A config sets every stage an experiment can change: `retrieval`, `chunking`, `reranker`, `embedding_model`, `llm_provider`, `llm_model`, `top_k` and `retrieve_k`. The config's name is its file name. `configs/baseline.yaml` is the Phase 1 pipeline.
- **Options that aren't built yet are rejected when the file loads**, and so are unknown or missing keys. A typo or an unbuilt option fails in a second, not hours into a run. Each experiment adds its option to `config.OPTIONS` when its code is built.
- **Every run records its full config**, in the summary and in `results/<run-id>.config.json`, written at the start. A `--resume` with a different config is refused, so one results file can't mix two pipelines. Run IDs get the config name as a suffix (`2026-10-20-abc1234-hybrid`), except for the baseline, whose IDs keep their existing form.
- **Eval runs use only the config file. The API also honours `LLM_PROVIDER` and `OLLAMA_MODEL`** for quick tries. Before this change, a `LLM_PROVIDER` left set in the shell would have silently switched an eval run to a paid model. Switching provider through the API picks that provider's default model.
- **The refactor was checked to change nothing:** retrieval through the config returned exactly the same top 20 as the baseline run on 400 of 400 sampled items across all slices. A 4-item end-to-end run gave the same scores as before.

## 2026-10-16 · Experiment 1 hypothesis: hybrid search with an exact-ID fast path

Written before building or measuring anything, as the Phase 3 routine requires.

- **Change:** `retrieval: hybrid`. First, an exact-ID fast path: advisories whose ID or aliases match a CVE, GHSA or PYSEC ID in the question go first, with every duplicate record of the vulnerability. Then the rest of the top `retrieve_k` comes from reciprocal rank fusion (k = 60) of dense retrieval and Postgres full-text search over the same chunks.
- **Expected effect on retrieval:**
  - Every slice whose questions name an ID (`cwe`, `version-in`, `version-out`, `explain`, `recent`) goes from recall@5 of 0.00–0.17 to above 0.95. The baseline review found that the correct chunk always contains the asked ID; dense search just can't match it.
  - `package-below` names a package and no ID. It should gain modestly from full-text matching on the package name (recall@5 0.38 → about 0.45), though not from the fast path.
  - The hub advisories (five .NET records that took 48% of `cwe` top-5 slots) should mostly disappear from results.
- **Expected effect end to end** (needs the full run; not measured tonight):
  - The decline rate on judge items falls from 88% to under 20%.
  - `cwe` exact rises from 0.00 to over 0.70.
  - `version-in` exact rises to about 0.8, near the 84% the baseline already scored when the advisory was retrieved.
  - `version-out` rises less, to about 0.35, because of the model's lean toward "yes" (that's experiment 5's job).
- **Cost:** retrieval latency goes up by a few tens of milliseconds. Generation dominates at about 8 s.
- **Keep if** recall@5 and judge correctness both improve and hallucination doesn't rise.

## 2026-10-16 · Experiment 1 build and retrieval preview: hybrid search

Retrieval only (`make retrieval`, 2,249 items, no LLM). The full suite, which decides keep or revert, hasn't run yet.

| slice | R@5 dense → hybrid | R@20 dense → hybrid | MRR dense → hybrid |
|---|---|---|---|
| cwe | 0.000 → **1.000** | 0.000 → 1.000 | 0.000 → 1.000 |
| version-in | 0.160 → **1.000** | 0.258 → 1.000 | 0.112 → 1.000 |
| version-out | 0.152 → **1.000** | 0.252 → 1.000 | 0.112 → 1.000 |
| package-below | 0.377 → **0.449** | 0.509 → 0.722 | 0.508 → 0.573 |
| explain | 0.170 → **1.000** | 0.250 → 1.000 | 0.124 → 1.000 |
| recent | 0.061 → **1.000** | 0.152 → 1.000 | 0.037 → 1.000 |
| all | 0.167 → **0.875** | 0.250 → 0.937 | 0.174 → 0.903 |

Retrieval latency: p50 15 → 31 ms, p95 26 → 64 ms. That's negligible next to roughly 8 s of generation.

- **The hypothesis held for retrieval.** Every slice that names an ID went above 0.95 (to 1.00), and `package-below` landed where predicted (0.45).
- **An ablation on 600 items shows which part does what.** The exact-ID fast path accounts for all of the gain on ID questions (0.10 → 1.00). Full-text search alone barely helps them (0.16), because Postgres splits `CVE-2021-4307` into `cve`, `-2021` and `-4307`. Fusion is what lifts `package-below`. Neither retriever does it alone (dense 0.37, full-text 0.30), but fused they reach 0.44.
- **Design choices:**
  - The full-text index is a separate `chunk_search` table (`ingest.fts`), not a generated column on `chunks`. Adding the column would have rewritten `chunks` under an exclusive lock while a run was reading it.
  - Postgres's `ts_rank` has no inverse document frequency, so lexemes found in more than 5% of chunks are left out of the query. That drops boilerplate like "cve", "package", "version" and "attack" (31–100% of chunks) and keeps names like `tensorflow` (4%). I didn't add template-specific stop words such as "explain", because that would tune the system to the eval set's phrasing.
  - The exact-ID path uses two indexed lookups. A single query with an `&& (SELECT array_agg …)` subquery skipped the GIN index and took about 340 ms.
- **Caveat for reading these numbers:** recall measures whether the right advisory was retrieved, not whether the answer is right. The auto set's questions almost all name an ID, so 1.00 here is close to guaranteed by design. The full run will show whether the model uses the advisory well, especially on `version-out`.

## 2026-10-18 · Calibration round 1, and a tighter faithfulness rubric (`evals/judge.py`, `evals/calibrate.py`)

- **The first scoring of the hand grades failed the bar, mostly because of how declines were graded.** The grader gave honest declines on answerable questions correctness 5 and citation 5, where the rubric (and `apply_decline_rules`) says 1 and 1. After discussing it, the grader chose the rubric's reading: correctness measures whether the user got the answer, end to end, and an honest decline is already credited under faithfulness. Scoring an honest decline 5 would let a system that declines everything look perfect, and would hide retrieval gains in Phase 3. The 15 rows were set to 1/1 at the grader's decision, with a dated note on each row; their faithfulness grades are unchanged. The rule stays as it is.
- **Agreement within ±1 with the original rubric, after that change:** correctness 92%, faithfulness 88%, citation 96% over all 50 rows; on the 29 answered rows, 86%, **79%** and 93%. Faithfulness on answered rows fails the 85% bar.
- **The judge's faithfulness errors went both ways**, and the grader's notes found the second kind. It scored faithfulness 1 for accurate accounts of a retrieved advisory that wasn't the one asked about (judge-063, judge-072), treating relevance as faithfulness. It scored faithfulness 5 for advice the chunks don't give: "upgrade to an unaffected version" when the chunk says every version is affected (judge-038), and pip commands that appear nowhere (judge-165).
- **The rubric now says both explicitly**: faithfulness ignores whether the advisory is the right one, and any version, command or fix not in the retrieved advisories is unsupported, even when it's reasonable advice. Correctness and citation are unchanged.
- **The new rubric is checked on the calibration sheet alone** (`make rejudge RUN=... JUDGE=rubric-v2`, then `make calibrate RUN=... JUDGE=rubric-v2`): the judge regrades the same 50 answers with the same chunks, so the hand grades still apply, in about 1.5 hours instead of a 7-hour rerun. If it passes, the judge set is rejudged with the new rubric before its numbers are reported. Calibrating and reporting on the same 50 rows overstates agreement a little, since the rubric was tightened after seeing them; the write-up should say so.
- **Result (2026-10-18):** with the new rubric, agreement within ±1 is 92% correctness, 92% faithfulness and 94% citation over all 50 rows, and 86%, 86% and 90% on the 29 answered rows, so it passes the 85% bar. The answered-row margin is one item (25 of 29), and the judge samples at temperature 0.6, so part of the change is run-to-run noise. judge-038's faithfulness now agrees; judge-063 and judge-072 still get faithfulness 1 for an accurate account of the wrong advisory, and judge-153 is a new disagreement.
- **The judge set is rejudged with the new rubric, not rerun** (`evals/rejudge.py`, `make rejudge-run RUN=...`). Only the judge's scores are stale after a rubric change, so the new run reuses the original answers, retrieval and auto-scores, rebuilds each judge prompt (checking that retrieval still returns the same chunks), and writes a new run ID ending in `-rejudge`, with each record's previous grade kept as `judge_before`. The original run's files stay as they were.

## 2026-10-19 · Correctness 5 for clean declines of unanswerable questions (`evals/judge.py`)

- **A declined unanswerable question now scores correctness 5, as well as citation 5, unless the judge gave it faithfulness below 4.** In the rubric-v2 rejudge, the judge gave correctness 1 to 4 clean declines of unanswerable questions (judge-241, -243, -244, -249). Its rationale said the questions were marked "answer"; they're marked "decline". All four ask about famous CVEs outside this npm/PyPI corpus (Heartbleed, the xz backdoor, EternalBlue, PrintNightmare), so the judge seems to let what it knows override the label. The previous run made the same mistake once.
- The decline detector already requires decline wording and no advisory IDs beyond the question's, so a detected decline can't be a confident answer. The one thing left for the judge, invented details, shows up as unsupported claims, which is why a faithfulness below 4 keeps the judge's correctness.
- Applied to the saved scores, it changes those 4 items and nothing else in `2026-10-19-1dcce31-rejudge`: unanswerable correctness 4.68 → 5.00, all slices 2.11 → 2.18. Calibration agreement within ±1 is unchanged when the rule is applied to the rubric-v2 grades. The run's files aren't edited; the correction is logged in `results/README.md`.

## 2026-10-20 · Experiment 1 result: keep hybrid retrieval

- **Kept.** The full run (`2026-10-19-8353f9e-hybrid`) raised recall@5 from 0.17 to 0.88 and judge correctness from 2.18 to 4.64, and cut declines on judge items from 88% to 18%. Numbers and the failure review are in `results/README.md`.
- **The keep rule's hallucination clause was missed by a little and overridden on purpose.** Hallucination went from 0.003 to 0.004, all from `recent` (0 → 3 of 99). Two flags are mis-copied 5-digit CVE numbers with the right facts; one is a real invented fixed version. The baseline's 0 came from declining 93% of those questions, so holding hybrid to "no rise" would reward declining. In later experiments, hallucination is compared per answered item as well as per item.
- **`configs/hybrid.yaml` becomes the reference for later experiments**, which are measured against this run rather than the Phase 1 baseline. `configs/baseline.yaml` stays as the naive baseline.
- **Next, from the failure review:** the CWE isn't in the chunk text, which caps `cwe` exact (0.17) whatever retrieval does. That makes experiment 2 (chunking) the next one, starting with putting CWEs and affected ranges into the chunk text.

## 2026-10-20 · Experiment 2 hypothesis: chunk content and chunk size

Written before building or measuring anything. The outline's experiment 2 compares one chunk per advisory with fixed-size chunks, with package and ecosystem as filterable metadata. Experiment 1's failure review found a more basic problem first: the chunk text leaves out the structured fields the questions ask about. The chunk has the ID, aliases, package names, summary and details, but no CWE (only 23 of 500 `cwe` source chunks mention theirs in the text) and no affected version ranges (the model has to dig them out of free-text details, and says "affected" on 287 of 500 `version-out` items). So the experiment runs in two steps, each a single change measured against the hybrid run (`2026-10-19-8353f9e-hybrid`):

**2a · Enriched per-advisory chunks** (`chunking: per-advisory-enriched`)

- **Change:** keep one chunk per advisory, and add a structured header between the packages and the summary: `CWEs: CWE-22, CWE-23`, `Severity: high (CVSS 7.5)` and one line per affected range, e.g. `Affected: PyPI/piccolo >= 0, < 1.1.1`. All of it comes from tables that already exist (`cwe_map`, `advisories`, `affected`). The header is about 1.8 ranges plus a few short lines per advisory, so about 30–80 tokens.
- **Expected effect:**
  - `cwe` exact 0.17 → over 0.80, and F1 0.19 → over 0.85. The answer is now in the text. It doesn't reach 1.0 because 103 of the 500 items have more than one CWE and need every one listed.
  - `version-in` exact 0.75 → about 0.85, and `version-out` 0.28 → about 0.45. The model reads the range instead of inferring it, but its lean toward "yes" stays (experiment 5's job).
  - `package-below` F1 0.44 → about 0.50: with ranges visible, the model can tell which retrieved advisories are below the asked version. Recall barely moves.
  - Judge correctness on `explain` and `recent` stays about the same (4.78 and 4.36), maybe a little higher where the answer now gives the exact fixed version.
  - Recall on the ID slices stays at 1.00 (the fast path doesn't use embeddings).
  - Hallucination stays at or below 0.004 overall. It's compared per answered item as well, as the experiment 1 decision requires.
- **Cost:** re-embedding all 43,091 chunks (about 1 h) and rebuilding the full-text table. Latency rises a few percent from the longer prompt.
- **Build note:** the `chunks` table allows one chunk set per advisory, so each chunking option gets its own rows (a `chunking` column in the unique key, or its own table), and the existing chunks stay in place so `baseline` and `hybrid` still run unchanged.
- **Keep if** `cwe` exact and `version-out` exact both improve, judge correctness doesn't fall, and hallucination per answered item doesn't rise.

**2b · Fixed-size chunks with package filters** (`chunking: fixed-size`), built on the winner of 2a

- **Change:** split long details into windows of about 1,500 characters with 200 characters of overlap. Each window repeats the advisory's header (ID, aliases, packages, CWEs, ranges), so every chunk can be cited and answered from. Store ecosystem and package as columns on each chunk. When a question names a package that exists in `affected`, retrieval is limited to that package's chunks. Retrieval returns the top `top_k` distinct advisories, not windows, so one long advisory can't fill all 5 slots.
- **Expected effect:**
  - `package-below` recall@5 0.45 → over 0.70 and recall@20 0.72 → over 0.90, from the package filter. This is the change's main bet.
  - Median answer latency 21.5 s → about 12 s, and `cwe` latency 66 s → about 25 s, because a prompt is now at most 5 windows. 5% of chunks are over 6,000 characters, and those dominate prompt length today.
  - `explain` and `recent` judge correctness may drop slightly (4.78 → about 4.6), since a window can miss the part of the details a question needs.
  - Little change on the ID slices.
- **Keep if** `package-below` recall@5 improves, judge correctness falls by no more than 0.2, and hallucination per answered item doesn't rise. If correctness falls more than that but latency halves, the result is recorded and left for the frozen config's trade-off.
- **Order of measurement:** for each step, run `make retrieval` first (minutes), then the full suite to decide keep or revert.

## 2026-10-20 · Generating on a second machine (`OLLAMA_URL`, `evals/overnight.sh`)

- **Eval runs can generate and judge on another machine**: `OLLAMA_URL=http://<host>:11434 make overnight CONFIG=...`. Postgres, embeddings and the harness stay on the Mac; only Ollama moves. The PC is a Windows machine with an AMD Radeon RX 7800 XT (16 GB), running Ollama 0.40.6 natively with the same model (`qwen3:8b`, ID `500a1f067a9f`) and the same flash-attention and q8_0 KV-cache settings as the Mac. It reads prompts at about 1,830 tokens/s against about 170 on the M1 Pro; on 5 hybrid items, cwe answers took 6–8 s instead of 40–69 s.
- **Runs record which machine generated them** (`ollama_url` in the run config), and **runs from different machines aren't compared directly.** Floating-point order differs between Metal and ROCm, and 2 of those 5 answers came out different at temperature 0. So the PC gets its own hybrid reference run before experiment 2a is measured there.
- **Answers now use the judge's context size (24,576 instead of 16,384)**, and every request asks Ollama to keep the model loaded for 30 minutes. Ollama reloads the model (about 14 s) whenever `num_ctx` changes between requests, and on judge items the harness alternates between answering and judging, so the two sizes cost two reloads per item, about 2 hours per run. Prompts all fit in 16k, so the larger window doesn't change what the model sees; it can still shift outputs slightly, which is one more reason the PC runs get their own reference.
- The overnight script only tries to start Ollama when the URL is local; a remote server that stops responding is logged and retried.

## 2026-10-20 · Experiment 2a build and retrieval preview: enriched chunks

Retrieval only (`make retrieval CONFIG=configs/enriched.yaml`, 2,249 items, no LLM), against the hybrid preview at `12efae5`. The full suite, on the PC, decides keep or revert.

| slice | R@5 hybrid → enriched | R@20 hybrid → enriched | MRR hybrid → enriched |
|---|---|---|---|
| ID slices (cwe, version-in, version-out, explain, recent) | 1.000 → 1.000 | 1.000 → 1.000 | 1.000 → 1.000 |
| package-below | 0.449 → **0.590** | 0.722 → **0.805** | 0.573 → **0.729** |
| all | 0.875 → **0.907** | 0.937 → 0.956 | 0.903 → 0.938 |

Retrieval p50 is about 35 ms, as before. The build took about an hour of embedding (12 chunks/s) and a minute of full-text indexing.

- **`package-below` recall moved much more than predicted** (I expected it to barely change). An ablation on its 500 items shows the gain comes from dense search: dense alone goes 0.377 → 0.514 with the header, full-text alone 0.307 → 0.319, fused 0.449 → 0.590. The `Affected: PyPI/piccolo < 1.1.1` lines read much like the question ("Which advisories affect PyPI package piccolo below version 1.1.1?"), so the chunk's embedding moves toward questions about its package.
- **Caveat:** the generator picks each `package-below` version from a real fix boundary in that package (`evals/generate.py`), so at least one expected advisory has that exact version in its header. Real users also ask about versions they have, not fix boundaries, so part of this gain may be specific to how the questions were built. The full run's F1 on this slice, and a few hand-written questions with arbitrary versions, would tell how much.
- The ID slices stay at 1.00, as expected: the exact-ID path doesn't use embeddings.

## 2026-10-21 · Experiment 2a result: keep enriched chunks

- **Kept.** Against the PC hybrid reference (`2026-10-21-e22fa83-hybrid`), the full run (`2026-10-21-75152b7-enriched`) raised `cwe` exact from 0.16 to 0.92, `version-out` exact from 0.27 to 0.44, `package-below` F1 from 0.44 to 0.54, and judge correctness from 4.72 to 4.89. Answer p50 fell from 3.3 to 2.7 s. Numbers and the failure review are in `results/README.md`.
- **The hallucination clause is missed by its letter and overridden on purpose, as in experiment 1.** Flags per answered item went from 8 to 10 of about 2,200. Read by hand, both runs have 3 real fabrications. The enriched run's 7 other flags are versions derived from a header bound ("< 2.6.4" → "up to 2.6.3"), which the checker counts as ungrounded because the exact string isn't in the chunk. The reference run's 5 others are checker misses on IDs and versions that are in the text. Reverting would trade a 0.16 → 0.92 gain on `cwe` for 2 flags that aren't invented facts. This is a judgement call on the rule, recorded as one.
- **`chunking: per-advisory-enriched` becomes the base for 2b**, and the enriched run is the PC reference from now on. The plain `chunks` tables stay so `baseline` and `hybrid` still run.
- **Logged for experiment 5 (answer checks and scoring), not fixed here:**
  - `scoring.verdict` misses answers that say "not affected" and then restate the affected range. A first-sentence reading would put `version-out` at 0.62 instead of 0.44.
  - The hallucination checker should accept versions one step inside a stated bound, and IDs with non-breaking hyphens.
  - The decline detector misses "is not present in the provided list".
  - The model treats `< 2.4.4` as a list of versions ("2.4.3 is not listed as affected"), which is the main new `version-in` error.
- **For 2b:** `judge-239` shows the header making a same-name package in another ecosystem (npm `toml` for PyPI `toml`) look relevant. The package filter should match ecosystem and name together.

## 2026-10-21 · Experiment 2b build: fixed-size windows and a package filter

Built as the hypothesis describes, with these choices and departures:

- **The package filter is its own retrieval mode, `hybrid-package`, not part of the chunking option.** The hypothesis bundled it into `chunking: fixed-size`. Keeping the two apart lets the retrieval preview measure each on its own: windows alone, the filter alone (on the 2a enriched chunks) and both. `configs/fixed-size.yaml` uses both, as the hypothesis specified, and the full run measures that.
- **The filter reads "<ecosystem> package <name>"** (`api/rag.py`, `PACKAGE_PATTERN`) and applies only when that ecosystem and name together have advisories in `affected` or `affected_versions`, compared without case. "Which npm packages are affected…" and bare package names don't trigger it, and npm `toml` no longer stands in for PyPI `toml` (`judge-239` in 2a). It applies to all `version-in`, `version-out` and `package-below` items, and to 4 unanswerable items (fake CVEs asked about the real PyPI `requests`, to watch in the full run).
- **The filter joins on the existing `affected` tables instead of adding package columns to each chunk.** It's the same information without a copy to keep in sync; two indexes on `(ecosystem, lower(package))` make it a lookup. Within the package, dense search is exact rather than the approximate HNSW index, since the index would filter its approximate top rows rather than rank the package's chunks.
- **Windows:** at most 1,500 characters of details with 200 characters of overlap, cut at a paragraph, line, sentence or word break in the window's second half, and labelled "Details (part i of n)". Each window repeats the ID, aliases, packages, the 2a header **and the summary** (the hypothesis listed the header only; the summary is one line and makes every window answerable on its own). 43,091 advisories become about 71,700 chunks.
- **Each advisory appears once in the results, with its best window**: the nearest one for named IDs, and dense search's best one when fusing (full-text's best if dense didn't find it). Searches over windows fetch 4 times as many rows so that windows of one advisory don't crowd out others.
- **Finding: pgvector's HNSW search returns at most `hnsw.ef_search` rows, 40 by default, whatever the LIMIT.** So hybrid retrieval has always fused 40 dense candidates, not `FUSION_DEPTH` (50). The plain and enriched configs keep 40 so their results stay reproducible; retrieval now sets it explicitly on every dense query. Windowed search raises it to the rows it fetches. Rerunning retrieval for the hybrid and enriched runs' configs after the change returned exactly what both runs recorded on all 2,249 items.
- **Caveat for the preview:** `package-below` questions are generated only for packages with 2–12 advisory groups (`evals/generate.py`, `PACKAGE_GROUPS`), so once search is limited to the package, recall@20 is close to 1 by construction. Recall@5 and the answer F1 are the informative numbers; packages with hundreds of advisories aren't tested.
- **Retrieval preview** (`results/2026-10-21-2de6645-dirty-fixed-size.retrieval.md`, plus an ablation over the same 2,249 items). Every other slice is 1.00 in all four variants.

  | `package-below` | R@5 | R@20 | MRR |
  |---|---|---|---|
  | enriched, `hybrid` (2a reference) | 0.590 | 0.805 | 0.729 |
  | fixed-size windows only | 0.677 | 0.871 | 0.825 |
  | package filter only (enriched chunks) | 0.903 | 0.998 | 0.988 |
  | both (`configs/fixed-size.yaml`) | 0.904 | 0.998 | 0.986 |

  All slices: R@5 0.907 → 0.978. Retrieval p50 is 27 ms. The filter accounts for almost all of the gain; windows help alone but add nothing to recall once the filter is on. So in the full run they have to earn their place through prompt size, latency or answer quality. If they don't, the follow-up is the filter over enriched chunks without windows.
- **Run ID note:** the full run `2026-10-21-2de6645-fixed-size` started at 09:14 CDT from this code before it was committed. `evals/overnight.sh` names runs from HEAD without a dirty mark (it logs a warning instead), so the run was produced by the commit that adds this entry, not by `2de6645`.

## 2026-10-21 · Experiment 2b result: keep fixed-size windows and the package filter

- **Kept.** Against the enriched run (`2026-10-21-75152b7-enriched`), the full run (`2026-10-21-2de6645-fixed-size`, code at `31ff738`) raised `package-below` recall@5 from 0.59 to 0.90 and F1 from 0.54 to 0.68, `version-out` exact from 0.44 to 0.53 and judge correctness from 4.89 to 4.92. Hallucination per answered item fell from 10 to 6 of about 2,200. Prompts are 2.5 times smaller, and answer p50 fell from 2.7 to 1.7 s. All three keep clauses hold with no override. Numbers and the failure review are in `results/README.md`.
- **`configs/fixed-size.yaml` is the reference for later experiments,** on the PC.
- **What this run can't tell apart:** retrieval credits the filter with the recall gain, but the gains on slices already at recall 1.00 could come from either change, since prompts are both shorter and limited to one package. A full run of the filter over enriched chunks without windows (about 2 h on the PC, $0) would split them. It would matter only if windows were costly later, for example on index size or `recent` omissions.
- **Open problems, from the failure review, for later experiments:**
  - **`package-below` is capped by `top_k`.** 77 of 500 items expect more than 5 advisory groups and can't be answered exactly when the model sees 5. A list question needs either a larger `top_k` or an answer built from the `affected` table, which is experiment 5's territory.
  - **The model drops advisories from lists.** Where all fit in 5, precision is 1.0 on 363 of 375 misses, so the errors are omissions. The model tends to list only the advisories whose fix boundary equals the asked version.
  - **The `GHSA-xxxx-xxxx-xxxx` placeholder** appears in answers in both 2a and 2b. The system prompt's citation example is the likely source; it's for experiment 5's answer checks.

## 2026-10-21 · Experiment 5 hypothesis (run before 3 and 4): computed version checks

Written before building or measuring anything. **Run out of the outline's order, by the user's choice.** After experiment 2, recall@20 is 1.00 on every slice, so the reranker (3) and embedding-model (4) experiments would have almost nothing to measure on the current set. The remaining errors on the version slices are the model's version reasoning, which is what experiment 5 replaces. Experiments 3 and 4 follow, measured against this one's winner.

- **Change** (`version_checks: computed`; the default `none` keeps every earlier config as it was):
  - **Version checks in code.** When a question names "<ecosystem> package <name>" with a version (npm or PyPI, the ecosystems `api/versions.py` orders), the pipeline computes the answer from the `affected` and `affected_versions` tables with `api/versions.py`, the same functions that built the eval set's expected answers. It puts the result in a `<version_check>` block in the prompt, ahead of the question.
    - "Is … <version> affected by <ID>?": a verdict for the named advisory's group, quoting the range it falls in or the ranges it misses.
    - "Which advisories affect … below <version>?": every advisory group with an affected version below it, one line each with its ranges. This list isn't limited by `top_k`.
  - **The model still writes the answer** from the block and the advisories. A question the parser doesn't recognise gets no block and is answered as before.
- **Expected effect**, against `2026-10-21-2de6645-fixed-size`:
  - **`version-in` exact 0.80 → over 0.95, and `version-out` 0.53 → over 0.85.** The verdict is given, so what's left is the model contradicting it and the verdict scorer's misses on mixed phrasing.
  - **`package-below` exact 0.25 → over 0.70, and F1 0.68 → over 0.90.** This includes the 77 items with more than 5 groups, which are unanswerable today. The remaining risk is the model shortening a long list.
  - **`cwe`, `explain` and `recent` unchanged:** they get no block. Of the `unanswerable` items, only the 4 fake-CVE questions about PyPI `requests` match the parser. Their block says no advisory in the database has that ID, so their declines should hold.
  - **Hallucination per answered item at or below 6.** Range-derived versions such as "up to 2.6.3" should mostly disappear, since the verdict comes with its range.
  - **Latency:** about the same. The block is 50–400 tokens, and range reasoning in answers should get shorter.
- **Harness changes, needed so the measurement is fair:**
  - Advisories listed in the block count as shown when grounding IDs and versions for the hallucination check.
  - The judge sees the block alongside the advisories, so faithfulness is graded against everything the model was given.
  - Neither change touches earlier runs' records.
- **Keep if** `version-in`, `version-out` and `package-below` exact all improve, judge correctness doesn't fall, and hallucination per answered item doesn't rise.

## 2026-10-21 · Experiment 5 build: computed version checks (`api/checks.py`)

- **The checks reproduce the eval set's answers.** Over all 2,249 items with no LLM, the computed verdict matches the expected answer on 1,000 of 1,000 `version-in`/`version-out` items, and the computed list matches on 499 of 500 `package-below` items. Each check takes about 1 ms. No `cwe`, `explain` or `recent` item gets a block. 4 of 50 `unanswerable` items do (the fake-CVE `requests` questions; the block says no advisory has that ID).
- **The one mismatch is the eval set's error.** auto-1844 asks about PyPI `Django` below 0.95.3. PyPI names are case-insensitive, so the check counts advisories filed under `Django` and `django` (54). The generator compared names exactly, so its answer has only the 3 advisories filed under `Django`. The check isn't changed to copy that. The item stays in the set, since items aren't edited between experiments; this note explains its score.
- **Two adjustments after a 3-question smoke test on the PC, before any measurement:**
  - **The list block says outright that every advisory applies and should be listed.** On its own this didn't change the answer.
  - **A list check's advisories are added to the shown sources** (`rag.with_checked`), each with its window nearest the question, up to 15 sources in all. The model listed exactly the 5 advisories it was shown for url-parse below 1.5.7 and ignored the 3 that were only in the block. With them shown, it listed all 8.
  - Recall@k is still scored on retrieval's output, so it isn't affected. The prompt grows only for list questions about packages with more than 5 groups.
- **Seen in the smoke test, left for the full run to measure:** for exifreader below 4.39.0, the model dropped one of 4 advisories it could see (GHSA-pj96).

## 2026-10-22 · Experiment 5 result: keep computed version checks

- **Kept.** Against `2026-10-21-2de6645-fixed-size`, the full run (`2026-10-22-64dc494-version-checks`) raised `version-in` exact from 0.80 to 1.00, `version-out` from 0.53 to 1.00, and `package-below` from 0.25 to 0.76 (F1 0.68 → 0.92). Judge correctness held at 4.92, and hallucination per answered item fell from 6 to 3 of about 2,200. All three keep clauses hold with no override. Every prediction in the hypothesis was met. Answer p95 rose from 3.8 to 4.2 s, all of it from the longer `package-below` prompts. Numbers and the failure review are in `results/README.md`.
- **`configs/version-checks.yaml` is the reference for experiments 3 and 4.** All slices now have recall@20 1.00, and the version slices barely depend on retrieval, so those experiments can mostly move only `package-below` recall@5 (0.90), `cwe` exact (0.94) and the judge slices.
- **Open problems, from the failure review:**
  - **`package-below` omissions remain**, 119 of 500 items. Half of them list only the advisories whose bound equals the asked version, despite the block. The model writing the list is now the limit. The list could be printed by code (with the model adding prose), or the block's wording could be changed. Either would be a follow-up with its own before/after numbers.
  - **Fake-CVE questions with a real package get "No, … not affected"** followed by "no advisory has that ID", where 2b declined. The judge scores these 5, but the opening claim is stronger than the evidence. A block that says "unknown ID: decline" rather than giving a verdict-like line would likely fix it.
- **Interrupted launch:** the first launch stalled at 52 items with `No route to host` to the PC (apparently macOS Local Network access lost when the launching shell closed). It was relaunched from a live shell under the same run ID and resumed. Same code and config throughout.

## 2026-10-22 · Experiment 5 result: keep computed version checks

- **Kept.** Against 2b (`2026-10-21-2de6645-fixed-size`), the full run (`2026-10-22-64dc494-version-checks`) raised `version-in` exact from 0.80 to 1.00, `version-out` from 0.53 to 1.00 and `package-below` from 0.25 to 0.76 (F1 0.68 → 0.92). Judge correctness held at 4.92, and hallucination per answered item fell from 6 to 3. All keep clauses hold. Numbers and the failure review are in `results/README.md`.
- **`configs/version-checks.yaml` is the reference** for experiments 3 and 4, which come next, and for 6.
- **Follow-ups, each small enough to bundle into a later experiment's change list rather than run alone:**
  - **The unknown-ID block overstates.** "No advisory in the database has the ID … so there is nothing to check" led 3 of the 4 fake-CVE `requests` questions to answer "not affected" instead of declining. The block should say that the database has no record of the ID, so it can't say whether the version is affected.
  - **List answers are still shortened by the model** on 118 of 500 `package-below` items. Assembling the list in code would remove the last of the model's part in the answer; it's an answer-format change and would need the judge set's behaviour checked too.
- **The outline's checkpoint** asks for at least five recorded experiments. So far there are 1, 2a, 2b and 5. Experiments 3 (reranker) and 4 (embedding model) are next. With recall@20 at 1.00 on the current set, their likely result is "no measurable gain", which is still a recorded result. The more useful measure for them may be latency and the `package-below` recall@5 of 0.90.

## 2026-10-22 · Experiment 3 hypothesis: a cross-encoder reranker

Written before building or measuring anything. Measured against experiment 5's winner, `configs/version-checks.yaml` (run `2026-10-22-64dc494-version-checks`).

- **Change** (`reranker: BAAI/bge-reranker-base`; the default `none` keeps every earlier config as it was):
  - Retrieval fetches at least 20 candidates as now. A cross-encoder (`BAAI/bge-reranker-base` through fastembed, on the Mac's CPU) scores each candidate's chunk against the question, and the candidates are reordered by that score before the top 5 are shown.
  - **Advisories named by ID in the question stay first, unreranked.** The exact-ID path is already right on every ID slice (recall@5 1.00), and a reranker that could demote a named advisory would only add risk. The cross-encoder orders what follows them.
  - `Xenova/ms-marco-MiniLM-L-6-v2` is measured in the retrieval preview only, as a latency and quality reference for a much smaller model. The full run uses `bge-reranker-base`.
- **What the eval set can measure:** only 550 of 2,249 items have no advisory named by ID, so they get their top 5 chosen by the reranker: all 500 `package-below` (searched within the package) and the 50 `unanswerable`. On every other item the expected advisory is pinned first, and the reranker changes only which other advisories fill the remaining slots. The set has no free-text questions such as "prototype pollution in lodash's merge", where a reranker would usually help most. That's a limit of the set, noted here rather than fixed, since items aren't edited between experiments.
- **Expected effect:**
  - **`package-below` recall@5 about the same (0.90 ± 0.03), and possibly lower.** The candidates are all one package's advisories, and which ones affect versions "below X" depends on version ranges, which a cross-encoder doesn't compute. Answers depend on it even less now, since the version check shows every advisory it lists.
  - **Recall@5 and exact unchanged on all other slices** (pinned), and judge correctness within ±0.05 from changes in the filler advisories.
  - **`unanswerable` declines unchanged or slightly better:** more relevant neighbours could tempt the model to answer, and less relevant ones could make the decline clearer. No firm prediction.
  - **Latency:** retrieval p50 rises from about 30 ms by several hundred ms. The cross-encoder runs over 20 chunks of up to 512 tokens on CPU. Answer p95 rises by less than 1 s.
- **Keep if** `package-below` recall@5 improves, no slice's recall@5 or exact falls, judge correctness doesn't fall, hallucination per answered item doesn't rise, and answer p95 rises by no more than 1 s. Otherwise revert and record the negative result.

## 2026-10-22 · Experiment 3 result: revert the reranker, on the retrieval preview

- **Reverted without a full run, by the user's choice.** The retrieval preview showed that `bge-reranker-base` on the Mac's CPU adds about 4.7 s to retrieval p95 (27 ms → 3,961 ms at p50), against the hypothesis's budget of 1 s on the whole answer. That clause would fail whatever the answers did. The gain it would buy is `package-below` recall@5 0.904 → 0.908 and MRR 0.986 → 0.995. Every other slice is pinned at 1.00. A full run (about 3.5 h) would only have confirmed a revert. Numbers are in `results/README.md`.
- **The smaller MiniLM-L6 isn't a rescue:** it scores the same (0.911) at about 0.8 s p95, which is close to the budget for no gain worth measuring. Switching the full run to it after seeing the preview would also have changed the hypothesis after the fact.
- **Why it can't help on this set:** 1,699 of 2,249 items name their advisory by ID, which hybrid retrieval already pins first. The other 550 are `package-below` questions (whose ranking depends on version ranges, which code now computes) and the `unanswerable` set. A reranker's usual strength, free-text questions, isn't in the eval set.
- **The code stays.** `reranker` accepts both models (`api/rerank.py`), named advisories stay first, and the default `none` leaves every config as it was. `configs/version-checks.yaml` remains the reference for experiment 4.

## 2026-10-22 · Experiment 4 hypothesis: a larger embedding model (`bge-m3`)

Written before building or measuring anything. Measured against `configs/version-checks.yaml` (run `2026-10-22-64dc494-version-checks`).

- **Deciding metric: `package-below` recall@5, not recall@20 (the user's choice).** The outline decides this experiment on recall@20, but that is 1.00 on every slice already, so no model can improve it. `package-below` recall@5 (0.904) is the only retrieval number with room to move. The other 1,699 items have their advisory pinned by the exact-ID path, and the 50 `unanswerable` have no expected advisory.
- **Change** (`embedding_model: BAAI/bge-m3`; the default `BAAI/bge-small-en-v1.5` keeps every earlier config as it was):
  - `bge-m3`: 568M parameters, 1,024 dimensions and an 8,192-token context, against `bge-small`'s 33M, 384 and 512. It's a general-purpose retrieval model that needs no query instruction.
  - **Served by Ollama on the PC's GPU** (about 40 windows/s, 60 ms per query over the LAN), since on the Mac's CPU the 71,700 windows would take 5+ hours. The reference model stays on fastembed (ONNX) on the Mac. The runtimes differ, but the comparison is between the models' rankings, and latency is reported with that caveat.
  - The same fixed-size windows in new tables (`chunks_fixed_m3`, `chunk_search_fixed_m3`), so the reference's tables stay untouched. Everything else as `version-checks`: hybrid retrieval with the package filter, version checks, no reranker.
- **Expected effect:**
  - **`package-below` recall@5 0.904 ± 0.03.** Within one package the candidates are near-duplicates in topic, and which ones affect versions "below X" is decided by ranges, not meaning. Fusion with full-text search, which can match the version string, limits what the dense ranking can change. A better general model has little to work with here.
  - **Every other slice's recall unchanged** (pinned), with small shifts in the judge slices from different filler advisories (judge correctness within ±0.05).
  - **Latency:** retrieval p50 rises from about 30 to about 100 ms (a LAN round trip per query embedding). Answers are about the same.
- **Keep if** `package-below` recall@5 improves by at least 0.01, no slice's recall@5 or exact falls, judge correctness doesn't fall and hallucination per answered item doesn't rise. Otherwise revert and record the negative result. As in experiments 2 and 3, the retrieval preview comes first. If it shows no gain on the deciding metric, the full run can be skipped.

## 2026-10-23 · Experiment 4 result: revert `bge-m3`, on the retrieval preview

- **Reverted without a full run, by the user's choice.** `package-below` recall@5 is 0.904 with both models (MRR 0.986 → 0.991), against a keep threshold of +0.01. Item by item it's a tie: identical on 466 of 500, better on 17 and worse on 17. A full run couldn't change the verdict on the deciding metric. Numbers are in `results/README.md`.
- **The finding for the write-up:** with exact-ID pinning, the package filter and fusion with full-text search, the embedding model no longer decides anything this eval set measures. Recall@20 is 1.00 for both. The remaining `package-below` recall@5 gap is about version ranges, which experiment 5 already handles in code.
- **Kept, by the user's choice:** the `chunks_fixed_m3` / `chunk_search_fixed_m3` tables and `bge-m3` on the PC, so the preview can be rerun without re-embedding. Also kept is the code that makes `embedding_model` a real option (`api/embeddings.py`, `chunk_tables` in `api/config.py`, `--model` on `ingest.embed` and `ingest.fts`). The default keeps every earlier config as it was.
- **Ollama embedding requests can hang:** 3 of about 340 batch requests to the PC never returned and hit the 600 s timeout. The cause wasn't investigated. Each restart of the incremental embed resumed cleanly. A shorter timeout with a retry in `embed_ollama` would be the fix if bge-m3 were kept.

## 2026-10-23 · Experiment 6 hypothesis: route simple lookups to a small model

Written before building or measuring anything. Measured against `configs/version-checks.yaml` (run `2026-10-22-64dc494-version-checks`).

- **Change** (`lookup_model: <model>`; the default `none` keeps every earlier config as it was):
  - **A rule-based router picks the answer model per question.** A question is a lookup when:
    - the pipeline computed a `<version_check>` for it (code already has the answer and the model only phrases it), or
    - it names an advisory ID and asks for a single field: its CWE, its severity or CVSS score, or the version that fixes it.
  - Lookups go to the small model, and everything else stays on `qwen3:8b`. The rule reads the question and the check, never the eval slice. On this set it routes all of `cwe`, `version-in`, `version-out` and `package-below` (2,000 items), the 20 "Which version of … fixes …" items in `recent`, and 8 of the 50 `unanswerable` items (4 fake-ID CWE questions and the 4 fake-CVE `requests` questions): 2,028 of 2,249 items.
  - The judge stays on `qwen3:8b` for every item.
- **Which small model:** `qwen3:1.7b` or `qwen3:4b`, same family and prompt as the reference. Both are previewed on the first 50 items of each routed auto slice (200 items, no judge), against the reference run's answers on the same items. The full run uses `qwen3:1.7b` if its exact score on each routed slice is within 0.02 of `qwen3:8b`'s. Otherwise it uses `qwen3:4b`.
- **Cost:** generation is free locally, so cost is **PC generation seconds per correct answer** (the sum of generation time over the routed slices, divided by their exact-correct answers). Generation time is already recorded per item. Answer tokens are reported alongside. With a paid API the same ratio would be priced per token, but the project doesn't run one.
- **Expected effect:**
  - **Generation time on routed items falls by about 2× (`4b`) or 3× (`1.7b`)**, so cost per correct answer falls by at least 40%.
  - **`version-in` and `version-out` exact stay above 0.98:** the verdict is given.
  - **`package-below` exact falls slightly (0.76 → about 0.70):** a smaller model is likelier to shorten a long list, which is already the main failure.
  - **`cwe` exact falls slightly (0.94 → about 0.90):** the CWE is in the advisory header, but a small model copies less reliably.
  - **Hallucination per answered item may rise** (a small model is likelier to retype IDs), and the 4 fake-ID CWE questions may lose their declines.
  - **Judge slices unchanged** except the few routed `recent` and `unanswerable` items.
- **Keep if:**
  - cost per correct answer on the routed slices falls by at least 25%
  - no routed slice's exact falls by more than 0.02 (0.03 on `package-below`, given the predicted drop)
  - judge correctness doesn't fall by more than 0.05
  - hallucination per answered item doesn't rise

  Otherwise revert, and record which slices the small model can take on its own as a lead for a narrower router.
- **Amendment, 2026-10-23, before the 4b preview was measured:** Ollama's `qwen3:4b` tag now resolves to a thinking-only build. It ignores `think: false` and writes 1,300–1,900 tokens of reasoning, ending in `</think>`, into the answer, so each answer takes 12–17 s. The scorers and hallucination check would also read that reasoning as the answer. The preview was stopped after 63 items, before any comparison. The 4b arm is now `qwen3:4b-instruct` (the non-thinking 2507 build), which answers directly, as the hypothesis assumed. Nothing else changes. The 1.7b tag honours `think: false` and is unaffected.

## 2026-10-23 · Experiment 6 result: revert routing to `qwen3:4b-instruct`

- **Reverted.** In the full run (`2026-10-24-11d2d6b-routing-4b`), generation seconds per correct answer on the routed exact slices fell from 1.87 to 1.55 (−17%), short of the 25% the keep rule asks. Hallucination per answered item rose from 3 to 7 of about 2,200, including 3 real ones where the 4b model miscopied the CVE number from the question. The exact clause held (`package-below` −0.026, within its 0.03) and judge correctness rose from 4.92 to 4.94. Numbers are in `results/README.md`.
- **Why the saving was small:** the small model is about twice as fast per token but writes 1.6 times as many tokens. On `version-out` it is slower than 8b. A lookup answer from a model that's told the verdict should be one line, and neither model is held to that.
- **What the run found, for later:**
  - **`cwe` is the clear case for a small model:** exact 0.94 → 0.99 at 43% lower cost per correct answer, with no new hallucinations. 8b reports only the first CWE of an advisory that lists several. A router limited to CWE lookups would likely pass every clause.
  - **Both small models list `package-below` advisories at least as completely as 8b** (1.7b preview 0.82 against 0.70 on 50 items; 4b-instruct 0.71 against 0.66 on items with more than 5 groups). The list omissions are partly an 8b habit, not only a prompt problem.
  - **The verdict scorer misses mixed phrasing.** The 1.7b preview's 14 "misses" were correct verdicts. A scorer that reads the first sentence's verdict before the rest would fix it. Changing it means rescoring every earlier run, so it's left as is.
  - **The judge is inconsistent on "not affected" for an unknown CVE:** 5 in experiment 5 and 1 here (judge-219) for the same overclaim.
- **The code stays:** `lookup_model` (default `none`) and the rule-based router (`rag.is_lookup`, `rag.answer_model`). `qwen3:1.7b`, `qwen3:4b` and `qwen3:4b-instruct` were pulled on the PC for this experiment. `qwen3:4b` (the thinking build) serves no config and can be removed.
- **Phase 3 status:** experiments 1, 2a, 2b and 5 kept; 3, 4 and 6 reverted. The config to freeze as `v0.1` is `configs/version-checks.yaml`.

## 2026-10-24 · Freeze `configs/version-checks.yaml` as `v0.1`

- **The frozen config is `configs/version-checks.yaml`:** hybrid retrieval with exact-ID pinning and the package filter (experiment 1), enriched fixed-size chunks (2a, 2b) and computed version checks (5), with `bge-small-en-v1.5`, no reranker and `qwen3:8b` for every answer. The commit is tagged `v0.1`; later phases change other configs, not this one.
- **It meets the Phase 3 checkpoint against the baseline** (`2026-10-15-8c8291f`, judge numbers from `2026-10-19-1dcce31-rejudge`), on run `2026-10-22-64dc494-version-checks`: exact 0.084 → 0.926, judge correctness 2.16 → 4.92, hallucination per answered item 0.003 → 0.001, R@5 0.168 → 0.978, p50 latency 8.5 s → 1.7 s. Seven experiments are recorded (1, 2a, 2b, 3, 4, 5, 6), and each keep or revert has its one-line reason above.
- **Known gaps carried into Phase 4:** `package-below` omissions (exact 0.76, mostly lists that stop at the advisory whose bound equals the asked version), "not affected" answers for made-up CVEs on real packages, and the verdict scorer's misreading of mixed phrasing.

## 2026-10-25 · Phase 4 step 1: the triage agent's deterministic tools

- **The tools live in `agent/tools.py`, as plain functions over the database:** `parse_manifest`, `osv_query`, `kev_lookup`, `epss_lookup` and `version_in_range`. Each is unit-tested without the model (`tests/test_tools.py`), as the outline asks: the agent is only as reliable as these.
- **The lookups take lists.** A lockfile has hundreds of packages and a run will be capped at about 30 tool calls, so `osv_query` takes every dependency at once (two SQL queries in all) and `kev_lookup` and `epss_lookup` take every CVE at once. On a requirements file of 3 packages and a lockfile of 3, the four lookups take under 0.3 s together.
- **KEV and EPSS are loaded locally** (`ingest/threat.py`, tables `kev` and `epss`) rather than called live, like the advisories: runs stay reproducible against one snapshot and work offline. Both are replaced in full on each load, since both feeds are complete snapshots. Of the 2026-10-23 KEV catalog's 1,756 CVEs, 135 belong to an advisory in the database; of 395,308 EPSS-scored CVEs, 32,690 do.
- **Only pinned versions are checked.** From `requirements.txt`, lines like `name==1.2.3` count; ranges, wildcards, URLs, editable installs and includes are returned as `skipped`, so the agent can say what it didn't check. A requirements file doesn't say which packages are direct, so `direct` is unknown there; lockfile v2 and v3 record it, v1 doesn't (its top level mixes declared and hoisted packages). A package is `dev` only if every installed copy is.
- **Package names match as each ecosystem compares them:** PEP 503 normalization for PyPI (`PyYAML`, `pyyaml` and `py_yaml` are one package), lowercase for npm. Two expression indexes in `infra/schema.sql` keep that an index lookup.
- **One finding per (dependency, vulnerability).** Advisories joined through shared aliases (a GHSA and its PYSEC twin) are one finding, as in the version checks. Its severity and CVSS are the highest any member gives.
- **`fixed_in` is the version that clears every advisory in the group:** the highest of the members' fixes. Members disagree in practice: lodash 4.17.20's GHSA-f23m-r3pf-42rh says fixed in 4.18.0, its twin GHSA-xxjr-mmjv-4gpg says 4.17.23, and only 4.18.0 satisfies both. An advisory with an open-ended range makes it None (no fix), and one that only lists affected versions doesn't vote.

## 2026-10-25 · Phase 4 step 2: the agent loop, on `qwen3:8b`

- **The agent runs on `qwen3:8b` on the PC, through Ollama's tool calling** (`agent/loop.py`, `uv run python -m agent <repo>`), by the user's choice: the project stays at $0. Thinking is off by default (`--think` turns it on), temperature 0, the answers' 24k context.
- **The tools keep the run's state.** `parse_manifest` records the dependencies and `osv_query` the findings (F1, F2, ...), so the model passes paths and finding IDs, never whole dependency lists. `kev_lookup` and `epss_lookup` default to every finding's CVEs and answer per finding, sorted by EPSS.
- **Five trial runs on a demo repo** (a requirements file with Django 3.2.0, PyYAML 5.3 and jinja2 2.10, and a lockfile with lodash and minimist: 53 findings) shaped the rest. Their reports are in `results/agent/`; the traces are gitignored, like other raw results.
  1. The model passed `osv_query` an argument it doesn't take, the call failed, and it submitted an empty triage. **Unknown arguments are now dropped** (the result names them), and `submit_triage` refuses to run before `osv_query`.
  2. It gathered everything but never submitted: two empty replies of about 1,200 tokens each, most likely a 53-item `submit_triage` call that Ollama couldn't parse. **The submission now lists only "fix now" and "fix soon"**, and every finding left out is recorded as "probably safe" (marked as not placed by the agent). `osv_query` returns one line of text per finding, about a third of the JSON's tokens, and a repeated call returns only new findings.
  3. It submitted, but its reasons said "exploited in the wild" for three findings when no CVE was in KEV, attached one finding's CVSS and EPSS to another, and called every EPSS score high. **KEV and EPSS now answer per finding, the prompt gives thresholds** (EPSS of 0.1 or more is high, under 0.01 is low) and **`submit_triage` checks each reason:** a KEV or exploitation claim for a finding not in KEV, or a decimal that isn't the finding's own CVSS, EPSS, percentile or version, sends the submission back with the list. The first version of the check counted versions like `2.10` as scores and the model resubmitted the same call 11 times, which led to the next rule.
  4. **A submission is sent back at most once.** At temperature 0 a model that can't fix a reason repeats the call, so the second submission is accepted and its remaining unsupported claims are recorded on each item (`unsupported`), for step 3 to count as hallucinations.
  5. The current loop: 7 tool calls, 78 s and about 31k input tokens on the PC. It put 7 findings in "fix now" (EPSS from 0.21 to 0.74), 32 in "fix soon" and 14 in "probably safe". The check caught 4 reasons that named the wrong package ("Jinja2@2.10" on Django and lodash findings). Two Django findings with EPSS 0.19 landed in "fix soon" despite the threshold; step 3 will measure how often that happens.
- **The cap is 30 tool calls.** At the cap the model is offered only `submit_triage`, once. If it answers in text instead of a tool call, it is reminded once to submit.
- **Not done here:** the optional MCP server. The tools are plain functions, so wrapping them later is cheap.

## 2026-10-25 · Phase 4 step 3: the agent eval's design

- **20 repos, 10 npm and 10 PyPI** (`evals/data/agent_repos.jsonl`), each pinned to its last commit on or before 2021-07-01. That date is old enough that their dependencies have gained advisories since and late enough for current lockfile formats. npm: NodeGoat, nodejs.org, jitsi-meet, bitwarden/web, insomnia, etherpad-lite, uptime-kuma, mattermost-webapp, codimd, parse-server. PyPI: healthchecks, netbox, CTFd, DefectDojo, superset, posthog, bedrock, saleor, kitsune, zulip. Picked for having a committed `package-lock.json` or pinned requirements at that date; candidates that didn't (cypress-realworld-app, pygoat and others) or pinned only ranges (wagtail's bakerydemo) were dropped, and nightscout was cut to keep the split even. bedrock's `prod.txt` includes `base.txt`, so both are listed. Only the manifests are fetched (`evals/agent_repos.py`, into `data/agent-repos/`).
- **They range from 2 vulnerable package versions (healthchecks) to 164 (codimd), and from 38 findings to 416.** 416 finding lines would overflow the model's 24k context, so **tool results now list at most 40 findings** (`LIST_LIMIT`): `osv_query` the most severe, production before dev-only, with counts by severity; `epss_lookup` the highest EPSS. KEV hits are always listed in full. `osv_query` with `packages` still lists every finding for those packages. On codimd the agent then finished in 5 tool calls and 29 s, with its largest prompt about 7k tokens.
- **The unit is a package version, not an advisory.** A priority is an upgrade to make; Django 3.2.4 in healthchecks carries 34 advisories, and an advisory-level top 5 would be five Django entries. The agent's order is its "fix now" then "fix soon" package versions, in the order it submitted them; findings it left out don't rank.
- **Labels: the top 5 package versions in order, plus the ones safe to leave.** They are drafted from the signals (KEV, then EPSS, then CVSS, production before dev; safe means dev-only, or no KEV, EPSS under 0.01 and CVSS under 7), then hand-reviewed on a page (`make agent-label`) that shows every vulnerable package version with its signals and finding summaries. The draft uses the same signals the agent sees, so an unreviewed draft would flatter it; the review records whether each repo's labels were kept or edited, and the write-up reports that share.
- **Metrics:** agreement@5 (the share of the labelled top 5 a system also puts in its top 5; out of the labelled count when a repo has fewer than 5), false positives (labelled-safe package versions in its top 5), tool calls, seconds and tokens per repo.
- **Baseline: osv-scanner 2.7.0, its package versions sorted by highest CVSS** (ties: more vulnerabilities first), as the outline says. It queries the live OSV API while the agent reads the local snapshot; on healthchecks both found the same 38 vulnerability groups.
- **`find_manifests` also reads `.txt` files in a `requirements/` directory** (`requirements/prod.txt` in four of the repos).

## 2026-10-25 · Phase 4 step 3: fixes from the first eval attempts

The first two attempts at `make agent-eval` stopped early (logs `results/agent-eval-2cb80c5-aborted.log` and the first three repos of `4d05cf9`; no scores were computed or looked at, and the labels weren't involved). Fixed, all as general robustness, not tuned to a repo's answer:

- **osv-scanner 2.7 can't parse three of the npm lockfiles** (NodeGoat, jitsi-meet, codimd): npm 6 writes `"resolved": false` for packages bundled inside another. It now gets a second try on a copy with those non-string fields removed (same packages), and the raw failure is recorded per repo, as a finding about the tool. It also skipped four PyPI manifests not named `requirements.txt` (it picks a parser by file name), so `.txt` files are passed as `requirements.txt:<path>`.
- **osv-scanner resolves a requirements file's transitive dependencies against today's registry** by default (healthchecks gained `certifi 2026.7.22`, `urllib3` and `idna`, none of them pinned in 2021), so it runs with `--no-resolve` and sees what the agent sees. Its vulnerable package versions are then a subset of ours on every repo (equal on 11, 1 to 13 fewer on the others).
- **On jitsi-meet the agent passed `osv_query` the 13 skipped git dependencies** as `packages`, got no findings and submitted an empty triage. A filter that matches no pinned dependency is now an error that says to omit `packages`.
- **On bitwarden-web the model's last reply ran past the 600 s request timeout**, which stopped the run. Replies are capped at 4,096 tokens (a cut-off reply has no tool call and gets the one reminder), and a request error is recorded as a failed repo instead of stopping the eval.

## 2026-11-08 · Phase 4 step 3: agent eval result

- **The labels are final** (`evals/data/agent_labels.jsonl`, reviewed by the repo owner: 18 of 20 edited from the draft). From now on they are the test set: no agent change is tuned on their answers, and changes are compared as before/after runs.
- **Result** (`results/README.md`, "Phase 4 agent eval"): the agent ties osv-scanner on agreement@5 (0.40 vs 0.41) with half the false positives (13 vs 26). It is ahead on npm (0.32 vs 0.14) and behind on PyPI (0.48 vs 0.68), mostly through 3 runs that never submitted and very short rankings.
- **The signal sort the drafts were built from is now a reference system** in the score table (0.68, 4 false positives). It is biased upwards, because the labels were edited from it, but it beats both systems without any model calls, so an agent change has to be measured against it as well as against osv-scanner.
- **`results.json` for each agent-eval run is committed** (48 KB): the scores can be recomputed from it with `uv run python -m evals.agent_eval score --run <id>`. Traces and osv-scanner output stay gitignored, like other raw results.
- **Next:** fix the replies that end a run with no tool call (3 of 20 repos), as a before/after against `2026-10-25-d1057ae-agent`.

## 2026-11-08 · Agent submission fix

- **Problem:** in `2026-10-25-d1057ae-agent`, 3 of 20 runs ended with no submission. Replaying netbox's and posthog's last turn (on the Mac's Ollama, same `qwen3:8b` build) showed the model writing a long `submit_triage` call that Ollama couldn't parse (posthog's lacked its final brace), which it returns as an empty reply.
- **v1 (`54ea3b8`): ask again with structured output.** A reply with no tool call after `osv_query` is asked for the submission as JSON, with Ollama's `format` set to `submit_triage`'s schema, so decoding can't produce invalid JSON. It fixed the three replayed turns, but in the eval run 3 of the first 11 repos still failed: on 200-finding npm repos the model listed 40 or more items and the JSON ran past the 4,096-token output cap (an identical second ask at temperature 0 gave the same reply), and on parse-server it wrote IDs like `"F108 npm/json-schema@0.2.3"` and resubmitted them three times. Stopped after 11 repos.
- **v2 (`6842988`):** a submission holds **at most 15 items, with reasons of at most 160 characters**, in the prompt, the tool spec and the JSON schema (Ollama enforces `maxItems` and `maxLength`; checked). Only the top 5 is scored, and a list of 40 "fix soon" findings isn't a triage. A longer tool-call submission keeps its first 15. **A finding ID is read by its leading `F<n>`.** **The JSON ask is made once,** and again only after a submission was sent back.
- **Criteria set before the v2 run:** at least 19 of 20 repos submit, agreement@5 at least 0.40, at most 13 false positives. Result (`2026-11-08-6842988-agent`): 20/20, 0.48, **18**. Kept by the repo owner's decision with the miss recorded, not with a moved target; the extra false positives are dev-only and frontend npm packages in "fix soon", the next thing to fix.
- **`OLLAMA_URL` moved to `.env`** after a run went to the Mac's Ollama by default; `.env.example` documents it.


## 2026-11-08 · Agent tier rules: hypothesis

- **Change:** dev-only dependencies are "probably safe" whatever their KEV, EPSS or severity. The prompt's "fix now" and "fix soon" now require a production dependency (before, a "fix now" case in a dev-only dependency went to "fix soon"), and `submit_triage` leaves out any dev-only finding it's given, reporting the count, since the model doesn't reliably follow prompt limits. Based on the labelling rubric (build and test tooling doesn't run in production), not on the labels: which labelled false positives are dev-flagged wasn't checked first.
- **Not covered:** frontend libraries (`lodash`, `jquery`), which a lockfile can't tell from server code.
- **Hypothesis:** fewer false positives on npm with no loss of agreement.
- **Criteria, against `2026-11-08-6842988-agent`:** all 20 repos submit; at most 13 false positives (the level before the submission fix); mean agreement@5 at least 0.48. Otherwise it's recorded as negative and reverted.
- **Result** (`2026-11-08-d9f6063-agent`, `results/README.md`): 20/20 submitted, false positives 18 → 8, agreement@5 0.48 → 0.49. All criteria met; **kept**, and this is the agent's reference run. `submit_triage` dropped 40 dev-only findings on 6 repos, so the code check matters more than the prompt. The run also shows the noise floor: zulip, which the rule can't touch, moved 0.60 → 0.20.


## 2026-11-09 · Phase 4 step 4: the CI gate

- **Three workflows.** `check` (ruff and pytest on GitHub's runners, every PR and push to main; no test needs the database or a model). `eval gate` (every PR that touches the Q&A pipeline). `main eval` (the full suite after a pipeline push to main). The two eval workflows run on a **self-hosted runner on the Mac** (`~/actions-runner`, label `vulnscope`), by the repo owner's choice: it has the Postgres with the advisories and reaches `qwen3:8b` on the PC, so CI costs nothing. GitHub's runners have neither, and a paid provider is out. The repo is private, so only collaborators can trigger it. The runner's PATH puts `/usr/bin` first, since `actions/checkout` would otherwise find the broken `/usr/local/bin/git`.
- **The gate's questions:** `evals/data/ci.txt`, 200 IDs sampled per slice with a fixed seed: 40 from each auto slice and 40 judge items (16 explain, 16 recent, 8 unanswerable). On `v0.1` they score 0.919 correctness and 0.987 recall@5, against 0.926 and 0.978 on the full set. `evals.run --ids` runs only them, about 13 minutes on the PC. The pipeline is the frozen `configs/version-checks.yaml`.
- **The rule** (`evals/gate.py`): fail if correctness or recall@5 falls more than 2 points from main on the same items, as the outline says. **Correctness is exact match on the 160 auto items**, a deterministic scorer. Judge correctness and hallucination are reported, not gated: 40 judge items are too few for a 2-point rule on a 1-5 scale.
- **main's scores** are `results/ci/main.scores.json`: one small record per item (280 KB), since full run records are gitignored at 3.5 MB a run. They start from the `v0.1` run `2026-10-22-64dc494-version-checks`; the pipeline hasn't changed since. `main eval` rewrites and commits them.
- **Noise check:** the gate's 200 questions run twice on unchanged code gave identical answers on all 200, and against `v0.1` one auto item flipped (to correct) and two judge grades moved. That's at most 0.6 points, so the 2-point threshold has room.
- **After merges, not nightly.** The outline says nightly, but the runner is a laptop: on 2026-11-08 a run stalled for 12 hours mid-request when the lid closed. The full run (about 2 hours) starts after a push to main that changes the pipeline, when the owner is usually at the Mac; it can also be started by hand. The runner runs under `caffeinate -i`, so idle sleep can't stop a job; a closed lid still does, and jobs then wait in GitHub's queue (up to 24 hours).
- **Not gated:** the triage agent. Its eval takes 12 minutes and needs `osv-scanner`, and a single repo moves 0.4 between runs, so a 2-point rule on it would be noise.

## 2026-11-09 · Phase 4 step 5: tracing and the demo

- **The demo runs on the PC, not Fly.io or Render** (the repo owner's choice, to keep the project at $0). The outline's hosted plan needs a paid model or a hosted GPU, because a cloud host can't reach Ollama on the LAN; a hosted Postgres with pgvector for 43k chunks also costs money. The PC already serves `qwen3:8b`, so Postgres, the API and Phoenix run there in Docker Desktop (`docker compose --profile demo`), and Tailscale Funnel gives it a public HTTPS address without a domain or open router ports. The cost: the demo is up only while the PC is on. Steps in `DEPLOY.md`. Other hosts can be revisited later.
- **The database moves as a dump** (`make db-dump`, 945 MB) instead of re-running ingest and embedding on the PC, so the demo serves exactly the data v0.1 was evaluated on.
- **The demo serves `configs/version-checks.yaml` (v0.1)**, not the API's default `baseline.yaml`.
- **Tracing is OpenTelemetry to a self-hosted Phoenix** rather than Langfuse: one container, free, and question text stays on the PC (Langfuse v3 self-hosted needs ClickHouse, Redis and object storage). Spans use OpenInference attribute names, so Phoenix shows each question as a chain of retrieve (advisory IDs, scores, text), check_versions (the computed block) and generate (model, prompt, answer, tokens). FastAPI adds its own HTTP spans. Tracing is on only when `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set; eval runs and tests leave it unset and get no-op spans, so the pipeline's behaviour is unchanged. Checked on the Mac against Phoenix 20.27.0 from PyPI (Docker Hub rejects the Mac daemon's stored login).
- **The spend cap is replaced, for a local model, by limits on the GPU.** A question on Ollama costs nothing, so what needs protecting is the PC: one question at a time with four waiting (503 beyond that), 3 a minute and 30 a day per visitor (429), and `k` at most 10. The spend cap is still built, as a daily token budget that counts only when `llm_provider` is `anthropic`, so pointing the demo at Claude can't run up a bill; an Anthropic Console spend limit should back it up. All limits are off unless their variables are set, so `make smoke` and local use are unchanged.
- **Ports are bound to localhost** (Postgres now too, also on the Mac): the API is reached only through Funnel, Phoenix only on the PC, and the database's default password is never on the LAN.
- **Found while testing: the version check only recognises the eval's phrasings** ("Is npm package lodash 4.17.20 affected by CVE-…?", "… below version …"). Asked "Is lodash 4.17.20 affected by any advisories?", it ran no check and the model wrongly said 4.17.20 falls in a "< 4.17.19" range. The UI's examples use the recognised phrasings and the page says other phrasings are left to the model. Broadening the parser is a pipeline change for after v0.1, with an eval of its own.

## 2026-11-10 · Phase 5 step 1: the README

- **The README leads with the measured before/after** (exact match 0.08 → 0.93, recall@5 0.17 → 0.98 on 2,249 questions, $0) and keeps per-slice detail in `results/README.md`. Latency isn't compared with the baseline, which ran on the Mac; v0.1's times are from the PC.
- **The agent's headline is the honest one:** it beats osv-scanner (0.49 vs 0.41 agreement, 8 vs 26 false positives) but loses to a fixed sort of the same signals (0.68, 4), which is biased upwards because the labels were edited from it.
- **"Run it locally in three commands"** is `docker compose up -d db`, `make data` and `make serve`, two new Makefile targets that build only what v0.1 searches (fixed-size chunks and their full-text index, plus KEV and EPSS). It says a fresh download is a newer snapshot than the one measured.
- **The demo GIF is left as a TODO** until it's recorded from the live site.

## 2026-11-10 · Phase 5 step 2: the blog post (`docs/blog-post.md`)

- **The lead is the baseline's 0.00 recall@5 on the 500 CWE questions**, all 500 of which it answered with a decline: the failure didn't show in the answers, only in the eval.
- **"NVD vs GHSA conflicts" became GHSA vs PYSEC.** The outline names NVD, but the corpus never loaded NVD (GHSA and OSV only, see "Ingest"). The real conflict is between duplicate records: of 6,898 PYSEC/GHSA pairs for the same CVE and package, 2,152 (31%) give different affected ranges, and 352 share no fix version (counted 2026-11-10 on the v0.1 snapshot). The version check already shows a disagreement rather than resolving it, and the post says so, along with the limitation that the eval skipped these cases (see "Auto-graded eval set").
- **The chart is quality against cost on the PC's full runs only** (`e22fa83-hybrid`, `75152b7-enriched`, `2de6645-fixed-size`, `64dc494-version-checks`, `11d2d6b-routing-4b`), with cost as generation seconds per correct auto-graded answer, the measure experiment 6 used. The baseline and the first hybrid run were generated on the Mac and aren't comparable. The SVG is drawn by hand from those numbers (`docs/img/quality-vs-cost.svg`); its data table is in the post.
- **The post is Markdown in the repo** so it can be pasted into any blog platform; publishing it is the repo owner's step.

## 2026-11-10 · Phase 5 step 3: the design doc (`docs/design.md`)

- **About three pages, written for a system design interview:** goals and constraints, the architecture, the data model, the query path step by step, a trade-offs table (each decision with its alternatives), evaluation, the agent, operations, failure modes and what changes at scale. Details stay in this file and `results/README.md`, which it links.
- **Found while writing it: GHSA's "last known affected" hint is stored but unused.** The schema entry added `affected.last_known_affected_range` so open-ended ranges wouldn't mark every later version affected, but neither the version check nor the agent reads it. The doc lists it as a failure mode; the eval skips open-ended ranges, so no score depends on it.
- **Step 4 drops the LinkedIn post** (the repo owner's call). The resume line stays.
