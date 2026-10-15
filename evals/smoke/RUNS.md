# Smoke run log

One entry per smoke run: what was tested, what went wrong, and what changed before the next run.
Full answers for each run are in `outputs/<stamp>.json` and `.md`. The output files are never
edited after a run, so when a later fix shows an earlier score was wrong, the correction goes here.

Checkpoint (OUTLINE.md, Phase 1): every smoke question returns an answer with at least one real
advisory ID.

## Run 1 · 2026-10-15 03:22 UTC (`20261015T032228Z`)

**Setup:** `qwen3:8b` via Ollama (thinking off, temperature 0), top 5 by cosine similarity,
first system prompt. All 43,091 advisories embedded.

**Score as reported:** 3/5 cite a real advisory ID. **This score isn't reliable**: two of the
smoke set's own checks were wrong.

| question | reported | what actually happened |
|---|---|---|
| exact-cve | pass | Right advisory retrieved and cited. |
| version-check | fail | Right advisory retrieved, right answer, but the model garbled the ID into `GHSA-p6mc-m468-8203` by splicing in the number from its CVE alias (CVE-2020-8203). An invented ID. |
| package-list | pass, 0/4 expected retrieved | Really 1/4: `PYSEC-2026-2275` was retrieved, and it's an alias of the expected `GHSA-gc5v-m9x4-r6x2`. The checker didn't follow aliases. |
| cwe-lookup | pass | Not a real pass. Retrieval missed the CVE entirely; the model correctly said it couldn't answer, and the only "citation" was the CVE echoed from the question. |
| explain | fail, 0/1 expected retrieved | The expected ID, `GHSA-27h2-hvpr-p74q`, was withdrawn (CVE-2022-23529 was rejected), and withdrawn advisories aren't indexed. So it could never be retrieved. The answer itself accurately described GHSA-qwph-4952-7xr6, which *was* retrieved, but cited nothing. |

**Shortcomings found**
- *Smoke set:* one expected ID was a withdrawn advisory.
- *Checker:* expected IDs were matched without aliases, and the pass rule let an ID copied from the question count as a citation.
- *Model:* `qwen3:8b` has weak citation discipline. It mangled one ID and left another answer uncited, even with the right advisory in front of it.
- *Retrieval (expected for the naive baseline):* exact-CVE questions with no other context (`cwe-lookup`) retrieve nothing relevant, and package-wide questions get 1 of 4 expected advisories at k=5.
- *Latency:* `cwe-lookup` took 59 s because it retrieved five ~7,000-character chunks (a 10k-token prompt).

**Changed before run 2:** `explain` now expects the three live jsonwebtoken advisories
(`GHSA-qwph-4952-7xr6`, `GHSA-hjrf-2m68-5959`, `GHSA-8cf7-32gw-wr33`), and expected-ID matching
now follows aliases.

## Run 2 · 2026-10-15 03:24 UTC (`20261015T032403Z`)

**Setup:** same as run 1, with the corrected smoke set and alias-aware matching.

**Score:** 3/5 under the old pass rule; 2/5 under an honest reading (cwe-lookup's pass is an echo).
The answers matched run 1, as expected at temperature 0 with the same retrieval. Expected-ID
retrieval is now scored correctly: package-list 1/4, explain 2/3.

**Changed before run 3** (see DECISIONS.md, "Smoke checkpoint: citation rules")
- *System prompt:* copy each ID exactly from its `<advisory id="...">` tag, never combine it
  with a CVE number, and cite at least once whenever an advisory is used.
- *Pass rule:* a citation only counts if it names an advisory that was retrieved (by ID or alias).

## Run 3 · 2026-10-15 03:30 UTC (`20261015T033049Z`)

**Setup:** run 2 plus the stricter prompt and pass rule.

**Score:** 4/5 cite an advisory they were given.

| question | result | notes |
|---|---|---|
| exact-cve | pass | Now cites after each claim. |
| version-check | pass, with a hallucinated ID | Cites the correct `[GHSA-p6mc-m468-83gw]` in brackets, but the garbled `GHSA-p6mc-m468-8203` still appears in the prose. The prompt fix reduced the problem without removing it. Phase 2's hallucination scorer will count this. |
| package-list | pass | 4 grounded citations; still only 1/4 expected advisories retrieved. |
| cwe-lookup | **fail** | Retrieval still misses CVE-2022-34265. The answer ("the advisories don't contain this") is the right behavior; the failure is retrieval, which Phase 3's exact-ID lookup addresses. |
| explain | pass | Now cites `GHSA-qwph-4952-7xr6`. |

**Open issues carried into Phase 2**
- The checkpoint isn't fully met: cwe-lookup can't pass until exact CVE IDs are retrievable. The outline expects this ("especially for exact CVE IDs").
- `qwen3:8b` still invents IDs in prose even when it cites correctly. The hallucination rate needs to be a tracked metric, not a pass/fail.
- Package-level recall at k=5 is low (1/4).
- Retrieving long chunks makes some prompts large and slow (59 s).
