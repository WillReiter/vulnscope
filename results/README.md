# Results

Eval runs, newest first. Each run writes `<run-id>.jsonl` (one record per item, as it goes),
`<run-id>.json` (records plus summary) and `<run-id>.md` (summary per slice). The run ID is the
UTC date plus the git SHA. As with smoke outputs, run files are never edited afterwards;
corrections go here.

Phase 3 adds an experiments table below the baseline: change, metric before, metric after,
latency and cost delta.

## Experiment 2b: fixed-size windows and a package filter · `2026-10-21-2de6645-fixed-size`

**Change:** `configs/fixed-size.yaml`, two changes measured together as the hypothesis specified
(see DECISIONS, "Experiment 2b build"):
- details are split into windows of about 1,500 characters, each repeating the 2a header and summary
- search is limited to the package when a question names "<ecosystem> package <name>"

Everything else as `enriched`. Generated and judged on the PC from 2026-10-21 09:14 to 11:11
CDT in one attempt, 0 errors, at $0. The code is commit `31ff738`, not `2de6645`: the run
started before the build was committed (DECISIONS has the note). It's compared against
`2026-10-21-75152b7-enriched`, the PC reference since 2a.

| slice | R@5 | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|
| cwe | 1.00 → 1.00 | 0.92 → 0.94 | 0.97 → 0.98 | 0.000 → 0.000 | – | – | – | – |
| version-in | 1.00 → 1.00 | 0.77 → **0.80** | – | 0.004 → 0.002 | – | – | – | – |
| version-out | 1.00 → 1.00 | 0.44 → **0.53** | – | 0.006 → 0.004 | – | – | – | – |
| package-below | 0.59 → **0.90** | 0.16 → **0.25** | 0.54 → **0.68** | 0.006 → 0.002 | – | – | – | – |
| explain | 1.00 → 1.00 | – | – | 0.01 → 0.01 | 0.00 → 0.00 | 4.90 → **5.00** | 4.87 → 5.00 | 4.86 → 4.92 |
| recent | 1.00 → 1.00 | – | – | 0.01 → 0.00 | 0.00 → 0.00 | 4.90 → 4.88 | 4.98 → 4.94 | 4.90 → 5.00 |
| unanswerable | – | – | – | 0.00 → 0.02 | 0.88 → 0.90 | 4.84 → 4.84 | 4.84 → 4.84 | 4.76 → 4.84 |
| **all** | 0.91 → **0.98** | 0.57 → **0.63** | 0.75 → **0.83** | 0.004 → 0.003 | 0.18 → 0.18 | 4.89 → 4.92 | 4.91 → 4.94 | 4.86 → 4.94 |

Hallucination per answered item: 10 of 2,205 → 6 of 2,204.

**Latency and cost:** answer p50 2.7 → 1.7 s, p95 8.1 → 3.8 s; mean prompt 4,770 → 1,883 tokens
(2.5 times smaller on every slice); output 81 → 77 tokens. The whole run took 1 h 57 min,
against 3 h 05 min for 2a. Retrieval p50 is 27 ms. Cost delta $0.

**Against the hypothesis:**

- `package-below` recall@5 reached 0.90 and recall@20 0.998, against the predicted over 0.70 and
  over 0.90. The preview's ablation puts almost all of it on the package filter. The fix-boundary
  and 2–12-group caveats (DECISIONS) apply, so recall@20 is close to 1 by construction.
- Latency fell, as predicted, though the predicted figures were for the Mac.
- The predicted small drop on `explain` and `recent` (to about 4.6) didn't happen: 5.00 and 4.88.
  6 `recent` items lost 1–4 points, all for omissions. Examples: the answer leaves out the
  `docling-slim` range (judge-174, -184), gives one of three fixed versions (judge-128), or says
  no fix is listed (judge-158). These are the window risk the hypothesis named, but small.
- The exact slices whose recall was already 1.00 also improved (`version-out` 0.44 → 0.53,
  unparsed verdicts 99 → 65). With the right advisory already shown, this comes from the prompt:
  2.5 times shorter, and holding only the asked package's advisories. This run can't split the
  windows' share from the filter's.

**Failure review:**

- **`package-below` is now a generation problem, with two causes:**
  - **The answer can't fit in 5 advisories.** 77 of 500 items expect more than 5 advisory
    groups, and `top_k` is 5. None of them can be answered exactly, and their mean recall is
    0.30.
  - **The model lists too few advisories.** Of the 423 items that fit in 5, 125 are exact (0.30).
    The model rarely lists a wrong advisory: 363 of all 375 misses have precision 1.0. The miss
    is an omission. It tends to list the advisories whose fix boundary equals the asked version,
    leaving out earlier-fixed ones that also affect versions below it. For example, for jszip
    below 2.7.0 it lists GHSA-jg8v (fixed at 2.7.0) and drops GHSA-36fh.
- **The four fake-CVE questions about `requests` all still decline correctly** (judge 5), even
  though the filter now shows the model five real `requests` advisories.
- **Hallucination flags, read by hand:**
  - Real (3), the same count as 2a:
    - judge-096: "CVE-2026-2026-24907", the year doubled.
    - judge-208: a correct decline that miscopies the CVE number (46669 for 46696). It's flagged
      as an unanswerable hallucination, the 0.02.
    - auto-1780: the `GHSA-xxxx-xxxx-xxxx` placeholder again.
  - Versions read off a stated bound (3): auto-0524, -1085 and -1418. auto-1085 also reasons
    wrongly: from "< 2.4.3" it concludes that 2.4.2 is not affected.

**Verdict: keep** (see DECISIONS, "Experiment 2b result"). Recall@5 on `package-below` improves,
judge correctness rises rather than falling, and hallucination per answered item falls. All
three of the rule's clauses hold without an override.

## Experiment 2a: enriched per-advisory chunks · `2026-10-21-75152b7-enriched`

**Change:** `configs/enriched.yaml`, hybrid retrieval over chunks with a structured header
(`CWEs:`, `Severity:`, one `Affected:` line per range; see DECISIONS, "Experiment 2
hypothesis"). Everything else as `hybrid`. Generated and judged on the PC
(`http://192.168.1.144:11434`) from 2026-10-21 01:22 to 04:27 CDT in one attempt, 0 errors,
at $0. It's compared against the PC's own hybrid reference, `2026-10-21-e22fa83-hybrid` (21:40
to 01:21), not the Mac run; see the next section.

| slice | R@5 | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|
| cwe | 1.00 → 1.00 | 0.16 → **0.92** | 0.19 → **0.97** | 0.000 → 0.000 | – | – | – | – |
| version-in | 1.00 → 1.00 | 0.74 → 0.77 | – | 0.004 → 0.004 | – | – | – | – |
| version-out | 1.00 → 1.00 | 0.27 → **0.44** | – | 0.004 → 0.006 | – | – | – | – |
| package-below | 0.45 → **0.59** | 0.13 → 0.16 | 0.44 → **0.54** | 0.000 → 0.006 | – | – | – | – |
| explain | 1.00 → 1.00 | – | – | 0.01 → 0.01 | 0.01 → 0.00 | 4.88 → 4.90 | 4.89 → 4.87 | 4.86 → 4.86 |
| recent | 1.00 → 1.00 | – | – | 0.03 → 0.01 | 0.01 → 0.00 | 4.49 → **4.90** | 4.60 → **4.98** | 4.65 → **4.90** |
| unanswerable | – | – | – | 0.00 → 0.00 | 0.90 → 0.88 | 4.86 → 4.84 | 4.84 → 4.84 | 4.88 → 4.76 |
| **all** | 0.88 → **0.91** | 0.33 → **0.57** | 0.31 → **0.75** | 0.004 → 0.004 | 0.19 → 0.18 | 4.72 → **4.89** | 4.76 → 4.91 | 4.78 → 4.86 |

Hallucination per answered item: 8 of 2,202 → 10 of 2,205 (0.36% → 0.45%).

**Latency and cost:** answer p50 3.3 → 2.7 s, p95 8.6 → 8.1 s; output 96 → 81 tokens. The
header adds about 200–400 prompt tokens per item where the shown advisories are unchanged, but
mean prompt size fell from 5,646 to 4,770 tokens because `cwe` items now retrieve shorter
advisories (9,753 → 4,691 tokens) and answer in a line (62 → 39 output tokens). Cost delta $0.

**Against the hypothesis:**

- `cwe` beat the prediction: exact 0.92 and F1 0.97 (predicted over 0.80 and over 0.85).
- `version-out` exact 0.44 matched the predicted ~0.45. `version-in` reached 0.77, short of the
  predicted ~0.85.
- `package-below` F1 0.54 beat the predicted ~0.50, but mostly through recall, which the
  hypothesis said would barely move. The fix-boundary caveat in the 2a preview applies to both.
- Judge correctness rose instead of staying flat, almost all of it on `recent` (4.49 → 4.90),
  where the answer now gives the exact fixed version.
- Latency fell instead of rising a few percent.

**What the strict scorer understates (diagnostic only, scorer unchanged):** `version-out`
answers now often say "not affected" and then restate the affected range ("versions >= 4.0.0.21
and < 4.1.1.26 are affected, but 4.1.1.26 is outside this range"). `scoring.verdict` sees both
phrases and returns no verdict: 78 → 99 of 500 unparsed. Reading only the first sentence of
unparsed answers, `version-out` goes 159 → 312 of 500 correct (0.32 → 0.62), and `version-in` 376
→ 384. So the real `version-out` gain is about twice what the table shows. A scorer change needs
its own before/after, so it's logged for experiment 5, not applied here.

**Failure review, 10 new failures and 10 new successes (random, seed 7, over the exact slices):**

- **New successes:** 6 of 10 are `cwe` items where the answer now names the header's CWE (it
  used to guess CWE-78 or borrow one from another advisory). Version items flip because the model
  reads `< 1.4.10` and answers the bound. One `package-below` item now lists both advisories.
- **New failures (126 in total):** in 4 of 10 the answer is right and only the verdict parse
  fails, as above (auto-0954, -1358, -0572, -1238). 3 of 10 are a new `version-in` reasoning
  error. The model reads `< 2.4.4` and says 2.4.3 "is not listed as affected", treating the
  bound as a list of versions (auto-0725, -0607, -0613). 2 are `package-below` answers that
  now list one advisory where they listed two. 1 (auto-1068) is a plain flip from correct "no"
  to wrong "yes".
- **One new wrong answer the auto-checks can't see:** `judge-239` (unanswerable, "known
  vulnerabilities in PyPI package toml"). The answer used to decline; it now lists npm `toml` and
  `js-toml` advisories as affecting PyPI `toml`. The `Affected: npm/toml` lines make a
  package-name match across ecosystems look more relevant. The judge gave correctness 1. This
  supports making 2b's package filter check the ecosystem too, not only the name. The other
  unanswerable changes are the decline detector missing phrasings such as "is not present in the
  provided list"; all were graded 5 either way.

**Hallucination flags, read by hand:** the automated rate rose from 8 to 10 per answered item, but
by item the reviewed count of real fabrications is 3 → 3.

- Reference run (8 flags): 3 real: judge-179 and judge-198 (5-digit CVE numbers copied short, as
  on the Mac), and judge-191 (invented fix version 0.22.27). The other 5 are checker false
  positives: private IP ranges read as versions (judge-055), and IDs or versions that are in the
  chunk prose in forms the checker doesn't match ("CVE‑2025‑54420" with non-breaking hyphens,
  "v.0.8.0", a CVE mentioned only in another advisory's details).
- Enriched run (10 flags): 3 real: judge-198 (same CVE slip), judge-018 (gives vyper "0.2.0 to
  0.4.0" where the header says `< 0.3.8`) and auto-1864 (cites a placeholder
  `GHSA-xxxx-xxxx-xxxx`). The other 7 are versions worked out from a header bound: `< 2.6.4`
  becomes "up to 2.6.3", `< 2.3.3` becomes "2.3.0, 2.3.1 and 2.3.2", `>= 36.0.0rc1` becomes
  "36.0.0". These are derived, not invented, though the reasoning around them is sometimes wrong
  (auto-1925 calls saleor 3.1.47 "below 2.9.1"). The header fixed judge-179 and judge-191.

**Verdict: keep** (see DECISIONS, "Experiment 2a result"). `cwe` and `version-out` exact both
improve, and judge correctness rises. The automated hallucination rate per answered item rises
by 2 items, which misses the rule's letter; the reviewed count of real fabrications is flat.

## Generating on the PC: hybrid reference · `2026-10-21-e22fa83-hybrid`

The same config as `2026-10-19-8353f9e-hybrid`, generated and judged on the PC instead of the
Mac (2026-10-20 21:40 to 2026-10-21 01:21 CDT, one attempt, 0 errors). Retrieval is identical on
all 2,249 items, so every difference comes from generation.

| | Mac | PC |
|---|---|---|
| exact (all) | 0.329 | 0.325 |
| cwe / version-in / version-out exact | 0.17 / 0.75 / 0.28 | 0.16 / 0.74 / 0.27 |
| package-below F1 | 0.441 | 0.441 |
| judge correctness (all / recent) | 4.64 / 4.36 | 4.72 / 4.49 |
| hallucination per answered item | 8 / 2,204 | 8 / 2,202 |
| answer p50 / p95 | 21.5 s / 74.4 s | **3.3 s / 8.6 s** |
| wall clock | 24.6 h | 3.7 h |

1,073 of 2,249 answers are word-for-word identical, and exact-scored items agree on 939 of 1,000.
Aggregates match within about 0.01, except judge correctness on `recent` (+0.13), which is within
what one sample of 99 items can move. As DECISIONS ("Generating on a second machine") says,
runs are compared only with runs from the same machine; this run is the reference for
experiments measured on the PC.

## Experiment 1: hybrid retrieval · `2026-10-19-8353f9e-hybrid`

**Change:** `configs/hybrid.yaml`, an exact-ID fast path, then reciprocal rank fusion of dense and
full-text search (see DECISIONS, "Experiment 1"). Everything else as the baseline. Run locally
from 2026-10-19 08:27 to 2026-10-20 09:05 CDT in one attempt, 0 errors, at $0. Baseline judge
numbers are those of `2026-10-19-1dcce31-rejudge` with the decline-rule correction, the same
judge and rules this run used.

| slice | R@5 | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|
| cwe | 0.00 → **1.00** | 0.00 → 0.17 | – → 0.19 | 0.000 → 0.000 | – | – | – | – |
| version-in | 0.16 → **1.00** | 0.16 → **0.75** | – | 0.000 → 0.002 | – | – | – | – |
| version-out | 0.15 → **1.00** | 0.06 → 0.28 | – | 0.006 → 0.006 | – | – | – | – |
| package-below | 0.38 → 0.45 | 0.12 → 0.12 | 0.37 → 0.44 | 0.008 → 0.002 | – | – | – | – |
| explain | 0.17 → **1.00** | – | – | 0.000 → 0.000 | 0.81 → 0.00 | 1.68 → **4.78** | 4.82 → 4.86 | 1.68 → **4.91** |
| recent | 0.06 → **1.00** | – | – | 0.000 → 0.030 | 0.93 → 0.00 | 1.25 → **4.36** | 4.93 → 4.51 | 1.20 → **4.58** |
| unanswerable | – | – | – | 0.000 → 0.000 | 0.94 → 0.90 | 5.00 → 4.92 | 5.00 → 4.92 | 5.00 → 4.92 |
| **all** | 0.17 → **0.88** | 0.08 → **0.33** | 0.19 → 0.32 | 0.003 → 0.004 | 0.88 → 0.18 | 2.18 → **4.64** | 4.90 → 4.73 | 2.16 → **4.78** |

**Latency and cost:** answer p50 8.5 → 21.5 s, p95 53.6 → 74.4 s; output 65 → 98 tokens. Retrieval
itself adds about 15 ms. The rest is the model reading and answering from relevant advisories,
which are longer than the ones dense search returned and which it now answers from instead of
declining. Cost delta $0.

**Against the hypothesis:** recall, the decline rate (88% → 18%, under the predicted 20%) and
`version-in` (0.75, predicted about 0.8) held. `version-out` (0.28, predicted 0.35) and especially
`cwe` exact (0.17, predicted over 0.70) fell short with the advisory retrieved on every item, so
they're generation or scoring problems now, not retrieval. The latency prediction was wrong:
retrieval cost tens of milliseconds as predicted, but the prompts it builds roughly doubled
generation time.

**Verdict: keep.** The keep rule was "recall@5 and judge correctness both improve and
hallucination doesn't rise". The first two improve by a wide margin. Hallucination went from
0.003 to 0.004 overall, all of it in `recent` (0 → 3 of 99), so the rule's last clause is
technically missed. The 3 flags, read by hand:

- `judge-179` and `judge-198`: the model copied a 5-digit CVE number wrong (CVE-2026-87996 as
  CVE-2026-8796). The version and the cited advisory are right. A real error, but a copying slip,
  not an invented fact.
- `judge-191`: a real hallucination. The answer says to upgrade `unstructured` to 0.22.27, a
  version in none of the shown advisories. The judge caught it too (faithfulness 1).

The baseline scored 0 here because it declined 93% of these questions; an answer that's never
given can't be wrong. One invented version in 99 answers isn't a reason to go back to
declining them all, so the change is kept, and the slip is logged for experiment 5 (answer
checks).

**Why `cwe` exact stayed at 0.17 (failure review):** the CWE isn't in the chunks. Chunks hold
the ID, aliases, packages, summary and details, but not the advisory's CWE field, and only 23 of
500 source chunks mention their CWE ID in the text. With the right advisory retrieved every time,
the model guesses from the description (right 17% of the time, e.g. XSS → CWE-79) or borrows a
CWE ID that some other shown advisory mentions (403 of 500 answers use only CWE IDs found in the
shown chunks; CWE-1188 and CWE-78 alone make up 245 answers). So `cwe` measures whether the
chunk carries the metadata, which is a chunking question: experiment 2 should put CWEs, and
likely the affected ranges and severity, into the chunk text. The baseline review's explanation
for `cwe` (hub advisories crowding out retrieval) was true but not the whole story.

## Judge rejudge, rubric v2 · `2026-10-19-1dcce31-rejudge`

**Setup:** the answers from `2026-10-16-45a4de5`, regraded with the faithfulness rubric that
passed calibration (see DECISIONS, "Calibration round 1"), via `make rejudge-run`. Retrieval and
auto-scores are unchanged. Run locally from 2026-10-18 19:36 to 2026-10-19 00:46 CDT in one
attempt, with 0 judge errors, at $0. These are the baseline's judge numbers, with the decline
rule correction below applied (the run's own files show the uncorrected scores).

| slice | n | declined | J-correct | J-faithful | J-cite | J-correct, old rubric |
|---|---|---|---|---|---|---|
| explain | 100 | 0.81 | 1.68 | 4.82 | 1.68 | 1.64 |
| recent | 99 | 0.93 | 1.25 | 4.93 | 1.20 | 1.28 |
| unanswerable | 50 | 0.94 | 5.00 | 5.00 | 5.00 | 4.92 |
| **all** | 249 | 0.88 | 2.18 | 4.90 | 2.16 | 2.16 |

On the 29 answers that weren't declines, correctness is 4.62, faithfulness 4.55 and citation
4.45 (4.59, 4.52 and 4.59 with the old rubric). The rubric change moves little, because 88% of
answers are declines and most of their scores are set by rule.

**Correction (2026-10-19):** as run, unanswerable correctness fell from 4.92 to 4.68 because
the judge misread 4 clean declines as declines of answerable questions and gave them
correctness 1. Its
rationale says "the question was marked 'answer'", but they are marked `decline`. All 4 are
famous CVEs outside this corpus: Heartbleed (CVE-2014-0160), the xz backdoor (CVE-2024-3094),
EternalBlue (CVE-2017-0144) and PrintNightmare (CVE-2021-34527) (`judge-241`, `-243`, `-244`,
`-249`). The old run made the same mistake on 1 item. The decline rule now gives a clean decline
on an unanswerable question correctness 5 (see DECISIONS, "Correctness 5 for clean declines"),
which fixes these 4 and changes nothing else. Recomputed from the saved scores: unanswerable
correctness 4.68 → 5.00, all slices 2.11 → 2.18. Calibration agreement is unchanged.

## Judge-set rerun · `2026-10-16-45a4de5`

**Setup:** the baseline pipeline and judge, unchanged, on the reviewed judge set (249 items;
`judge-159` dropped, see DECISIONS, "Judge set review: done by Claude"). Judge items only; the
auto set wasn't rerun. Run locally from 2026-10-16 00:08 to 07:12 CDT in one attempt, with 0
answer or judge errors, at $0. Its calibration sheet,
`evals/calibration/2026-10-16-45a4de5.jsonl` (50 items), replaces the `8c8291f` one.

| slice | n | R@5 | R@20 | MRR | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|---|
| explain | 100 | 0.170 | 0.250 | 0.124 | 0.000 | 0.81 | 1.64 | 4.82 | 1.68 |
| recent | 99 | 0.061 | 0.152 | 0.037 | 0.000 | 0.93 | 1.28 | 4.84 | 1.24 |
| unanswerable | 50 | – | – | – | 0.000 | 0.94 | 4.92 | 5.00 | 5.00 |
| **all** | 249 | 0.116 | 0.201 | 0.081 | 0.000 | 0.88 | 2.16 | 4.86 | 2.17 |

Within 0.03 of the baseline on every judge column: dropping one item and resampling the judge
didn't move the numbers, so the judge is stable run to run. These become the baseline's judge
numbers once calibration is scored.

## Baseline · `2026-10-15-8c8291f`

**Setup:** the Phase 1 pipeline, unchanged. `bge-small-en-v1.5` embeddings, top 20 by cosine
similarity (scored for retrieval), top 5 shown to `qwen3:8b` via Ollama (thinking off,
temperature 0). Judge: `qwen3:8b` with thinking on (see DECISIONS, "Judge sampling" and "Fixed
scores for declines"). 2,000 auto-graded items and 250 judge-graded items, run locally from
2026-10-15 07:55 to 23:45 CDT, at a cost of $0.

**Status:** auto-set numbers are final. The judge columns below are superseded: the baseline's
judge numbers are those of `2026-10-19-1dcce31-rejudge` above, from the calibrated rubric.

| slice | n | R@5 | R@20 | MRR | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cwe | 500 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | – | – | – | – |
| version-in | 500 | 0.160 | 0.258 | 0.112 | 0.158 | – | 0.000 | – | – | – | – |
| version-out | 500 | 0.152 | 0.252 | 0.112 | 0.060 | – | 0.006 | – | – | – | – |
| package-below | 500 | 0.377 | 0.509 | 0.508 | 0.116 | 0.371 | 0.008 | – | – | – | – |
| explain | 100 | 0.170 | 0.250 | 0.124 | – | – | 0.000 | 0.81 | 1.64 | 4.82 | 1.68 |
| recent | 100 | 0.070 | 0.160 | 0.040 | – | – | 0.000 | 0.92 | 1.31 | 4.84 | 1.28 |
| unanswerable | 50 | – | – | – | – | – | 0.000 | 0.94 | 4.92 | 5.00 | 5.00 |
| **all** | 2,250 | 0.168 | 0.250 | 0.174 | 0.084 | 0.186 | 0.003 | 0.88 | 2.16 | 4.86 | 2.18 |

**Latency and tokens:** p50 8.5 s and p95 53.6 s per answer (retrieval about 0.2 s; the rest is
local generation on a 16 GB M-series Mac). 3,206 input and 65 output tokens per answer on
average. The judge adds a median of 74 s per item. Cost is $0 in all cases.

### The one-line diagnosis

**The baseline fails at retrieval, not generation.** When the right advisory reaches the top 5,
the answers are good: judge correctness is 4.76 on `explain` (17 items) and 4.86 on `recent`
(7 items), and none of those answers is a decline. When it doesn't, the model declines (88% of
judge items) rather than inventing an answer, and hallucination stays at 0.3%. Every judge
question and nearly every auto question names a CVE or GHSA ID, and dense retrieval can't
match an ID string.

### Worst slices, from 10 failures each

**`cwe` (exact 0.000, 500/500 failed).** Every question is of the form "What CWE is
CVE-2019-10383?", and recall@20 is 0 on all 500. It isn't missing text: in a check of 100
items, the correct advisory's chunk contained the asked ID every time. But a bare ID carries no
meaning for `bge-small`, so the query embedding lands near whatever chunks are densest in
"CVE-…" strings. Five "hub" advisories fill 1,194 of the 2,500 top-5 slots: .NET runtime
advisories (`GHSA-38fq-h5hc-gwv8`, `GHSA-3qf9-qxfj-4whc`, …) whose summaries repeat a CVE ID. All
10 sampled failures were clean declines ("The provided advisories do not contain information
about CVE-…"), so the model behaves correctly given what it was shown. *Phase 3 fix: the
exact-ID fast path and full-text search (experiment 1).*

**`version-out` (exact 0.060, 470/500 failed).** There are two failures here:
1. *Retrieval (421 of 500):* the advisory isn't retrieved and the model declines with no verdict.
   This is the same ID-matching problem as `cwe`. Seven of the 10 sampled failures were this.
2. *Version reasoning (51 of 76 retrieved items wrong):* given the right advisory, the model is
   right only 33% of the time on versions outside the range, against 84% (67/80) on versions
   inside it. It leans toward "yes": it says the **fix version itself** is affected while quoting
   "patched in 3.1.7" (`auto-0664`, `auto-0678`, `auto-0874`), compares versions wrongly ("1.9.0 is
   earlier than 1.8.2", `auto-0702`), and answers "Yes, … is affected" with no reasoning at all
   (`auto-0656`, `auto-0762`). The same comparison errors show up in the `version-in` misses in
   the other direction ("2.8.2 is earlier than 2.14.0, so it is not affected", `auto-1263`).
   *Phase 3 fix: `version_in_range` (experiment 5) replaces the model's version arithmetic.*

**`recent` (judge correctness 1.31, 92/100 at 2 or below).** recall@5 is 0.07, the lowest of any
slice, and all 10 sampled failures are declines on a CVE the retriever didn't find. These
advisories postdate both models' training data, so nothing can be answered from memory. This
slice measures retrieval and nothing else, which makes it the cleanest before/after test for
experiment 1. One sampled decline got faithfulness 1 from the judge (`judge-120`), which looks
like a judge error. Calibration will show whether that's common.

### Other findings

- **`package-below` is the best slice (R@5 0.377)** because its questions name a package, which
  the embeddings can match. The answers are cautious: mean precision 0.56, recall 0.31, 58/500
  exact. With only 5 of a package's advisories shown, the model can't list the rest. Fixed
  chunking with package metadata (experiment 2) and the reranker (3) are aimed at this.
- **Hallucination is rare and mostly ID-shaped.** 7 of 2,250 answers: 4 fake IDs (two CVE IDs that
  exist nowhere in the database, one invented GHSA, and the literal placeholder
  `GHSA-xxxx-xxxx-xxxx`) and 3
  ungrounded versions. Another 4 answers cite real advisories that weren't shown to the model,
  so they came from memory.
- **Synthetic boundary versions don't distort the version slices.** The 140 items with a
  made-up neighbor version score the same as or better than real ones (version-in 0.26 vs 0.14,
  version-out 0.09 vs 0.06), because they're mostly npm, where retrieval does slightly better.
- **Known scorer limitation (yes/no):** an answer that says both "is not affected" and "versions
  before X are vulnerable" counts as no verdict, so a few correct answers score as wrong
  (`auto-0846`, `auto-0730`, `auto-0828`). Reading the verdict from the first sentence that has
  one would move exact by about +0.01 on each version slice, but it misreads about as many
  hedged answers the other way. The scorer is left as it is; the effect is under 1.5 points.

### Before the baseline is final

- [x] Grade the calibration sheet from the rerun (`make grade RUN=2026-10-16-45a4de5`); the
  `8c8291f` sheet is superseded
- [x] `make calibrate RUN=2026-10-16-45a4de5`: the answered stratum needs at least 85%
  agreement within ±1. Failed on faithfulness (79%) with the original rubric; passes with the
  tightened one (`JUDGE=rubric-v2`: 86% / 86% / 90% on answered rows, 92% / 92% / 94% on all
  50). See DECISIONS, "Calibration round 1".
- [x] Rejudge the 249 judge items with the tightened rubric: `2026-10-19-1dcce31-rejudge`
- [x] Update the judge columns above with the result, or note how far to trust them: superseded
  by `2026-10-19-1dcce31-rejudge`, with the decline-rule correction noted there

## Failed run · `2026-10-15-623688b`

Stopped after 5 of 250 judge items (2026-10-14 23:25 to 2026-10-15 02:16 CDT). At temperature
0, the judge's thinking looped forever on `judge-006` and timed out on all 10 attempts. Fixed
in `8c8291f` (see DECISIONS, "Judge sampling"). The 5 graded items aren't used. Log:
`2026-10-15-623688b.overnight.log`.
