# Results

Eval runs, newest first. Each run writes `<run-id>.jsonl` (one record per item, as it goes),
`<run-id>.json` (records plus summary) and `<run-id>.md` (summary per slice). The run ID is the
UTC date plus the git SHA. As with smoke outputs, run files are never edited afterwards;
corrections go here.

Phase 3 adds an experiments table below the baseline: change, metric before, metric after,
latency and cost delta.

## Phase 4 demo deploy · https://willpc.tail0495a.ts.net (PR #2)

**Setup:** the v0.1 pipeline (`configs/version-checks.yaml`) self-hosted on the Windows PC with
Docker Desktop: Postgres restored from the Mac's dump (`make db-dump`), the API with its page at
`/`, and Phoenix for traces; `qwen3:8b` on the PC's native Ollama. Tailscale Funnel serves it
publicly. Limits: one question at a time on the GPU, 3 a minute and 30 a day per visitor. $0.
Steps in `DEPLOY.md`; reasons in DECISIONS, "Phase 4 step 5".

**Checks, 2026-11-10:**

| check | result |
|---|---|
| eval gate on PR #2 (`2026-11-10-065e609-version-checks-ci`) | passed: correctness 0.925 (main 0.919), recall@5 0.987 (0.987), the same as the noise runs, so the spans change no answers |
| `/health` through the public relay (from the Mac, resolved by public DNS) | 43,091 chunks, as on the Mac |
| "What CWE is CVE-2021-44906?" through the relay | CWE-1321, cited, in 2.1 s (retrieval 0.45 s, generation 1.7 s) |
| 4 questions in a minute from one address | 3 answered, the 4th refused with 429 and `Retry-After: 48` |
| the page from a phone on mobile data | works (the outline's checkpoint) |
| traces | each question in Phoenix as ask → retrieve, check_versions, generate |

**Not yet confirmed:** that the per-visitor rate limit sees each visitor's own address through
Funnel. If Funnel doesn't add `X-Forwarded-For`, all visitors share one count of 3 a minute,
which is stricter, not looser. To check: from a second address, ask within a minute of using up
the first one's limit.

**Known gap, found while testing:** the version check runs only for the eval's phrasings
("Is npm package lodash 4.17.20 affected by CVE-…?", "… below version …"). A free-form "Is lodash
4.17.20 affected by any advisories?" got no check, and the model wrongly put 4.17.20 inside a
"< 4.17.19" range. The page's examples use the recognised phrasings and say so; a broader parser
is a pipeline change for after v0.1.

## Phase 4 CI gate checkpoint · `2026-11-10-b2c240f-version-checks-ci` (PR #1, closed)

**Change:** a test PR that deliberately broke retrieval: `retrieve_hybrid` skipped the exact-ID
lookup, so advisories named in a question weren't put first. Not merged. Run 2026-11-10 by the
eval gate workflow on the self-hosted Mac runner, 200 questions from `evals/data/ci.txt`, about
17 minutes, $0.

**Expected, set before the run:** the gate fails on recall@5; `check` passes. Both as expected.

| metric | main (`2026-10-22-64dc494`) | broken PR | change |
|---|---|---|---|
| correctness (gated) | 0.919 | 0.887 | -0.032 |
| recall@5 (gated) | 0.987 | 0.669 | -0.318 |
| judge correctness | 4.875 | 2.8 | -2.075 |
| hallucinated | 0.0 | 0.0 | 0 |

Both gated metrics fell past the 2-point limit. Correctness fell only 3 points, probably because
120 of the 160 auto items are version questions, which get computed checks (not checked per
slice). On
unchanged code two runs of the same 200 questions gave identical answers (DECISIONS, "the CI
gate"), so the threshold is well clear of the noise.

## Phase 4 agent eval, tier rules · `2026-11-08-d9f6063-agent` (kept)

**Change:** dev-only dependencies are "probably safe" whatever their KEV, EPSS or severity: the
prompt's "fix now" and "fix soon" require a production dependency, and `submit_triage` leaves
out dev-only findings it is given (see DECISIONS, "Agent tier rules"). Everything else as in
`2026-11-08-6842988-agent`. Run 2026-11-08 in one attempt, about 12 minutes, $0.

**Criteria, set before the run:** all 20 repos submit, at most 13 false positives, agreement@5 at
least 0.48. All met.

| | target | v2 (`6842988`) | tier rules | |
|---|---|---|---|---|
| repos with a triage | 20 | 20 | 20 | met |
| false positives | ≤ 13 | 18 | **8** | met |
| agreement@5 | ≥ 0.48 | 0.48 | 0.49 | met |
| agreement, npm / PyPI | | 0.36 / 0.60 | 0.42 / 0.56 | |
| unsupported claims | | 81 | 60 | |
| seconds per repo | | 35 | 35 | |

`osv-scanner`: 0.41 and 26 false positives. Signal sort: 0.68 and 4.

### Findings

- **False positives fell from 18 to 8, all on npm.** 13 went away (`lodash` ×3, `minimist` ×3,
  `decode-uri-component` ×2, `tar`, `qs`, `jquery`, `jquery-ui`, `@angular/common`) and 3 new
  ones appeared (`@angular/compiler`, `minimist@1.2.5`, `express`). The rule explains most of
  the removals: NodeGoat's three `lodash` versions, `minimist`, `tar` and `qs` are dev-only in
  their lockfiles. `@angular/common` (bitwarden-web, not dev-only) and `jquery`/`jquery-ui`
  went away because the agent picked differently this run, which is noise.
- **`submit_triage` left out dev-only findings on 6 npm repos** (40 in all, 11 on NodeGoat), so
  the model kept submitting them despite the prompt. The code check, not the prompt, did most
  of the work.
- **What's left:** `minimist` ×4, `y18n` ×2, `@angular/compiler` and `express`, in
  dependencies the lockfile doesn't mark dev-only.
- **Agreement:** npm rose 0.36 → 0.42 (NodeGoat 0.20 → 0.60, mattermost-webapp 0.60 → 1.00;
  codimd 0.20 → 0.00 with only 2 package versions ranked).
- **Noise:** PyPI fell 0.60 → 0.56 entirely from zulip (0.60 → 0.20, ranking 1 package
  version). The rule can't affect PyPI, since requirements files mark nothing dev-only. So one
  repo can move 0.4 between runs on noise alone, which is the scale to read the other per-repo
  changes against.
- **Unsupported claims fell from 81 to 60** with no change aimed at them; also likely noise.

## Phase 4 agent eval, submission fix · `2026-11-08-6842988-agent` (kept)

**Change:** two fixes for the 3 repos where the agent never submitted in `2026-10-25-d1057ae-agent`
(see DECISIONS, "Agent submission fix"). Everything else is the same: repos, labels, settings and
the PC. Run 2026-11-08 in one attempt, about 12 minutes, $0. Scores in
`2026-11-08-6842988-agent.md`.

- **v1 (`54ea3b8`):** a reply with no tool call is asked again for the submission as JSON
  decoded against `submit_triage`'s schema. It was stopped after 11 repos with 3 failures
  (`2026-11-08-54ea3b8-agent/results.json`): the JSON ran past the 4,096-token output cap on
  big npm repos, and parse-server's finding IDs were mangled.
- **v2 (`6842988`):** submissions are capped at 15 items with reasons of at most 160 characters
  (prompt, spec and schema), a mangled ID is read by its leading `F<n>`, and the JSON ask isn't
  repeated without a send-back in between.

**Criteria, set before the run:** at least 19 of 20 repos submit, mean agreement@5 at least
0.40, at most 13 false positives.

| | target | `d1057ae` | v2 | |
|---|---|---|---|---|
| repos with a triage | ≥ 19 | 17 | 20 | met |
| agreement@5 | ≥ 0.40 | 0.40 | 0.48 | met |
| false positives | ≤ 13 | 13 | 18 | **missed** |
| agreement, npm / PyPI | | 0.32 / 0.48 | 0.36 / 0.60 | |
| seconds / tokens per repo | | 62 / 30.9k | 35 / 24.9k | |
| unsupported claims | | 73 on 5 repos | 81 on 6 repos | |

`osv-scanner` on the same run: 0.41, 26 false positives (0.14 npm / 0.68 PyPI). The signal sort:
0.68, 4.

**Kept despite the missed criterion** (the repo owner's call): the false-positive limit was set at
exactly the old count, and the target isn't moved after the fact. The miss is recorded here.

### Findings

- **The fix works:** every repo submitted. The three that failed before now score 0.20
  (jitsi-meet), 0.60 (netbox) and 0.40 (posthog).
- **Per repo against `d1057ae`:** 5 better, 2 worse (bitwarden-web and bedrock, both
  0.80 → 0.60), 13 the same. Against `osv-scanner`: 6 better, 4 worse, 10 the same.
- **The 5 extra false positives are all npm:** codimd 3, jitsi-meet 1 (it ranked nothing
  before), bitwarden-web 1, parse-server 1, less uptime-kuma's 1. All 18 are build tooling in
  "fix soon" (`minimist` six times, `y18n`, `decode-uri-component`, `tar`) or frontend libraries
  (`lodash`, `jquery`, `jquery-ui`, `@angular/common`). The prompt puts "a fix-now case in a
  dev-only dependency" in "fix soon", and these are where that lands.
- **The model ignores the 15-item limit in tool calls.** 9 repos submitted more, up to 40, and
  the loop kept the first 15. Only the schema-constrained retry is held to it.
- **The JSON retry was needed on only 2 repos** (uptime-kuma, netbox). Most of the gain came
  from shorter submissions and lenient IDs, which also halved output tokens (3,580 → 1,956).
- **Unsupported claims rose to 81.** Three repos (saleor 21, zulip 16, jitsi-meet 14) kept
  theirs after the one send-back.
- **Noise:** with 20 repos, both +0.08 agreement and +5 false positives are within what a rerun
  can move. Ollama isn't fully deterministic at temperature 0.
- **Test-set caveat:** both fixes came from the eval repos' traces. They target failure modes
  (unparseable or overlong submissions, mangled IDs), not answers, and no scores or labels were
  looked at while making them.

### Next

- The false positives: dev-only and frontend dependencies in "fix soon". A change to the tier
  rules is its own before/after against this run.

## Phase 4 agent eval · `2026-10-25-d1057ae-agent`

**Setup:** the triage agent (`qwen3:8b` on the PC, thinking off, temperature 0, at most 30 tool
calls) and the baseline, osv-scanner 2.7.0 sorted by highest CVSS, each run on the 20 pinned
repos in `evals/data/agent_repos.jsonl`. Scored against the hand-reviewed labels in
`evals/data/agent_labels.jsonl` (see DECISIONS, "Phase 4 step 3: the agent eval's design").
Run on 2026-10-25 in one attempt, $0. Scores in `2026-10-25-d1057ae-agent.md`, per-repo results in
`2026-10-25-d1057ae-agent/results.json`; traces and osv-scanner output stay local.

**Labels:** reviewed by the repo owner. 18 of 20 repos were edited from the draft and 2 kept
(healthchecks, which has only 2 vulnerable package versions, and defectdojo). On average 68% of
the draft's top 5 stayed in the labelled top 5.

| system | agreement@5 | false positives | tool calls | seconds | agreement, npm / PyPI |
|---|---|---|---|---|---|
| osv-scanner, CVSS sort | 0.41 | 26 | 1.1 | 1.9 | 0.14 / 0.68 |
| agent | 0.40 | 13 | 5.6 | 61.8 | 0.32 / 0.48 |
| agent, the 17 repos it submitted on | 0.47 | 13 | | | 0.36 / 0.60 |
| draft labels' signal sort (reference) | 0.68 | 4 | | | 0.60 / 0.76 |

Agreement@5 is the mean over repos of the share of the labelled top 5 a system also puts in its
top 5. False positives are labelled-safe package versions in a top 5, summed over repos. The
agent used about 27k input and 3.6k output tokens per repo.

### Findings

- **Overall, the agent ties the baseline on agreement (0.40 vs 0.41) with half the false
  positives (13 vs 26).** Per repo, the agent is better on 4, osv-scanner on 4, and 12 tie.
  With 20 repos, a 0.01 gap means nothing.
- **The two systems fail in opposite ecosystems.**
  - **npm:** the agent is ahead, 0.32 vs 0.14. osv-scanner's CVSS sort fills the top 5 of
    large npm trees with build tooling: `minimist`, `loader-utils`, `handlebars`, `webpack`.
    That's 26 false positives, all on npm. The agent's tool output lists production
    dependencies first, which helps.
  - **PyPI:** osv-scanner is ahead, 0.68 vs 0.48. These repos have few vulnerable packages,
    so a CVSS sort does well. The agent lost most of its points here to failures rather than
    bad judgment: two of its three non-submissions (netbox and posthog, where osv-scanner
    scored 1.00 and 0.60) and thin rankings (zulip: 1 package version ranked, 0.20).
- **Neither system beats the signal sort the draft labels were built from** (0.68, 4 false
  positives). That number is biased upwards, because the labels were edited from that draft.
  Even so, it is a deterministic sort with no model calls.
  - **The agent follows those signals only partly:** on the 17 repos it submitted on, its top
    5 shares 2.5 package versions with the draft's.
  - **On those same repos it scores lower than the draft (0.47 vs 0.67).**
  - **What this means for later changes:** the signal sort is the baseline to beat, alongside
    osv-scanner.
- **The agent didn't submit on 3 of 20 repos** (jitsi-meet, netbox, posthog). Each run ended
  with two replies of 1,265 to 4,096 output tokens that held neither text nor a tool call. This
  matches trial run 2: most likely a `submit_triage` call that Ollama couldn't parse. The one
  reminder didn't recover any of them, so they score 0.
- **73 unsupported claims, on 5 repos, stayed in the triage after the one send-back** (the
  hallucination count): etherpad-lite 28, parse-server 19, defectdojo 13, bedrock 11,
  NodeGoat 2.
- **osv-scanner couldn't read 3 of the npm lockfiles** (NodeGoat, jitsi-meet, codimd) until it
  was retried on a copy without npm 6's `"resolved": false` fields. Its scores above are from
  the retry.

### Next

- Fix the empty replies at submission, and rerun as a before/after against this run.
- Add the signal sort as a scored system in `make agent-eval`, so it doesn't depend on the
  labels' draft.
- Keep these labels fixed from now on: they are the test set, and the agent isn't tuned on
  their answers.

## Experiment 6: route lookups to a small model · `2026-10-24-11d2d6b-routing-4b` (reverted)

**Change:** `configs/routing-4b.yaml`, which is `version-checks` plus `lookup_model:
qwen3:4b-instruct`. A rule-based router sends lookups to the small model: questions with a
computed version check, or ones naming an advisory and asking for its CWE, severity or fixing
version. That's 2,028 of 2,249 items: all of `cwe`, `version-in`, `version-out` and
`package-below`, 20 `recent` and 8 `unanswerable`. Everything else, and the judge, stay on
`qwen3:8b` (see DECISIONS, "Experiment 6 hypothesis" and its amendment).

Generated and judged on the PC from 2026-10-23 19:29 to 21:19 CDT in one attempt, 0 errors, $0.
It's compared against `2026-10-22-64dc494-version-checks`. **Cost** is PC generation seconds per
correct answer over the four routed exact slices.

**Model selection, on the first 50 items of each routed auto slice** (preview files
`…-routing-1.7b-preview.md` and `…-routing-4b-preview.md`):

- **`qwen3:1.7b` failed the selection rule:** `cwe` 0.98 → 0.88 and `version-out` 1.00 → 0.72.
  All 14 `version-out` misses are correct "not affected" verdicts the scorer couldn't parse,
  because the same answer also quotes which versions *are* affected. Its `cwe` misses are real:
  one CWE given where several apply. It was the best of the three on `package-below` (0.82
  against 8b's 0.70).
- **`qwen3:4b` is now a thinking-only build** that ignores `think: false`. It was stopped after
  63 items, before any comparison (`…-routing-4b-thinking-aborted`), and replaced by
  `qwen3:4b-instruct`.
- **`qwen3:4b-instruct` passed the rule:** equal or better on every slice, but only 9% cheaper
  per correct answer. The full run went ahead by the user's choice, to measure accuracy on all
  routed items.

| slice | model | exact | F1 | halluc. | J-correct | gen s / correct | out tok |
|---|---|---|---|---|---|---|---|
| cwe | 4b | 0.94 → **0.99** | 0.98 → 0.99 | 0 → 0 | – | 1.80 → **1.03** | 38 → 33 |
| version-in | 4b | 1.00 → 1.00 | – | 0 → 3 | – | 1.69 → 1.32 | 52 → 81 |
| version-out | 4b | 1.00 → 1.00 | – | 0 → 1 | – | 1.12 → 1.22 | 53 → 108 |
| package-below | 4b | 0.76 → 0.74 | 0.92 → 0.90 | 1 → 1 | – | 3.20 → 3.00 | 114 → 183 |
| explain | 8b | – | – | 1 → 1 | 5.00 → 5.00 | – | 193 → 194 |
| recent | 8b + 4b (20) | – | – | 0 → 0 | 4.88 → **4.98** | – | 141 → 150 |
| unanswerable | 8b + 4b (8) | – | – | 1 → 1 | 4.84 → 4.76 | – | 45 → 45 |
| **routed exact slices** | | 0.926 → 0.932 | | 1 → 5 | | **1.87 → 1.55 (−17%)** | |
| **all** | | 0.93 → 0.93 | 0.95 → 0.95 | 3 → 7 | 4.92 → 4.94 | | |

Hallucination counts are answered items flagged. Per answered item: 3 of 2,207 → 7 of 2,206.

**Latency:** generation time on routed items fell (p50 1.58 → 1.17 s; p95 3.1 → 3.2 s). All-item
answer p50 fell from 1.68 to 1.32 s, and p95 was unchanged (4.18 → 4.23 s). The run took
1 h 50 min.

**Against the hypothesis:**

- **The cost saving was much smaller than predicted** (−17% against "at least 40%"). Per token
  the 4b model is about twice as fast, but it writes 1.6 times as many tokens on routed items.
  It quotes ranges and adds notes where 8b gives a one-line verdict. On `version-out` it ends up
  slower than 8b.
- **Accuracy beat the prediction.** `cwe` rose from 0.94 to 0.99 instead of falling. 8b gives
  only the first CWE when an advisory has several (auto-0007: CWE-280, where the answer is 280,
  502 and 755), and 4b lists them all. `package-below` fell only 0.03, against a predicted 0.06,
  and its items with more than 5 groups improved (0.66 → 0.71).
- **The judge slices improved slightly** (`recent` 4.88 → 4.98): the 20 routed "Which version
  fixes …" answers list more of the fixed versions, and 5 earlier omission failures (judge-128,
  -158, -161, -174, -184) now score 5.
- **Hallucinations rose, as predicted:**
  - Real (3), all the 4b model miscopying the CVE number from the question: auto-1003
    (CVE-2026-33331 → "CVE-2026-3333"), auto-1121 and auto-1122 (CVE-2022-29623 → 29603 and
    29673).
  - Versions read off a stated bound (2): auto-0799 ("11.0.0" from `< 11.0.0a0`) and auto-1851
    ("0.8.6" from `<= 0.8.6rc0`).
  - Carried over from 8b (2): judge-096 and judge-208.
- **judge-219 dropped from 5 to 1.** It's a fake-CVE `requests` question routed to 4b, and the
  answer says "not affected … based on the given information". This is the overclaim experiment
  5 noted. Here the judge penalised it, though it gave the same wording 5 in experiment 5, so the
  judge isn't consistent on this pattern.

**Verdict: revert** (see DECISIONS, "Experiment 6 result"). Cost per correct answer fell 17%,
short of the 25% threshold, and hallucination per answered item rose from 3 to 7. The exact and
judge clauses held. `configs/version-checks.yaml` stays the reference.

## Experiment 4: `bge-m3` embeddings · retrieval preview only (reverted)

**Change:** `configs/bge-m3.yaml`, which is `version-checks` with the fixed-size windows embedded
by `BAAI/bge-m3` (568M parameters, 1,024 dimensions) instead of `bge-small-en-v1.5` (33M, 384).
The new embeddings go into their own tables (`chunks_fixed_m3`, `chunk_search_fixed_m3`), and
bge-m3 is served by Ollama on the PC's GPU (see DECISIONS, "Experiment 4 hypothesis"). The
deciding metric is `package-below` recall@5, the user's choice, since recall@20 is already 1.00
everywhere.

**No full run.** The preview fails the keep rule, so the experiment was reverted on it, by the
user's choice. Files: `2026-10-23-b0d8061-dirty-bge-m3.retrieval.md`, and the reference rerun on
the same code, `2026-10-23-b0d8061-dirty-version-checks.retrieval.md`. Embedding the 74,974
windows took three attempts between 2026-10-22 18:40 and 2026-10-23 10:06 CDT. Three requests to
the PC hung until the 600 s client timeout, and each restart resumed where the last stopped.

| embedding model | `package-below` R@5 | `package-below` MRR | all R@5 | p50 ms | p95 ms |
|---|---|---|---|---|---|
| bge-small (reference, rerun on this code) | 0.904 | 0.986 | 0.978 | 30 | 96 |
| bge-m3 | 0.904 | 0.991 | 0.978 | 65 | 110 |

**Item by item, the models tie on `package-below`:** recall@5 is identical on 466 of 500 items,
better with bge-m3 on 17 and worse on 17. Every other slice stays at recall@5 and recall@20 1.00
(pinned by the exact-ID path). The reference reproduces the 2b preview's numbers exactly, so the
refactor didn't change the default path. Cost delta $0.

**Against the hypothesis:** as predicted (0.904 ± 0.03), and for the predicted reason. Within one
package, which advisories apply below a version is decided by ranges, not by meaning, and fusion
with full-text search fixes much of the order. Latency rose by about 35 ms at p50, close to the
predicted LAN round trip. Some of that is the runtime (Ollama over the LAN against local ONNX),
not the model.

**Verdict: revert.** `configs/version-checks.yaml` stays the reference. The bge-m3 tables and the
model on the PC are kept, so the result can be reproduced without re-embedding.

## Experiment 3: cross-encoder reranker · retrieval preview only (reverted)

**Change:** `configs/reranker.yaml`, which is `version-checks` plus `reranker:
BAAI/bge-reranker-base`. A cross-encoder reorders the top 20 candidates before the top 5 are
kept, and advisories named by ID stay first (see DECISIONS, "Experiment 3 hypothesis").
`configs/reranker-minilm.yaml` swaps in `Xenova/ms-marco-MiniLM-L-6-v2` as a reference. Both run
through fastembed on the Mac's CPU (M1 Pro).

**No full run.** The retrieval preview alone fails the latency clause, so the experiment was
reverted on the preview, by the user's choice (DECISIONS, "Experiment 3 result"). Files:
`2026-10-22-34fae01-dirty-reranker.retrieval.md` and `…-reranker-minilm.retrieval.md`; the code
is the commit that records this result.

| retrieval | `package-below` R@5 | `package-below` MRR | all R@5 | p50 ms | p95 ms |
|---|---|---|---|---|---|
| none (`version-checks`, from the 2b preview) | 0.904 | 0.986 | 0.978 | 27 | ~60 |
| MiniLM-L6 | 0.911 | 0.996 | 0.980 | 708 | 854 |
| bge-reranker-base | 0.908 | 0.995 | 0.979 | 3,961 | 4,783 |

Every other slice stays at recall@5 1.00, R@20 is unchanged everywhere (the reranker only
reorders the top 20), and the cost delta is $0.

**Against the hypothesis:**

- **`package-below` recall@5 moved by less than 0.01**, inside the predicted 0.90 ± 0.03. MRR
  rose from 0.986 to 0.995, so the first advisory shown is right slightly more often. With the
  version check already showing every advisory it lists, that wouldn't reach the answers.
- **Latency was far above the prediction** of several hundred ms. bge-reranker-base adds about
  4 s at p50 and 4.7 s at p95 to retrieval alone, against a 1 s budget for the whole answer.
  Pinned items pay it too (`cwe` p50 4.7 s): their 19 filler candidates are still reranked, each a
  window of up to about 1,500 characters. `package-below` is cheaper (p50 0.6 s) only because a
  package has fewer candidates.
- MiniLM is 5–6 times faster and scores as well here, but still adds about 0.8 s at p95 for no
  measurable gain.

**Verdict: revert.** `configs/version-checks.yaml` stays the reference. The reranker stays
available as a config option, so a set with free-text questions (where a reranker usually helps
most) could test it later.

## Experiment 5: computed version checks · `2026-10-22-64dc494-version-checks`

**Change:** `configs/version-checks.yaml`, which is `fixed-size` plus `version_checks: computed`
(see DECISIONS, "Experiment 5 hypothesis" and "build"). When a question names
"<ecosystem> package <name>" with a version, code computes the answer from the `affected` tables
and puts it in a `<version_check>` block ahead of the question. List checks also show every
advisory they name, up to 15 sources. The model still writes the answer.

Generated and judged on the PC at $0, with 0 errors. Run out of the outline's order, before
experiments 3 and 4. The first launch (22:17 CDT on 2026-10-21) stalled after 52 items when the
Mac lost its route to the PC (`No route to host`, apparently macOS Local Network permission lost
when the launching shell closed). It was relaunched at 22:33 from a new shell, resumed under the
same run ID and finished at 00:20. The 52 items written before the stall were generated by the
same code and config. It's compared against `2026-10-21-2de6645-fixed-size`.

| slice | R@5 | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|
| cwe | 1.00 → 1.00 | 0.94 → 0.94 | 0.98 → 0.98 | 0.000 → 0.000 | – | – | – | – |
| version-in | 1.00 → 1.00 | 0.80 → **1.00** | – | 0.002 → 0.000 | – | – | – | – |
| version-out | 1.00 → 1.00 | 0.53 → **1.00** | – | 0.004 → 0.000 | – | – | – | – |
| package-below | 0.90 → 0.90 | 0.25 → **0.76** | 0.68 → **0.92** | 0.002 → 0.002 | – | – | – | – |
| explain | 1.00 → 1.00 | – | – | 0.01 → 0.01 | 0.00 → 0.00 | 5.00 → 5.00 | 5.00 → 5.00 | 4.92 → 4.92 |
| recent | 1.00 → 1.00 | – | – | 0.00 → 0.00 | 0.00 → 0.00 | 4.88 → 4.88 | 4.94 → 4.94 | 5.00 → 5.00 |
| unanswerable | – | – | – | 0.02 → 0.02 | 0.90 → 0.84 | 4.84 → 4.84 | 4.84 → 4.84 | 4.84 → 4.84 |
| **all** | 0.98 → 0.98 | 0.63 → **0.93** | 0.83 → **0.95** | 0.003 → 0.001 | 0.18 → 0.17 | 4.92 → 4.92 | 4.94 → 4.94 | 4.94 → 4.94 |

Hallucination per answered item: 6 of 2,204 → 3 of 2,207.

**Latency and cost:** answer p50 1.71 → 1.68 s, p95 3.75 → 4.18 s. The p95 rise is
`package-below` (3.6 → 5.5 s): its mean prompt grows from 1,295 to 1,839 tokens because the
advisories a list check names are shown too, and its answers are longer (93 → 114 tokens). On
the two verdict slices, prompts grow by about 170 tokens, but answers shrink (68–76 → 52–53
tokens) and both p50 and p95 fall. Each check takes about 1 ms. Cost delta $0.

**Against the hypothesis:**

- **`version-in` and `version-out` reached 1.00 exact** (500 of 500 each), against the predicted
  over 0.95 and over 0.85. Unparsed verdicts fell from 45 and 65 to 0: with the verdict given,
  answers open with a plain "Yes" or "No". 336 items flipped from wrong to right and none went
  the other way.
- **`package-below` reached 0.76 exact and 0.92 F1**, against the predicted over 0.70 and over
  0.90. The 77 items that expect more than 5 advisory groups went from 0.00 to 0.66 exact (F1
  0.43 → 0.87). The other 423 went from 0.30 to 0.78 (F1 0.73 → 0.93). 258 items flipped to
  right and 2 to wrong.
- **`cwe`, `explain` and `recent` are unchanged, as predicted.** They get no block, so their
  prompts are byte-identical, and with a seeded judge their scores match the reference item for
  item.
- **Hallucination fell from 6 to 3, against the predicted 6 or fewer.** The three range-derived
  versions from 2b (auto-0524, -1085, -1418) and the `GHSA-xxxx-xxxx-xxxx` placeholder
  (auto-1780) are gone. No answer in this run contains the placeholder.
- **The fake-CVE `requests` declines didn't hold in form.** The judge still gives all four a 5,
  but where 2b said "not possible to determine", all four answers now open with "No, PyPI package
  requests 2.31.0 is not affected by CVE-…", followed by "there is no advisory … with that ID".
  The decline detector counts 1 of the 4 (judge-214) as a decline, so the slice's decline rate
  falls from 0.90 to 0.84. The block's "no advisory has that ID" seems to be read as a "No"
  verdict. Stating "not affected" about a CVE the database doesn't know overclaims slightly.
  Neither the judge nor the detector penalises it.

**Failure review:**

- **`package-below`: 119 misses, all omissions.** 118 of them have precision 1.0, so the model
  still leaves out advisories the block names, but never adds a wrong one:
  - **59 list only the advisories whose bound equals the asked version**, the same pattern as
    in 2b. For @keystone-6/auth below 1.0.2, the block lists GHSA-hrgx (< 1.0.2) and GHSA-jqxr
    (< 7.0.0), and the answer gives only GHSA-hrgx (auto-1513). For python-multipart below 0.0.7,
    it gives 1 of the 9 the block lists (auto-1531). This happens despite the block's "All N
    apply … the answer lists every one". The model seems to read "below version X" as "fixed in
    X".
  - **60 list some of the others but not all**, usually dropping 1–3 from a list of 3–12.
  - The 2 items that flipped to wrong are like this too: auto-1967 lists 1 of 2, and auto-1995
    lists 4 of 5.
  - auto-1844 (Django) is the eval set's own error, noted in the experiment 5 build entry. The
    answer correctly lists far more than the 3 expected, so precision is 0.06.
- **Hallucination flags, read by hand:**
  - Real (2), both carried over unchanged from 2b, since neither slice gets a block: judge-096
    (the doubled year) and judge-208 (the miscopied CVE number in a correct decline).
  - A version read off a stated bound (1): auto-1510 says "up to 0.12.6" for a block range of
    "< 0.12.7".

**Verdict: keep** (see DECISIONS, "Experiment 5 result"). All three exact slices improve,
judge correctness holds at 4.92 and hallucination per answered item falls. All three of the
rule's clauses hold without an override.

## Experiment 5: computed version checks · `2026-10-22-64dc494-version-checks`

**Change:** `configs/version-checks.yaml`, the 2b config plus `version_checks: computed`. npm and
PyPI version questions get a `<version_check>` block computed from the `affected` tables
(`api/checks.py`). A list check's advisories are also shown as sources, up to 15. See DECISIONS,
"Experiment 5 hypothesis" and "build". It ran before experiments 3 and 4, by choice.

The run was generated and judged on the PC from 2026-10-21 22:17 to 2026-10-22 00:20 CDT, at $0.
From 22:30 to 22:34 the PC dropped off the network ("No route to host"). Four attempts failed
before reaching the model, then the run resumed from item 52 under a fresh `overnight.sh`
(`results/overnight-20261021T221708.log`, then `…T223356.log`). No answer was lost or cut off.
It's compared against `2026-10-21-2de6645-fixed-size`.

| slice | R@5 | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite |
|---|---|---|---|---|---|---|---|---|
| cwe | 1.00 → 1.00 | 0.94 → 0.94 | 0.98 → 0.98 | 0.000 → 0.000 | – | – | – | – |
| version-in | 1.00 → 1.00 | 0.80 → **1.00** | – | 0.002 → 0.000 | – | – | – | – |
| version-out | 1.00 → 1.00 | 0.53 → **1.00** | – | 0.004 → 0.000 | – | – | – | – |
| package-below | 0.90 → 0.90 | 0.25 → **0.76** | 0.68 → **0.92** | 0.002 → 0.002 | – | – | – | – |
| explain | 1.00 → 1.00 | – | – | 0.01 → 0.01 | 0.00 → 0.00 | 5.00 → 5.00 | 5.00 → 5.00 | 4.92 → 4.92 |
| recent | 1.00 → 1.00 | – | – | 0.00 → 0.00 | 0.00 → 0.00 | 4.88 → 4.88 | 4.94 → 4.94 | 5.00 → 5.00 |
| unanswerable | – | – | – | 0.02 → 0.02 | 0.90 → 0.84 | 4.84 → 4.84 | 4.84 → 4.84 | 4.84 → 4.84 |
| **all** | 0.98 → 0.98 | 0.63 → **0.93** | 0.83 → **0.95** | 0.003 → 0.001 | 0.18 → 0.17 | 4.92 → 4.92 | 4.94 → 4.94 | 4.94 → 4.94 |

Hallucination per answered item: 6 of 2,204 → 3 of 2,207.

**Latency and cost:**
- Answer p50 1.7 → 1.7 s; p95 3.8 → 4.2 s.
- `package-below` p95 rose from 3.6 to 5.5 s, because packages with more than 5 advisory groups
  now show up to 15 sources.
- Prompts grew by about 170 tokens on version questions and 540 on `package-below`.
- Output on version questions fell from 68–76 to 52–53 tokens: the model states the verdict
  instead of reasoning about ranges.
- Cost delta $0.

**Against the hypothesis:**
- All four predictions on the exact slices were beaten:
  - `version-in` 1.00 (predicted over 0.95)
  - `version-out` 1.00 (over 0.85)
  - `package-below` exact 0.76 (over 0.70) and F1 0.92 (over 0.90)
- The 2b scorer problem with `version-out` (mixed phrasing that `scoring.verdict` couldn't
  parse) disappeared: the answers now open with a plain verdict. So 1.00 needs no
  first-sentence fallback.
- `cwe`, `explain` and `recent` are identical, as predicted (no block). The `recent` and
  `explain` answers match 2b word for word on most items.
- Hallucination fell, as predicted.

**Failure review:**

- **`package-below` (119 misses):** 118 are omissions (precision 1.0). The block lists every
  advisory and the sources include them all, yet the model still shortens some lists.
  - Exact answers: 330 of 423 items with 5 groups or fewer, and 51 of 77 with more than 5
    (none in 2b).
  - Examples: auto-1513 lists 1 of 2, auto-1515 2 of 5, auto-1506 3 of 7.
  - The remaining fix is to assemble the list in code, not in the model's writing. That's an
    answer-format change, so it's left for a later experiment.
- **`unanswerable`:** the decline rate fell from 0.90 to 0.84 because 3 of the 4 fake-CVE
  `requests` questions now answer "No, … is not affected … there is no advisory … with the ID"
  instead of declining. The judge gives them 5, as before. But "no advisory in the database"
  doesn't prove "not affected", and the block's wording ("nothing to check") let the model draw
  the stronger conclusion. The block for an unknown ID should say plainly that the database
  can't answer the question.
- **Hallucination flags, read by hand (3):** judge-096 (doubled CVE year) and judge-208
  (miscopied CVE in a decline) are the same slips as in 2b. The one new flag is auto-1510, a
  version written in a `package-below` answer. All the range-derived version flags of 2a and
  2b are gone.

**Verdict: keep** (see DECISIONS, "Experiment 5 result"). `version-in`, `version-out` and
`package-below` exact all improve, judge correctness holds at 4.92, and hallucination per
answered item falls. All clauses hold.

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
