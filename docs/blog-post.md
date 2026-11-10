# My RAG pipeline couldn't find a CVE by its own name

I asked my vulnerability Q&A system 500 questions of the form "What CWE is CVE-2021-44906?".
Every one names the advisory it's about, with the exact ID stored in the database. The baseline
retrieved the right advisory for **none** of them: recall@5 was 0.00.

That number is the most useful thing the project produced, because it's so easy to miss. The
answers didn't look broken. All 500 said some version of "the provided advisories do not contain
information about CVE-…", which is the right thing to say when retrieval fails, and a demo that
asked three friendly questions would never have noticed. It took a 2,249-question eval to see that the system
answered 8% of checkable questions correctly.

This post is about getting that to 93%, for $0, with an 8B model running on a home PC. It's also
about the two decisions that mattered most: taking version comparisons away from the model, and
what to do when two vulnerability databases disagree.

## The setup

VulnScope answers questions about npm and PyPI security advisories: "Is npm package lodash
4.17.20 affected by CVE-2021-23337?", "Which advisories affect PyPI package jinja2 below version
3.1.4?", "How does this prototype pollution bug work?". It searches 44,660 advisories from
GitHub's advisory database (GHSA) and OSV, and answers with `qwen3:8b` through Ollama, citing
the advisory IDs it used.

Before changing anything, I built the eval:

- **2,000 auto-graded questions** generated from the data itself: the CWE of a named CVE,
  whether a version is inside or outside an advisory's affected range, and which advisories
  affect a package below a version. Each has one right answer the scorer can check.
- **249 open-ended questions** (explanations, recent advisories, and 50 that can't be answered
  from the corpus) graded 1–5 by an LLM judge. I hand-graded a sample and tightened the rubric
  until the judge agreed with me within one point at least 85% of the time.

The baseline was deliberately naive: embed each advisory, take the five nearest to the question,
hand them to the model. It scored 0.08 exact match, declined 88% of the open-ended questions,
and, as above, couldn't find a CVE by name.

## Why embeddings can't find an ID

An embedding model turns text into a point in space so that similar meanings land near each
other. "CVE-2021-44906" doesn't have a meaning. To the model it's a string of digits that looks
much like every other CVE number, so the question lands near whichever advisories happen to
discuss similar-looking identifiers, not near the one it names.

The fix is old-fashioned: if the question contains something shaped like an advisory ID, look
it up exactly, with every record that lists it as an alias, and put those results first. Fill the
rest of the top five by fusing two rankings, vector similarity and Postgres full-text search,
with reciprocal rank fusion. That one change took recall@5 from 0.17 to 0.88 overall and to 1.00
on every question that names an ID. Judge correctness on the open-ended set went from 2.18 to
4.64, mostly because the model stopped declining questions it now had the sources for.

## One experiment at a time

From there I ran experiments one at a time, each with its keep rule written down beforehand.
Most were measured on the full suite; the reranker and the embedding model were decided on
retrieval alone:

| # | change | what moved | verdict |
|---|---|---|---|
| 1 | exact-ID lookup + hybrid search | recall@5 0.17 → 0.88 | kept |
| 2a | a metadata header (package, versions, CWEs) on every chunk | exact 0.33 → 0.57 | kept |
| 2b | fixed-size chunks, and search limited to the package the question names | recall@5 0.91 → 0.98 | kept |
| 5 | version questions answered from code | exact 0.63 → 0.93 | kept |
| 3 | a cross-encoder reranker | +0.004 recall on one slice, +4.7 s at p95 | reverted |
| 4 | a larger embedding model (`bge-m3`) | no change | reverted |
| 6 | send simple lookups to a 4B model | −17% cost (needed −25%), more hallucinated IDs | reverted |

The three reverts are as instructive as the wins. A reranker and a bigger embedding model are
the standard next steps in a RAG tutorial, and here they bought nothing: once exact lookup and
the package filter were in, recall@20 was already 1.00, so there was nothing left for a better
ranker to find.

The cost side surprised me more. Every run cost $0, so I measured cost as GPU seconds of
generation per correct answer:

![Exact match against generation seconds per correct answer](img/quality-vs-cost.svg)

| config | exact match | generation s per correct answer |
|---|---|---|
| 1 · hybrid retrieval | 0.33 | 12.2 |
| 2a · chunk headers | 0.57 | 5.5 |
| 2b · windows + package filter | 0.63 | 2.6 |
| 5 · version checks (v0.1) | 0.93 | 1.9 |
| 6 · route lookups to a 4B model (reverted) | 0.93 | 1.6 |

Quality and cost moved together. Better retrieval meant shorter, more relevant prompts, fewer
rambling answers and many more correct ones, so each correct answer got six times cheaper. The
one experiment aimed directly at cost, routing easy questions to a smaller model, saved less
than predicted. The 4B model was twice as fast per token but wrote 1.6 times as many tokens,
and it miscopied three CVE numbers that the 8B model had copied correctly. I reverted it.

## Hard decision 1: don't let the model compare versions

After experiment 2b, retrieval was nearly perfect, yet "Is version X affected?" was still wrong
far too often: 0.80 exact when the answer was yes, and 0.53 when it was no. The model had the
right advisory, with the affected range in plain text, and still got it wrong half the time.

Version comparison is exactly the kind of task a language model is bad at and code is perfect
at. Is `4.17.20` below `4.17.19`? Is `2.6.0rc2` inside `>= 2.6.0, < 2.6.3`? (No; in PEP 440, a
release candidate sorts before its release.) A model reasons about these strings by how they
look. I caught it doing exactly that while testing the live demo: asked about lodash 4.17.20, it
quoted a range of "up to but not including 4.17.19" and concluded that 4.17.20 "is within this
range".

So experiment 5 takes the decision away from the model. When a question names a package and a
version, code parses the version with the ecosystem's own rules (npm semver or PEP 440), checks
it against every affected range in the database, and puts the verdict in a `<version_check>`
block ahead of the question: "npm package lodash 4.17.20 IS affected by CVE-2021-23337", with
each advisory's ranges. The model still writes the answer, but it's phrasing a fact, not
deriving one.

Both version slices went to 1.00, and the list questions ("which advisories affect X below Y?")
went from 0.25 to 0.76 exact, with F1 0.92.

The cost of this decision is coverage. The check runs only when it can parse the question, and
the parser recognizes the phrasings the eval uses ("npm package lodash 4.17.20"). "Is lodash
4.17.20 affected by any advisories?", which is how a person might actually ask, gets no check
and falls back to the model's guesswork. That's the lodash failure above. The eval said 1.00
because every eval question was phrased the way the parser expects. A broader parser is the
first thing I'd build next, with new eval questions phrased the ways people really ask.

## Hard decision 2: when the databases disagree

Python vulnerabilities often have two records: GitHub's (GHSA) and the Python Packaging
Authority's (PYSEC). They cover the same CVE and link to each other through aliases. I assumed
they were copies. They aren't.

Of 6,898 PYSEC/GHSA pairs that describe the same package, **2,152 (31%) disagree about which
versions are affected**. Some differences are notation, but plenty are real. For one TensorFlow
CVE, PYSEC says the 2.3 line is fixed in 2.3.4 and GHSA says 2.3.3. For `suds`, PYSEC says
fixed in 0.7.0 and GHSA says 1.0.0. In 352 pairs the two records don't share a single fix
version.

There are three ways to handle this: trust one source, merge the ranges (the union is
conservative, the intersection optimistic), or show the disagreement. I chose to show it. When
a version check finds that a CVE's records disagree, the block says so and lists each record's
range and verdict: "The advisories for CVE-… disagree about PyPI package tensorflow 2.3.3",
followed by one line per record. The model gets both records as sources, so the answer can say
which database says what.

The reasoning: this is a security question, and the user is the one who has to decide whether
to upgrade. Silently picking a source hides real uncertainty, and a merged range is a fact
neither database asserts. Telling someone "GitHub says you're fine, PyPA says you're not" is
less satisfying, but it's true, and the next step (look at the fix commit, or just upgrade past
both) is obvious.

The honest limitation: the eval doesn't measure this. When I generated the version questions, I
skipped any case where duplicate records disagreed, because such a question has no single right
answer for a scorer to check. So the 1.00 is measured on the agreeable cases only. Scoring the
disagreement path needs graded examples of its own, and that's still on the list.

## The agent: a good heuristic won

The second half of the project is a triage agent. Point it at a repo and it reads the lockfiles,
queries OSV for each dependency, checks CISA's Known Exploited Vulnerabilities list and FIRST's
EPSS exploit-probability scores, and ranks what to fix first. On 20 real repos that I labelled
by hand, it agreed with my top five 49% of the time, against 41% for osv-scanner sorted by CVSS,
with 8 false positives against osv-scanner's 26.

But a plain sort of the same signals (production dependencies before dev-only ones, then
known-exploited, then EPSS, then CVSS), with no model at all, agreed 68% of the time with 4 false positives. That baseline is flattered, because
I edited my labels starting from its output. Still, the conclusion stands: on this task, an 8B
model's judgment doesn't yet add anything over a sensible sort of the evidence it's given.

## Shipping it

Two things keep the numbers honest after the experiments end. Every pull request that touches
the pipeline runs 200 fixed eval questions on a self-hosted runner and fails if correctness or
recall@5 falls more than two points from `main`. To check that it would catch a real
regression, I opened a PR that disabled the exact-ID lookup: recall@5 fell from 0.99 to 0.67 and
the build went red. Two identical runs on unchanged code gave identical answers, so two points
is well clear of the noise.

The demo runs on the same PC as the model, in Docker, published through Tailscale Funnel. A
cloud host would have meant paying for a GPU or an API, and a vector database big enough for
75,000 chunks. Instead it's rate-limited per visitor, answers one question at a time, and traces
every request to a self-hosted Phoenix. The trade-off: it's up when my PC is.

## What I'd do with another month

- **Parse questions the way people ask them**, and add eval questions phrased that way, so the
  version check stops depending on the eval's wording.
- **Score the disagreement path**, with a hand-graded set of questions where GHSA and PYSEC
  conflict.
- **Make the agent earn its place:** give it the signal sort as a starting ranking and measure
  whether its changes improve it.
- **Try the small model only where it won.** Experiment 6 found one clear case: CWE lookups,
  where the 4B model was more accurate (0.94 → 0.99) at 43% lower cost.

The general lesson is the one from the first paragraph. Nothing in this project improved until
there was a number for it, and the most important number was a zero that the answers themselves
gave no sign of.
