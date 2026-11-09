"""Run the eval sets through the pipeline and score everything.

    uv run python -m evals.run                     # full run: auto + judge sets, baseline config
    uv run python -m evals.run --config configs/x.yaml   # a Phase 3 variant (make eval CONFIG=...)
    uv run python -m evals.run --limit 5           # first 5 items per slice, for a quick check
    uv run python -m evals.run --resume <run-id>   # continue an interrupted run
    uv run python -m evals.run --ids evals/data/ci.txt   # only these items (the CI gate's)

Each item: retrieve the config's retrieve_k candidates (scored for recall@5/@20 and MRR), answer
from the top_k as POST /ask does, then score the answer: exact match for auto items, the LLM
judge for judge items, and the hallucination check for both. Needs Postgres and Ollama running,
not the API.

Writes results/<run-id>.jsonl as it goes (one record per item, so a crash loses nothing), then
results/<run-id>.json (records + summary) and results/<run-id>.md (summary per slice). The run
ID is the date and git SHA, plus the config's name for anything but the baseline. The config is
saved as results/<run-id>.config.json at the start, and a resume must use the same one.
"""

import argparse
import json
import os
import statistics
import subprocess
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from api import config as pipeline
from api import rag
from evals import judge, scoring
from evals.generate import Groups
from evals.scoring import VERSION_PATTERN
from ingest.__main__ import DEFAULT_DSN

ROOT = Path(__file__).parent.parent
DATA = Path(__file__).parent / "data"
RESULTS = ROOT / "results"


def git_sha() -> str:
    # /usr/local/bin/git on this machine can't run; fall back to Apple's.
    for git in ("git", "/usr/bin/git"):
        try:
            out = subprocess.run(
                [git, "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True
            )
            if out.returncode == 0:
                dirty = subprocess.run(
                    [git, "status", "--porcelain", "--untracked-files=no"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                return out.stdout.strip() + ("-dirty" if dirty else "")
        except OSError:
            continue
    return "nogit"


def read_ids(path: Path) -> list[str]:
    """Item IDs from a file, one per line; # starts a comment."""
    lines = (line.split("#")[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def load_items(sets: list[str], limit: int | None, ids: set[str] | None = None) -> list[dict]:
    items = []
    for name in sets:
        rows = [json.loads(line) for line in (DATA / f"{name}.jsonl").read_text().splitlines()]
        per_slice = defaultdict(int)
        for row in rows:
            if row.get("review", {}).get("status") == "dropped":  # see evals/review_judge.py
                continue
            if ids is not None and row["id"] not in ids:
                continue
            if limit and per_slice[row["slice"]] >= limit:
                continue
            per_slice[row["slice"]] += 1
            items.append({"set": name, **row})
    return items


class Lookups:
    """Database facts the scorers need, loaded once or per item."""

    def __init__(self, conn: psycopg.Connection):
        self.conn = conn
        rows = conn.execute("SELECT id, aliases FROM advisories WHERE withdrawn IS NULL").fetchall()
        self.groups = Groups(rows)
        everything = conn.execute("SELECT id, aliases FROM advisories").fetchall()
        self.known_ids = {r[0] for r in everything} | {a for r in everything for a in r[1]}

    def expected_groups(self, item: dict) -> list[set[str]]:
        """Expected advisories as groups of duplicate records."""
        if item.get("answer_type") == "groups":
            groups = item["answer"]
        elif item["source_ids"]:
            groups = [item["source_ids"]]
        else:
            return []
        out = []
        for group in groups:
            expanded = set(group)
            for adv in group:
                expanded |= set(self.groups.of.get(adv, []))
            out.append(expanded)
        return out

    def grounding(self, advisory_ids: list[str]) -> tuple[set[str], set[str]]:
        """IDs and versions an answer may mention, given these advisories were shown."""
        ids = set()
        for adv in advisory_ids:
            for member in self.groups.of.get(adv, [adv]):
                ids |= {member, *self.groups.aliases.get(member, [])}
        versions = set()
        rows = self.conn.execute(
            "SELECT introduced, fixed, last_affected FROM affected WHERE advisory_id = ANY(%s)"
            " UNION ALL SELECT version, NULL, NULL FROM affected_versions"
            " WHERE advisory_id = ANY(%s)",
            [advisory_ids, advisory_ids],
        ).fetchall()
        versions |= {v for r in rows for v in r if v}
        texts = self.conn.execute(
            "SELECT coalesce(summary, '') || ' ' || coalesce(details, '') FROM advisories"
            " WHERE id = ANY(%s)",
            [advisory_ids],
        ).fetchall()
        for (text,) in texts:
            versions |= set(VERSION_PATTERN.findall(text))
        # "v1.2.3" and "1.2.3" are the same version.
        versions |= {v.removeprefix("v") for v in versions}
        return ids, versions

    def reference_text(self, advisory_ids: list[str]) -> str:
        rows = self.conn.execute(
            "SELECT id, coalesce(summary, ''), coalesce(details, '') FROM advisories"
            " WHERE id = ANY(%s) ORDER BY id",
            [advisory_ids],
        ).fetchall()
        return "\n\n".join(f"{i}: {s}\n{d}" for i, s, d in rows)


def score_exact(item: dict, ans: rag.Answer, lookups: Lookups) -> dict | None:
    kind = item.get("answer_type")
    if kind == "bool":
        got = scoring.verdict(ans.answer)
        return {"verdict": got, "correct": got == item["answer"]}
    if kind == "set":
        return scoring.cwe_scores(ans.answer, item["answer"])
    if kind == "groups":
        cited = {lookups.groups.group(c) or (c,) for c in ans.citations}
        expected = {tuple(sorted(g)) for g in lookups.expected_groups(item)}
        # Normalize both sides to the full group tuples so aliases and copies line up.
        expected = {lookups.groups.group(next(iter(g))) or g for g in expected}
        return scoring.group_scores(cited, expected)
    return None


def run_item(item: dict, lookups: Lookups, cfg: pipeline.Config, use_judge: bool) -> dict:
    t0 = time.perf_counter()
    top = rag.retrieve(lookups.conn, item["question"], cfg.retrieve_k, cfg)
    retrieval_ms = round((time.perf_counter() - t0) * 1000)
    shown = top[: cfg.top_k]
    facts = rag.check_versions(lookups.conn, item["question"], cfg)
    shown = rag.with_checked(lookups.conn, item["question"], shown, facts, cfg)
    ans = rag.answer(item["question"], shown, cfg, retrieval_ms, facts)

    retrieved_ids = [s.advisory_id for s in top]
    # Advisories named in a version check were given to the model too.
    checked = facts.advisory_ids if facts else []
    grounded_ids, grounded_versions = lookups.grounding([s.advisory_id for s in shown] + checked)
    record = {
        "id": item["id"],
        "set": item["set"],
        "slice": item["slice"],
        "question": item["question"],
        "answer": ans.answer,
        "citations": ans.citations,
        "retrieved": retrieved_ids,
        "model": ans.model,
        "usage": ans.usage,
        "latency_ms": ans.latency_ms,
        "retrieval": scoring.retrieval_scores(retrieved_ids, lookups.expected_groups(item)),
        "exact": score_exact(item, ans, lookups),
        "hallucination": scoring.hallucination(
            ans.answer, item["question"], lookups.known_ids, grounded_ids, grounded_versions
        ),
    }
    if facts:
        record["version_check"] = facts.text
    if item["set"] == "judge":
        record["declined"] = scoring.declined(ans.answer, item["question"])
    if use_judge and item["set"] == "judge":
        t1 = time.perf_counter()
        prompt = judge.build_prompt(
            item["question"],
            item["expected_behavior"],
            item["reference"],
            lookups.reference_text(item["source_ids"]),
            [(s.advisory_id, s.content) for s in shown],
            ans.answer,
            rag.facts_block(facts) if facts else None,
        )
        try:
            record["judge"] = judge.apply_decline_rules(
                judge.grade(prompt).to_dict(), item["expected_behavior"], record["declined"]
            )
        except ValueError as e:
            # Unparsable judge output is recorded, not fatal: one bad item shouldn't stop an
            # overnight run. These items count as unjudged in the summary.
            record["judge_error"] = str(e)
        record["latency_ms"]["judge"] = round((time.perf_counter() - t1) * 1000)
    return record


def mean(values) -> float | None:
    values = [v for v in values if v is not None]
    return round(statistics.fmean(values), 3) if values else None


def percentile(values, q: float) -> int | None:
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    return values[min(len(values) - 1, round(q * (len(values) - 1)))]


def summarize(records: list[dict]) -> dict:
    by_slice = defaultdict(list)
    for r in records:
        by_slice[r["slice"]].append(r)
    by_slice["ALL"] = records
    summary = {}
    for slice_, rs in by_slice.items():
        retrieval = [r["retrieval"] for r in rs if r["retrieval"]]
        exact = [r["exact"] for r in rs if r["exact"]]
        judged = [r["judge"] for r in rs if r.get("judge")]
        judge_errors = sum(1 for r in rs if r.get("judge_error"))
        latency = [r["latency_ms"]["total"] for r in rs]
        s = {
            "n": len(rs),
            "recall@5": mean(x["recall@5"] for x in retrieval),
            "recall@20": mean(x["recall@20"] for x in retrieval),
            "mrr": mean(x["mrr"] for x in retrieval),
            # bool items score `correct`; set and group items score `exact`, with F1 alongside.
            "exact_match": mean(float(x.get("correct", x.get("exact"))) for x in exact),
            "f1": mean(x.get("f1") for x in exact),
            "hallucination_rate": mean(float(r["hallucination"]["hallucinated"]) for r in rs),
            "fake_id_rate": mean(float(bool(r["hallucination"]["fake_ids"])) for r in rs),
            "decline_rate": mean(float(r["declined"]) for r in rs if "declined" in r),
            "judge_correctness": mean(j["correctness"] for j in judged),
            "judge_faithfulness": mean(j["faithfulness"] for j in judged),
            "judge_citation": mean(j["citation"] for j in judged),
            "judge_errors": judge_errors,
            "latency_p50_ms": percentile(latency, 0.5),
            "latency_p95_ms": percentile(latency, 0.95),
            "input_tokens_mean": mean(r["usage"]["input_tokens"] for r in rs),
            "output_tokens_mean": mean(r["usage"]["output_tokens"] for r in rs),
        }
        summary[slice_] = s
    return summary


def markdown(run_id: str, config: dict, summary: dict) -> str:
    cols = [
        ("n", "n"),
        ("recall@5", "R@5"),
        ("recall@20", "R@20"),
        ("mrr", "MRR"),
        ("exact_match", "exact"),
        ("f1", "F1"),
        ("hallucination_rate", "halluc."),
        ("decline_rate", "declined"),
        ("judge_correctness", "J-correct"),
        ("judge_faithfulness", "J-faithful"),
        ("judge_citation", "J-cite"),
        ("latency_p50_ms", "p50 ms"),
        ("latency_p95_ms", "p95 ms"),
        ("output_tokens_mean", "out tok"),
    ]
    lines = [f"# Eval run {run_id}", ""]
    lines += [f"- {k}: `{v}`" for k, v in config.items()]
    lines += ["", "| slice | " + " | ".join(c[1] for c in cols) + " |"]
    lines += ["|---" * (len(cols) + 1) + "|"]
    for slice_, s in summary.items():
        cells = ["-" if s[k] is None else str(s[k]) for k, _ in cols]
        lines.append(f"| {slice_} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--sets", default="auto,judge")
    parser.add_argument("--limit", type=int, help="items per slice")
    parser.add_argument("--no-judge", action="store_true")
    parser.add_argument("--resume", help="run ID to continue")
    parser.add_argument("--config", default=pipeline.BASELINE, help="pipeline config (YAML)")
    parser.add_argument("--ids", type=Path, help="file of item IDs to run, e.g. evals/data/ci.txt")
    args = parser.parse_args()
    cfg = pipeline.load(args.config)
    ids = set(read_ids(args.ids)) if args.ids else None

    suffix = "" if cfg.name == "baseline" else f"-{cfg.name}"
    if args.ids:
        suffix += f"-{args.ids.stem}"  # 2026-11-08-a367a5e-version-checks-ci
    run_id = args.resume or f"{datetime.now(UTC):%Y-%m-%d}-{git_sha()}{suffix}"
    RESULTS.mkdir(exist_ok=True)
    partial = RESULTS / f"{run_id}.jsonl"
    if partial.exists() and not args.resume:
        run_id += f"-{datetime.now(UTC):%H%M%S}"
        partial = RESULTS / f"{run_id}.jsonl"
    saved = RESULTS / f"{run_id}.config.json"
    if saved.exists() and json.loads(saved.read_text()) != cfg.to_dict():
        raise SystemExit(f"{run_id} was started with a different config; see {saved}")
    saved.write_text(json.dumps(cfg.to_dict(), indent=1) + "\n")
    done = {}
    if partial.exists():
        done = {r["id"]: r for r in map(json.loads, partial.read_text().splitlines())}

    config = {
        "run_id": run_id,
        **cfg.to_dict(),
        "judge_model": None if args.no_judge else judge.JUDGE_MODEL,
        # Which machine generated it: outputs can differ slightly across hardware.
        "ollama_url": rag.OLLAMA_URL,
        "sets": args.sets,
        "limit_per_slice": args.limit,
        "ids": str(args.ids) if args.ids else None,
    }
    items = load_items(args.sets.split(","), args.limit, ids)
    if ids is not None and len(items) != len(ids):
        raise SystemExit(f"{args.ids}: {len(ids) - len(items)} IDs aren't in the sets {args.sets}")
    with psycopg.connect(args.dsn) as conn, partial.open("a") as out:
        lookups = Lookups(conn)
        for n, item in enumerate(items, 1):
            if item["id"] in done:
                continue
            record = run_item(item, lookups, cfg, not args.no_judge)
            done[item["id"]] = record
            out.write(json.dumps(record) + "\n")
            out.flush()
            print(
                f"[{n}/{len(items)}] {item['id']} {item['slice']}: "
                f"{record['latency_ms']['total']} ms",
                flush=True,
            )

    records = [done[i["id"]] for i in items if i["id"] in done]
    summary = summarize(records)
    (RESULTS / f"{run_id}.json").write_text(
        json.dumps({"config": config, "summary": summary, "records": records}, indent=1) + "\n"
    )
    (RESULTS / f"{run_id}.md").write_text(markdown(run_id, config, summary))
    print(markdown(run_id, config, summary))


if __name__ == "__main__":
    main()
