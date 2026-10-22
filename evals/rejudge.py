"""Regrade a finished run's judge items with the current rubric, reusing its answers.

    uv run python -m evals.rejudge <run-id>                  # or: make rejudge-run RUN=<run-id>
    uv run python -m evals.rejudge <run-id> --resume <new-run-id>

After a rubric change, only the judge's scores are stale: the answers, retrieval and auto-scores
still hold. This rebuilds each judge prompt from the original run (retrieval is deterministic, so
the chunks are recovered exactly, and the run stops if they no longer match), grades it again and
writes a new run, `<date>-<sha>-rejudge`, in the same format as evals/run.py. The original run's
files aren't touched. Each record keeps its previous grade as `judge_before`.
"""

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime

import psycopg

from api import config as pipeline
from api import rag
from evals import judge
from evals.run import RESULTS, Lookups, git_sha, load_items, markdown, summarize
from ingest.__main__ import DEFAULT_DSN


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_id", help="the run whose answers are regraded")
    parser.add_argument("--resume", help="rejudge run ID to continue")
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()

    source = json.loads((RESULTS / f"{args.run_id}.json").read_text())
    run_id = args.resume or f"{datetime.now(UTC):%Y-%m-%d}-{git_sha()}-rejudge"
    partial = RESULTS / f"{run_id}.jsonl"
    if partial.exists() and not args.resume:
        sys.exit(f"{partial} exists; pass --resume {run_id} to continue it")
    done = {}
    if partial.exists():
        done = {r["id"]: r for r in map(json.loads, partial.read_text().splitlines())}

    # The run's own pipeline, so retrieval recovers what its model was shown. Runs from before
    # configs existed used the baseline.
    saved = RESULTS / f"{args.run_id}.config.json"
    cfg = pipeline.Config(**json.loads(saved.read_text())) if saved.exists() else pipeline.load()
    config = {**source["config"], "run_id": run_id, "rejudge_of": args.run_id}
    config["judge_model"] = judge.JUDGE_MODEL
    config["judge_ollama_url"] = rag.OLLAMA_URL
    items = {i["id"]: i for i in load_items(source["config"]["sets"].split(","), None)}
    records = source["records"]
    with psycopg.connect(args.dsn) as conn, partial.open("a") as out:
        lookups = Lookups(conn)
        for n, record in enumerate(records, 1):
            if record["id"] in done:
                continue
            record = dict(record)
            item = items.get(record["id"])
            if item is None:
                sys.exit(f"{record['id']} is no longer in the eval set (dropped since the run?)")
            if record.get("judge") or record.get("judge_error"):
                shown = rag.retrieve(conn, item["question"], cfg.top_k, cfg)
                if [c.advisory_id for c in shown] != record["retrieved"][: cfg.top_k]:
                    sys.exit(f"{record['id']}: retrieval no longer matches the run")
                facts = rag.check_versions(conn, item["question"], cfg)
                shown = rag.with_checked(conn, item["question"], shown, facts, cfg)
                prompt = judge.build_prompt(
                    item["question"],
                    item["expected_behavior"],
                    item["reference"],
                    lookups.reference_text(item["source_ids"]),
                    [(c.advisory_id, c.content) for c in shown],
                    record["answer"],
                    rag.facts_block(facts) if facts else None,
                )
                record["judge_before"] = record.pop("judge", None)
                record.pop("judge_error", None)
                t0 = time.perf_counter()
                try:
                    record["judge"] = judge.apply_decline_rules(
                        judge.grade(prompt).to_dict(), item["expected_behavior"], record["declined"]
                    )
                except ValueError as e:
                    record["judge_error"] = str(e)  # as in evals/run.py: recorded, not fatal
                record["latency_ms"] = {
                    **record["latency_ms"],
                    "judge": round((time.perf_counter() - t0) * 1000),
                }
            done[record["id"]] = record
            out.write(json.dumps(record) + "\n")
            out.flush()
            print(f"[{n}/{len(records)}] {record['id']}", flush=True)

    final = [done[r["id"]] for r in records]
    summary = summarize(final)
    (RESULTS / f"{run_id}.json").write_text(
        json.dumps({"config": config, "summary": summary, "records": final}, indent=1) + "\n"
    )
    (RESULTS / f"{run_id}.md").write_text(markdown(run_id, config, summary))
    print(markdown(run_id, config, summary))


if __name__ == "__main__":
    main()
