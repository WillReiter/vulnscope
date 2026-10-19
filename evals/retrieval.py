"""Score retrieval alone for a config: recall@5, recall@20 and MRR per slice, with no LLM.

    uv run python -m evals.retrieval --config configs/hybrid.yaml   # or: make retrieval CONFIG=...

Takes minutes instead of the full suite's hours, and leaves Ollama free. It's a preview for
iterating on retrieval and the deciding metric for the embedding-model experiment; the full
suite (make eval) still decides keep or revert. Writes results/<run-id>.retrieval.md, where the
run ID follows evals/run.py.
"""

import argparse
import os
import time
from collections import defaultdict
from datetime import UTC, datetime

import psycopg

from api import config as pipeline
from api import rag
from evals import scoring
from evals.run import RESULTS, Lookups, git_sha, load_items, mean, percentile
from ingest.__main__ import DEFAULT_DSN


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default=pipeline.BASELINE)
    parser.add_argument("--sets", default="auto,judge")
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()
    cfg = pipeline.load(args.config)
    suffix = "" if cfg.name == "baseline" else f"-{cfg.name}"
    run_id = f"{datetime.now(UTC):%Y-%m-%d}-{git_sha()}{suffix}"

    by_slice = defaultdict(list)
    with psycopg.connect(args.dsn) as conn:
        lookups = Lookups(conn)
        rag.retrieve(conn, "warm up", 1, cfg)  # load the embedding model and any caches
        for item in load_items(args.sets.split(","), None):
            t0 = time.perf_counter()
            top = rag.retrieve(conn, item["question"], cfg.retrieve_k, cfg)
            ms = round((time.perf_counter() - t0) * 1000)
            ids = [s.advisory_id for s in top]
            scores = scoring.retrieval_scores(ids, lookups.expected_groups(item))
            by_slice[item["slice"]].append((scores, ms))
    by_slice["ALL"] = [x for xs in list(by_slice.values()) for x in xs]

    lines = [f"# Retrieval only · {run_id}", "", f"- config: `{cfg.to_dict()}`", ""]
    lines += ["| slice | n | R@5 | R@20 | MRR | p50 ms | p95 ms |", "|---|---|---|---|---|---|---|"]
    for slice_, xs in by_slice.items():
        scored = [s for s, _ in xs if s]
        cells = [
            len(xs),
            mean(s["recall@5"] for s in scored),
            mean(s["recall@20"] for s in scored),
            mean(s["mrr"] for s in scored),
            percentile([ms for _, ms in xs], 0.5),
            percentile([ms for _, ms in xs], 0.95),
        ]
        lines.append(
            f"| {slice_} | " + " | ".join("-" if c is None else str(c) for c in cells) + " |"
        )
    text = "\n".join(lines) + "\n"
    (RESULTS / f"{run_id}.retrieval.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
