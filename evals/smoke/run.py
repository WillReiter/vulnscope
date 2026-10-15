"""Run the smoke questions end to end through `POST /ask` and save the outputs.

    uv run uvicorn api.main:app --port 8000   # in another terminal
    uv run python -m evals.smoke.run

Writes evals/smoke/outputs/<timestamp>.json (full responses) and .md (a readable summary).
Checkpoint: every answer cites at least one of the advisories it was given (by ID or alias).
An ID that exists in the database but wasn't retrieved, such as a CVE echoed from the question,
doesn't count.
"""

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import httpx
import psycopg

from ingest.__main__ import DEFAULT_DSN

HERE = Path(__file__).parent


def real_ids(conn: psycopg.Connection, ids: list[str]) -> set[str]:
    """IDs that are an advisory's primary ID or one of its aliases."""
    if not ids:
        return set()
    rows = conn.execute(
        "SELECT id, aliases FROM advisories WHERE id = ANY(%(ids)s) OR aliases && %(ids)s",
        {"ids": ids},
    ).fetchall()
    known = {r[0] for r in rows} | {a for r in rows for a in r[1]}
    return {i for i in ids if i in known}


def retrieved_names(conn: psycopg.Connection, retrieved: list[str]) -> set[str]:
    """The retrieved advisories' IDs plus their aliases: what a grounded citation can name."""
    rows = conn.execute(
        "SELECT id, aliases FROM advisories WHERE id = ANY(%(ids)s)", {"ids": retrieved}
    ).fetchall()
    return set(retrieved) | {a for r in rows for a in r[1]}


def same_advisory(conn: psycopg.Connection, expected: str) -> set[str]:
    """Every ID the expected advisory is known by: its own ID, its aliases, and the IDs of
    advisories that share one of those aliases (e.g. a PYSEC copy of a GHSA record)."""
    rows = conn.execute(
        "SELECT id, aliases FROM advisories WHERE id = %(e)s OR %(e)s = ANY(aliases)",
        {"e": expected},
    ).fetchall()
    return {expected} | {r[0] for r in rows} | {a for r in rows for a in r[1]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()

    questions = [json.loads(line) for line in (HERE / "questions.jsonl").read_text().splitlines()]
    results = []
    with httpx.Client(base_url=args.url, timeout=600) as http, psycopg.connect(args.dsn) as conn:
        for q in questions:
            print(f"{q['id']}: {q['question']}", flush=True)
            resp = http.post("/ask", json={"question": q["question"]})
            resp.raise_for_status()
            out = resp.json()
            retrieved = [s["advisory_id"] for s in out["sources"]]
            names = {i: same_advisory(conn, i) for i in q["expected_ids"]}
            cited = set(out["citations"])
            out["check"] = {
                "real_citations": sorted(real_ids(conn, out["citations"])),
                "fake_citations": sorted(set(out["citations"]) - real_ids(conn, out["citations"])),
                "expected_retrieved": [i for i in q["expected_ids"] if names[i] & set(retrieved)],
                "expected_cited": [i for i in q["expected_ids"] if names[i] & cited],
                "grounded_citations": sorted(cited & retrieved_names(conn, retrieved)),
            }
            out["check"]["passed"] = bool(out["check"]["grounded_citations"])
            results.append({"id": q["id"], "expected_ids": q["expected_ids"], **out})
            print(f"  -> passed={out['check']['passed']} cited={out['citations']}", flush=True)

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    outdir = HERE / "outputs"
    outdir.mkdir(exist_ok=True)
    (outdir / f"{stamp}.json").write_text(json.dumps(results, indent=2) + "\n")
    (outdir / f"{stamp}.md").write_text(summary(results, stamp))
    passed = sum(r["check"]["passed"] for r in results)
    print(f"\n{passed}/{len(results)} answers cite an advisory they were given")
    print(f"saved {outdir / stamp}.json and .md")


def summary(results: list[dict], stamp: str) -> str:
    lines = [f"# Smoke run {stamp}", "", f"Model: `{results[0]['model']}`", ""]
    passed = sum(r["check"]["passed"] for r in results)
    lines += [f"**{passed}/{len(results)}** answers cite an advisory they were given.", ""]
    lines += ["| question | passed | cited | expected retrieved | latency ms | tokens in/out |"]
    lines += ["|---|---|---|---|---|---|"]
    for r in results:
        c = r["check"]
        lines.append(
            f"| {r['id']} | {'yes' if c['passed'] else 'NO'} | {', '.join(r['citations']) or '-'}"
            f" | {len(c['expected_retrieved'])}/{len(r['expected_ids'])}"
            f" | {r['latency_ms']['total']} | {r['usage']['input_tokens']}/"
            f"{r['usage']['output_tokens']} |"
        )
    for r in results:
        lines += ["", f"## {r['id']}", "", f"**Q:** {r['question']}", ""]
        lines += [f"**Retrieved:** {', '.join(s['advisory_id'] for s in r['sources'])}", ""]
        if r["check"]["fake_citations"]:
            lines += [f"**Not in database:** {', '.join(r['check']['fake_citations'])}", ""]
        lines += [r["answer"] or "_(refused)_"]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
