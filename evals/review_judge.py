"""Hand-review the judge-graded set in the browser (Phase 2 step 2).

    uv run python -m evals.review_judge          # or: make review

Shows one item at a time with the advisory it's about, and saves each decision straight into
evals/data/judge.jsonl, so the review shows up as a git diff of the drafted set. An item gains a
`review` field: status `kept`, `edited` or `dropped`, an optional note, and for edits the
original question and expected behavior. The eval harness skips dropped items.
"""

import argparse
import json
import os
from pathlib import Path

import psycopg

from evals.localpage import serve, write_jsonl
from ingest.__main__ import DEFAULT_DSN

DATA = Path(__file__).parent / "data" / "judge.jsonl"
PAGE = Path(__file__).parent / "review.html"
BEHAVIORS = ("answer", "decline")


def apply_review(row: dict, body: dict) -> str | None:
    """Apply one decision from the page to an item, in place. Returns an error or None.

    body: decision ("keep", "drop" or None to clear), question, expected_behavior, note.
    """
    decision = body.get("decision")
    question = str(body.get("question", "")).strip()
    behavior = body.get("expected_behavior")
    if decision not in ("keep", "drop", None) or behavior not in BEHAVIORS or not question:
        return "bad review"
    review = row.get("review", {})
    original = review.get(
        "original", {"question": row["question"], "expected_behavior": row["expected_behavior"]}
    )
    row["question"], row["expected_behavior"] = question, behavior
    changed = original != {"question": question, "expected_behavior": behavior}
    if decision is None and not changed:
        row.pop("review", None)
        return None
    if decision == "drop":
        status = "dropped"
    else:
        status = "edited" if changed else "kept"
    row["review"] = {"status": status, "note": str(body.get("note", ""))}
    if changed:
        row["review"]["original"] = original
    return None


def advisory_text(conn: psycopg.Connection, ids: list[str]) -> str:
    """What the reviewer checks the question against: summary, details and affected ranges."""
    out = []
    for adv_id, summary, details in conn.execute(
        "SELECT id, coalesce(summary, ''), coalesce(details, '') FROM advisories"
        " WHERE id = ANY(%s) ORDER BY id",
        [ids],
    ).fetchall():
        ranges = conn.execute(
            "SELECT ecosystem, package, introduced, fixed, last_affected FROM affected"
            " WHERE advisory_id = %s ORDER BY package",
            [adv_id],
        ).fetchall()
        lines = [
            f"  {eco}/{pkg}: introduced {i or '-'}, fixed {f or '-'}, last affected {la or '-'}"
            for eco, pkg, i, f, la in ranges
        ]
        out.append(f"{adv_id}: {summary}\n\nAffected:\n" + "\n".join(lines) + f"\n\n{details}")
    return "\n\n────────\n\n".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()

    rows = [json.loads(line) for line in DATA.read_text().splitlines()]
    by_id = {row["id"]: row for row in rows}
    with psycopg.connect(os.environ.get("DATABASE_URL", DEFAULT_DSN)) as conn:
        texts = {row["id"]: advisory_text(conn, row["source_ids"]) for row in rows}

    def data() -> dict:
        return {"rows": [{**row, "advisory_text": texts[row["id"]]} for row in rows]}

    def save(body: dict) -> str | None:
        row = by_id.get(body.get("id"))
        if row is None:
            return "unknown item"
        error = apply_review(row, body)
        if not error:
            write_jsonl(DATA, rows)
        return error

    serve(PAGE, data, save, args.port, f"reviewing {DATA.name}")


if __name__ == "__main__":
    main()
