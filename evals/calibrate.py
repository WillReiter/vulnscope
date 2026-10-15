"""Calibrate the LLM judge against hand grades.

    uv run python -m evals.calibrate sample <run-id>   # write the grading sheet (no judge scores)
    # ...fill in every "human" score by hand, before looking at the judge's...
    uv run python -m evals.calibrate score <run-id>    # agreement between you and the judge

The sheet (evals/calibration/<run-id>.jsonl) holds 50 judged answers from the run: 20 explain,
20 recent and 10 unanswerable. It deliberately leaves out the judge's scores so they can't anchor
the hand grades. Agreement is reported per dimension three ways: exact, within one point, and
pass/fail (a score of 4 or 5 counts as a pass). The bar is 85% within one point.
"""

import argparse
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
SHEETS = Path(__file__).parent / "calibration"
DIMENSIONS = ("correctness", "faithfulness", "citation")
MIX = {"explain": 20, "recent": 20, "unanswerable": 10}
SEED = 20261015
BAR = 0.85


def judged_records(run_id: str) -> dict[str, dict]:
    path = ROOT / "results" / f"{run_id}.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    return {r["id"]: r for r in records if r.get("judge")}


def sample(run_id: str) -> None:
    out = SHEETS / f"{run_id}.jsonl"
    if out.exists():
        sys.exit(f"{out} exists and may hold your grades; delete it to resample")
    records = judged_records(run_id)
    items = {
        i["id"]: i
        for i in map(json.loads, (ROOT / "evals/data/judge.jsonl").read_text().splitlines())
    }
    rng = random.Random(SEED)
    rows = []
    for slice_, n in MIX.items():
        pool = sorted(i for i, r in records.items() if r["slice"] == slice_)
        if len(pool) < n:
            sys.exit(f"run {run_id} has {len(pool)} judged {slice_} items; need {n}")
        for item_id in rng.sample(pool, n):
            r, item = records[item_id], items[item_id]
            rows.append(
                {
                    "id": item_id,
                    "slice": slice_,
                    "question": item["question"],
                    "expected_behavior": item["expected_behavior"],
                    "reference": item["reference"],
                    "retrieved_top5": r["retrieved"][:5],
                    "answer": r["answer"],
                    "human": {d: None for d in DIMENSIONS},
                    "note": "",
                }
            )
    SHEETS.mkdir(exist_ok=True)
    out.write_text("".join(json.dumps(row) + "\n" for row in rows))
    print(f"wrote {len(rows)} items to {out}; grade each 'human' score 1-5 (see evals/judge.py)")


def score(run_id: str) -> None:
    records = judged_records(run_id)
    sheet = [json.loads(line) for line in (SHEETS / f"{run_id}.jsonl").read_text().splitlines()]
    missing = [row["id"] for row in sheet if None in row["human"].values()]
    if missing:
        sys.exit(f"{len(missing)} items still ungraded, e.g. {missing[:3]}")
    print(f"{'dimension':<14}{'exact':>8}{'±1':>8}{'pass/fail':>11}")
    worst = 1.0
    for d in DIMENSIONS:
        pairs = [(row["human"][d], records[row["id"]]["judge"][d]) for row in sheet]
        exact = sum(h == j for h, j in pairs) / len(pairs)
        near = sum(abs(h - j) <= 1 for h, j in pairs) / len(pairs)
        passfail = sum((h >= 4) == (j >= 4) for h, j in pairs) / len(pairs)
        worst = min(worst, near)
        print(f"{d:<14}{exact:>8.0%}{near:>8.0%}{passfail:>11.0%}")
    print(
        f"\nlowest ±1 agreement {worst:.0%}: "
        + ("passes" if worst >= BAR else "below")
        + f" the {BAR:.0%} bar"
    )
    disagreements = [
        (row["id"], d, row["human"][d], records[row["id"]]["judge"][d])
        for row in sheet
        for d in DIMENSIONS
        if abs(row["human"][d] - records[row["id"]]["judge"][d]) > 1
    ]
    for item_id, d, h, j in disagreements:
        print(f"  {item_id} {d}: you {h}, judge {j}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["sample", "score"])
    parser.add_argument("run_id")
    args = parser.parse_args()
    sample(args.run_id) if args.command == "sample" else score(args.run_id)


if __name__ == "__main__":
    main()
