"""Calibrate the LLM judge against hand grades.

    uv run python -m evals.calibrate sample <run-id>   # write the grading sheet (no judge scores)
    uv run python -m evals.calibrate grade <run-id>    # grade it in the browser, before scoring
    uv run python -m evals.calibrate score <run-id>    # agreement between you and the judge
    uv run python -m evals.calibrate rejudge <run-id> --judge <label>   # regrade the sheet only
    uv run python -m evals.calibrate score <run-id> --judge <label>     # ...and score that

The sheet (evals/calibration/<run-id>.jsonl) holds 50 judged answers from the run, stratified on
whether the answer was a decline: every answer that wasn't a decline (up to 30), since only there
does the judge decide correctness and citation on its own, then declines from each slice to fill
the 50 (on a declined answerable question those two scores are set by rule, see
judge.apply_decline_rules, so agreement there checks the decline detector). Each row carries the
advisory chunks the model was shown, so grading needs only the sheet. It deliberately leaves out
the judge's scores, and the rows are shuffled, so nothing anchors the hand grades.

After a rubric change, `rejudge` runs the current judge on the sheet's 50 rows alone (the same
answers and chunks, so the hand grades still apply) and writes <run-id>.<label>.jsonl next to the
sheet, in about 1.5 hours instead of a full rerun. `score --judge <label>` scores against it.

Agreement is reported per dimension three ways (exact, within one point, and pass/fail, where 4 or
5 is a pass), for all rows and for each stratum. The bar is 85% within one point.
"""

import argparse
import json
import os
import random
import sys
from pathlib import Path

import psycopg

from api import config as pipeline
from api import rag
from evals import judge
from evals.judge import RUBRIC
from evals.localpage import serve, write_jsonl
from ingest.__main__ import DEFAULT_DSN

ROOT = Path(__file__).parent.parent
SHEETS = Path(__file__).parent / "calibration"
DIMENSIONS = ("correctness", "faithfulness", "citation")
SIZE = 50
ANSWERED_MAX = 30
DECLINED_MIX = {"explain": 7, "recent": 7, "unanswerable": 6}  # fills the rest, in this ratio
SEED = 20261015
BAR = 0.85
PAGE = Path(__file__).parent / "grade.html"


def judged_records(run_id: str) -> dict[str, dict]:
    path = ROOT / "results" / f"{run_id}.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    return {r["id"]: r for r in records if r.get("judge")}


def pick(records: dict[str, dict], rng: random.Random) -> list[str]:
    """Every non-decline (up to ANSWERED_MAX), then declines per slice in DECLINED_MIX's ratio."""
    answered = sorted(i for i, r in records.items() if not r["declined"])
    picked = rng.sample(answered, min(len(answered), ANSWERED_MAX))
    room = SIZE - len(picked)
    total = sum(DECLINED_MIX.values())
    quotas = {s: room * n // total for s, n in DECLINED_MIX.items()}
    quotas[next(iter(quotas))] += room - sum(quotas.values())  # rounding remainder
    for slice_, n in quotas.items():
        pool = sorted(i for i, r in records.items() if r["declined"] and r["slice"] == slice_)
        if len(pool) < n:
            sys.exit(f"{len(pool)} declined {slice_} items; need {n}")
        picked += rng.sample(pool, n)
    rng.shuffle(picked)
    return picked


def sample(run_id: str) -> None:
    out = SHEETS / f"{run_id}.jsonl"
    if out.exists():
        sys.exit(f"{out} exists and may hold your grades; delete it to resample")
    records = judged_records(run_id)
    items = {
        i["id"]: i
        for i in map(json.loads, (ROOT / "evals/data/judge.jsonl").read_text().splitlines())
    }
    # The run's own pipeline, so retrieval recovers what its model was shown. Runs from before
    # configs existed used the baseline.
    saved = ROOT / "results" / f"{run_id}.config.json"
    cfg = pipeline.Config(**json.loads(saved.read_text())) if saved.exists() else pipeline.load()
    rows = []
    with psycopg.connect(os.environ.get("DATABASE_URL", DEFAULT_DSN)) as conn:
        for item_id in pick(records, random.Random(SEED)):
            r, item = records[item_id], items[item_id]
            # Retrieval is deterministic, so this recovers the exact chunks the model was shown.
            shown = rag.retrieve(conn, item["question"], cfg.top_k, cfg)
            if [c.advisory_id for c in shown] != r["retrieved"][: cfg.top_k]:
                sys.exit(f"{item_id}: retrieval no longer matches the run; was the index changed?")
            reference = conn.execute(
                "SELECT id, coalesce(summary, ''), coalesce(details, '') FROM advisories"
                " WHERE id = ANY(%s) ORDER BY id",
                [item["source_ids"]],
            ).fetchall()
            rows.append(
                {
                    "id": item_id,
                    "slice": item["slice"],
                    "stratum": "declined" if r["declined"] else "answered",
                    "question": item["question"],
                    "expected_behavior": item["expected_behavior"],
                    "reference": item.get("reference"),
                    "reference_text": "\n\n".join(f"{i}: {s}\n{d}" for i, s, d in reference),
                    "shown": [{"id": c.advisory_id, "content": c.content} for c in shown],
                    "answer": r["answer"],
                    "human": {d: None for d in DIMENSIONS},
                    "note": "",
                }
            )
    SHEETS.mkdir(exist_ok=True)
    write_jsonl(out, rows)
    print(f"wrote {len(rows)} items to {out}; grade them with `calibrate grade {run_id}`")


def grade(run_id: str, port: int) -> None:
    """Serve a grading page on localhost that saves each score to the sheet as it's entered."""
    path = SHEETS / f"{run_id}.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    by_id = {row["id"]: row for row in rows}

    def data() -> dict:
        # The stratum would hint at the decline rule's scores, so the page doesn't get it.
        public = [{k: v for k, v in row.items() if k != "stratum"} for row in rows]
        return {"run_id": run_id, "rubric": RUBRIC, "rows": public}

    def save(body: dict) -> str | None:
        row = by_id.get(body.get("id"))
        valid = (None, 1, 2, 3, 4, 5)
        if row is None or any(body["human"].get(d) not in valid for d in DIMENSIONS):
            return "bad grade"
        row["human"] = {d: body["human"].get(d) for d in DIMENSIONS}
        row["note"] = str(body.get("note", ""))
        write_jsonl(path, rows)
        return None

    serve(PAGE, data, save, port, f"grading {path.name}")


def rejudge(run_id: str, label: str) -> None:
    """Regrade the sheet's rows with the current rubric. Appends per row, so it resumes."""
    sheet = [json.loads(line) for line in (SHEETS / f"{run_id}.jsonl").read_text().splitlines()]
    out = SHEETS / f"{run_id}.{label}.jsonl"
    done = (
        {json.loads(line)["id"] for line in out.read_text().splitlines()} if out.exists() else set()
    )
    for n, row in enumerate(sheet, 1):
        if row["id"] in done:
            continue
        prompt = judge.build_prompt(
            row["question"],
            row["expected_behavior"],
            row["reference"],
            row["reference_text"],
            [(s["id"], s["content"]) for s in row["shown"]],
            row["answer"],
        )
        grade = judge.apply_decline_rules(
            judge.grade(prompt).to_dict(), row["expected_behavior"], row["stratum"] == "declined"
        )
        with out.open("a") as f:
            f.write(json.dumps({"id": row["id"], "judge": grade}) + "\n")
        print(f"{n}/{len(sheet)} {row['id']}", flush=True)
    print(f"wrote {out}; score it with `calibrate score {run_id} --judge {label}`")


def score(run_id: str, label: str | None = None) -> None:
    if label:
        path = SHEETS / f"{run_id}.{label}.jsonl"
        records = {r["id"]: r for r in map(json.loads, path.read_text().splitlines())}
    else:
        records = judged_records(run_id)
    sheet = [json.loads(line) for line in (SHEETS / f"{run_id}.jsonl").read_text().splitlines()]
    missing = [row["id"] for row in sheet if None in row["human"].values()]
    if missing:
        sys.exit(f"{len(missing)} items still ungraded, e.g. {missing[:3]}")
    strata = {"all": sheet}
    for stratum in ("answered", "declined"):
        strata[stratum] = [row for row in sheet if row["stratum"] == stratum]
    worst = 1.0
    for name, subset in strata.items():
        print(f"\n{name} ({len(subset)} items)")
        print(f"{'dimension':<14}{'exact':>8}{'±1':>8}{'pass/fail':>11}")
        for d in DIMENSIONS:
            pairs = [(row["human"][d], records[row["id"]]["judge"][d]) for row in subset]
            exact = sum(h == j for h, j in pairs) / len(pairs)
            near = sum(abs(h - j) <= 1 for h, j in pairs) / len(pairs)
            passfail = sum((h >= 4) == (j >= 4) for h, j in pairs) / len(pairs)
            if name == "all":
                worst = min(worst, near)
            print(f"{d:<14}{exact:>8.0%}{near:>8.0%}{passfail:>11.0%}")
    print(
        f"\nlowest ±1 agreement over all items {worst:.0%}: "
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
    parser.add_argument("command", choices=["sample", "grade", "score", "rejudge"])
    parser.add_argument("run_id")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--judge", help="label of a rejudge of the sheet (rejudge, score)")
    args = parser.parse_args()
    if args.command == "sample":
        sample(args.run_id)
    elif args.command == "grade":
        grade(args.run_id, args.port)
    elif args.command == "rejudge":
        if not args.judge:
            sys.exit("rejudge needs --judge <label>")
        rejudge(args.run_id, args.judge)
    else:
        score(args.run_id, args.judge)


if __name__ == "__main__":
    main()
