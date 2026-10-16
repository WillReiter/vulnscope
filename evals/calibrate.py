"""Calibrate the LLM judge against hand grades.

    uv run python -m evals.calibrate sample <run-id>   # write the grading sheet (no judge scores)
    uv run python -m evals.calibrate grade <run-id>    # grade it in the browser, before scoring
    uv run python -m evals.calibrate score <run-id>    # agreement between you and the judge

The sheet (evals/calibration/<run-id>.jsonl) holds 50 judged answers from the run, stratified on
whether the answer was a decline: every answer that wasn't a decline (up to 30), since only there
does the judge decide correctness and citation on its own, then declines from each slice to fill
the 50 (on a declined answerable question those two scores are set by rule, see
judge.apply_decline_rules, so agreement there checks the decline detector). Each row carries the
advisory chunks the model was shown, so grading needs only the sheet. It deliberately leaves out
the judge's scores, and the rows are shuffled, so nothing anchors the hand grades.

Agreement is reported per dimension three ways (exact, within one point, and pass/fail, where 4 or
5 is a pass), for all rows and for each stratum. The bar is 85% within one point.
"""

import argparse
import json
import os
import random
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psycopg

from api import rag
from evals.judge import RUBRIC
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
    rows = []
    with psycopg.connect(os.environ.get("DATABASE_URL", DEFAULT_DSN)) as conn:
        for item_id in pick(records, random.Random(SEED)):
            r, item = records[item_id], items[item_id]
            # Retrieval is deterministic, so this recovers the exact chunks the model was shown.
            shown = rag.retrieve(conn, item["question"], rag.TOP_K)
            if [c.advisory_id for c in shown] != r["retrieved"][: rag.TOP_K]:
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
    out.write_text("".join(json.dumps(row) + "\n" for row in rows))
    print(f"wrote {len(rows)} items to {out}; grade them with `calibrate grade {run_id}`")


def grade(run_id: str, port: int) -> None:
    """Serve a grading page on localhost that saves each score to the sheet as it's entered."""
    path = SHEETS / f"{run_id}.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    by_id = {row["id"]: row for row in rows}

    def save() -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(row) + "\n" for row in rows))
        tmp.replace(path)

    class Handler(BaseHTTPRequestHandler):
        def send(self, status: int, body: bytes, kind: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                self.send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            elif self.path == "/sheet":
                # The stratum would hint at the decline rule's scores, so the page doesn't get it.
                public = [{k: v for k, v in row.items() if k != "stratum"} for row in rows]
                body = {"run_id": run_id, "rubric": RUBRIC, "rows": public}
                self.send(200, json.dumps(body).encode(), "application/json")
            else:
                self.send(404, b"not found", "text/plain")

        def do_POST(self) -> None:
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            row = by_id.get(data.get("id"))
            ok = row is not None and all(
                data["human"].get(d) in (None, 1, 2, 3, 4, 5) for d in DIMENSIONS
            )
            if not ok:
                self.send(400, b"bad grade", "text/plain")
                return
            row["human"] = {d: data["human"].get(d) for d in DIMENSIONS}
            row["note"] = str(data.get("note", ""))
            save()
            self.send(204, b"", "text/plain")

        def log_message(self, *args) -> None:  # keep the terminal quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"grading {path.name} at {url}; scores save as you go. Ctrl-C to stop.")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def score(run_id: str) -> None:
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
    parser.add_argument("command", choices=["sample", "grade", "score"])
    parser.add_argument("run_id")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.command == "sample":
        sample(args.run_id)
    elif args.command == "grade":
        grade(args.run_id, args.port)
    else:
        score(args.run_id)


if __name__ == "__main__":
    main()
