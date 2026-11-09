"""The CI gate (Phase 4, step 4): a PR's run on the 200 questions in evals/data/ci.txt against
main's latest full run on the same questions.

    uv run python -m evals.gate check [<run-id>]    # newest *-ci run if none; exit 1 on a drop
    uv run python -m evals.gate export [<run-id>]   # newest full run if none -> main's scores
    uv run python -m evals.gate stale               # exit 0 if code changed since main's scores

It fails when correctness (exact match on the auto items) or recall@5 drops by more than
THRESHOLD. Judge correctness and hallucination are reported, not gated: 40 judge items are too
few for a 2-point rule on a 1-5 scale.

main's scores live in results/ci/main.scores.json, one small record per item (the full run
records are gitignored, at 3.5 MB a run). The nightly workflow rewrites it after each full run.
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import UTC, datetime

from api import config as pipeline
from evals.run import RESULTS, ROOT, git_sha

CI_CONFIG = ROOT / "configs" / "version-checks.yaml"  # the frozen v0.1 pipeline
MAIN_SCORES = RESULTS / "ci" / "main.scores.json"
THRESHOLD = 0.02  # 2 points, as the outline says
GATED = ("correctness", "recall@5")


def item_scores(record: dict) -> dict:
    exact, judged = record.get("exact"), record.get("judge")
    return {
        "slice": record["slice"],
        "recall@5": record["retrieval"]["recall@5"] if record.get("retrieval") else None,
        # As evals.run.summarize: bool items score `correct`, set and group items `exact`.
        "correctness": float(exact.get("correct", exact.get("exact"))) if exact else None,
        "judge_correctness": judged["correctness"] if judged else None,
        "hallucinated": float(record["hallucination"]["hallucinated"]),
    }


def newest(pattern: str, exclude: str | None = None) -> str:
    runs = sorted(
        (p for p in RESULTS.glob(pattern) if not (exclude and p.name.endswith(exclude))),
        key=lambda p: p.stat().st_mtime,
    )
    if not runs:
        raise SystemExit(f"no run matching results/{pattern}")
    return runs[-1].name.removesuffix(".json")


def load_run(run_id: str) -> dict:
    return json.loads((RESULTS / f"{run_id}.json").read_text())


def means(scores: dict[str, dict], ids: list[str]) -> dict[str, float | None]:
    out = {}
    for metric in (*GATED, "judge_correctness", "hallucinated"):
        values = [scores[i][metric] for i in ids if scores[i][metric] is not None]
        out[metric] = round(sum(values) / len(values), 3) if values else None
    return out


def compare(pr: dict[str, dict], main: dict[str, dict]) -> tuple[list[str], dict, dict]:
    """(failures, PR means, main means) over the items both runs have."""
    ids = sorted(set(pr) & set(main))
    now, before = means(pr, ids), means(main, ids)
    failures = [
        f"{m} fell {before[m] - now[m]:.3f} ({before[m]} -> {now[m]}), more than {THRESHOLD}"
        for m in GATED
        # Rounded like the means, so exactly 2 points (1.0 -> 0.98) isn't 0.0200000000000000018.
        if now[m] is not None and before[m] is not None and round(before[m] - now[m], 3) > THRESHOLD
    ]
    return failures, now, before


def report(run_id: str, main_id: str, n: int, failures: list[str], now: dict, before: dict) -> str:
    lines = [
        f"## Eval gate: {'failed' if failures else 'passed'}",
        "",
        f"`{run_id}` against main's `{main_id}`, on {n} shared items. Gated: correctness and"
        f" recall@5 may not fall more than {THRESHOLD}.",
        "",
        "| metric | main | this run | change |",
        "|---|---|---|---|",
    ]
    for m in now:
        change = "–" if now[m] is None or before[m] is None else f"{now[m] - before[m]:+.3f}"
        gated = " (gated)" if m in GATED else ""
        lines.append(f"| {m}{gated} | {before[m]} | {now[m]} | {change} |")
    lines += [""] + [f"- {f}" for f in failures]
    return "\n".join(lines) + "\n"


def check(run_id: str | None) -> int:
    run_id = run_id or newest("*-ci.json")
    pr = {r["id"]: item_scores(r) for r in load_run(run_id)["records"]}
    main = json.loads(MAIN_SCORES.read_text())
    failures, now, before = compare(pr, main["scores"])
    text = report(run_id, main["run_id"], len(set(pr) & set(main["scores"])), failures, now, before)
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write(text)
    return 1 if failures else 0


def export(run_id: str | None) -> int:
    name = pipeline.load(CI_CONFIG).name
    run_id = run_id or newest(f"*-{name}.json", exclude="-ci.json")
    run = load_run(run_id)
    if run["config"].get("ids") or run["config"].get("limit_per_slice"):
        raise SystemExit(f"{run_id} isn't a full run")
    MAIN_SCORES.parent.mkdir(exist_ok=True)
    out = {
        "run_id": run_id,
        "sha": run_id.split("-")[3],  # 2026-11-08-a367a5e-version-checks
        "exported": f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ}",
        "scores": {r["id"]: item_scores(r) for r in run["records"]},
    }
    MAIN_SCORES.write_text(json.dumps(out, indent=0, sort_keys=True) + "\n")
    print(f"{MAIN_SCORES.relative_to(ROOT)}: {len(out['scores'])} items from {run_id}")
    return 0


def stale() -> int:
    """0 if code (anything outside results/) changed since main's scores were made."""
    sha = json.loads(MAIN_SCORES.read_text())["sha"].removesuffix("-dirty")
    diff = subprocess.run(
        ["git", "diff", "--quiet", sha, "HEAD", "--", ".", ":!results"], cwd=ROOT
    ).returncode
    print(f"main's scores are from {sha}; HEAD is {git_sha()}; code changed: {diff != 0}")
    return 0 if diff else 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["check", "export", "stale"])
    parser.add_argument("run_id", nargs="?")
    args = parser.parse_args()
    if args.command == "stale":
        sys.exit(stale())
    sys.exit(check(args.run_id) if args.command == "check" else export(args.run_id))


if __name__ == "__main__":
    main()
