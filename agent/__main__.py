"""Triage a repository's vulnerable dependencies with the local agent.

    OLLAMA_URL=http://192.168.1.144:11434 uv run python -m agent path/to/repo
    uv run python -m agent path/to/repo --model qwen3:8b --think --max-steps 30

Prints the ranked triage and writes the step-by-step trace to results/agent/<run>.jsonl, next
to a markdown report.
"""

import argparse
import json
import os
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from agent.loop import MAX_STEPS, TIERS, Result, ollama_chat, run
from ingest.__main__ import DEFAULT_DSN

OUT = Path(__file__).parent.parent / "results" / "agent"


def report(repo: Path, model: str, result: Result) -> str:
    lines = [
        f"# Triage: {repo.name}",
        "",
        f"Model `{model}`; {result.steps} tool calls; {result.seconds} s; "
        f"{result.input_tokens} input and {result.output_tokens} output tokens; "
        f"stopped: {result.stopped}. {len(result.findings)} findings.",
    ]
    if result.triage is None:
        lines += ["", "**No triage was submitted.**"]
        return "\n".join(lines) + "\n"
    for tier in TIERS:
        items = [t for t in result.triage if t.tier == tier]
        lines += ["", f"## {tier.capitalize()} ({len(items)})", ""]
        for t in items:
            f = result.findings[t.finding]
            fix = f"fixed in {f.fixed_in}" if f.fixed_in else "no fix"
            reason = f" {t.reason}" if t.ranked else ""
            lines.append(
                f"- **{t.package} {t.version}**: {', '.join(t.advisory_ids)}"
                f" ({', '.join(t.cves) or 'no CVE'}; {f.severity or 'no severity'}; {fix})."
                f"{reason}"
            )
        if tier == TIERS[-1] and any(not t.ranked for t in items):
            lines += ["", "_Unmarked entries were left out of the agent's submission._"]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repo", type=Path)
    parser.add_argument("--model", default="qwen3:8b")
    parser.add_argument("--think", action="store_true", help="let the model think (slower)")
    parser.add_argument("--max-steps", type=int, default=MAX_STEPS)
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()

    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    name = f"{stamp}-{args.repo.resolve().name}-{args.model.replace(':', '-')}"
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / f"{name}.jsonl", "w") as log, psycopg.connect(args.dsn) as conn:

        def trace(event: dict) -> None:
            log.write(json.dumps(event, default=str) + "\n")
            log.flush()
            if event["event"] == "tool":
                print(f"  step {event['step']}: {event['name']}({json.dumps(event['args'])})")

        result = run(args.repo, conn, ollama_chat(args.model, args.think), args.max_steps, trace)
        log.write(json.dumps({"event": "result", **asdict(result)}, default=str) + "\n")
    text = report(args.repo, args.model, result)
    (OUT / f"{name}.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
