"""Evaluate the triage agent against hand labels and osv-scanner (Phase 4, step 3).

    uv run python -m evals.agent_eval draft        # draft labels into evals/data/agent_labels.jsonl
    uv run python -m evals.agent_eval review       # hand-review them in the browser
    OLLAMA_URL=... uv run python -m evals.agent_eval run   # osv-scanner and the agent on every
                                                           # repo (resumable), then score
    uv run python -m evals.agent_eval score --run <run-id>

The unit is a package version, not an advisory: a priority is an upgrade to make, and one
package version (Django 3.2.4 in healthchecks) can carry 34 advisories. For each repo the labels
are the top 5 package versions in order, plus the ones that are safe to leave (dev tooling,
nothing likely to be exploited). Each system is scored on its first 5 distinct package
versions:

    agreement@5     share of the labelled top 5 it also puts in its top 5 (of all labelled
                    vulnerable packages, when a repo has fewer than 5)
    false positives labelled-safe package versions in its top 5
    steps, seconds  tool calls and wall time per repo (osv-scanner: one call)

The repos and their manifests are fetched by evals/agent_repos.py.
"""

import argparse
import json
import os
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
import psycopg

from agent import tools
from agent.loop import Result, ollama_chat, run
from api.rag import LLMUnavailableError
from evals.agent_repos import load, repo_dir
from evals.localpage import serve, write_jsonl
from ingest.__main__ import DEFAULT_DSN

ROOT = Path(__file__).parent.parent
LABELS = ROOT / "evals" / "data" / "agent_labels.jsonl"
PAGE = Path(__file__).parent / "agent_review.html"
OUT = ROOT / "results" / "agent-eval"
OSV_SCANNER = "/opt/homebrew/bin/osv-scanner"
TOP = 5
# Draft "safe": nothing in KEV, every EPSS under this, and no CVSS of 7 or more; or dev-only.
SAFE_EPSS, SAFE_CVSS = 0.01, 7.0


def key(ecosystem: str, package: str, version: str) -> str:
    return f"{ecosystem}/{tools.normalize(ecosystem, package)}@{version}"


# ---- the candidates: every vulnerable package version, with its signals --------------------


@dataclass
class Candidate:
    key: str
    ecosystem: str
    package: str
    version: str
    direct: bool | None
    dev: bool
    findings: int
    max_severity: str | None
    max_cvss: float | None
    max_epss: float
    epss_cve: str | None
    kev: list[str]
    fixed_in: str | None  # the highest of its findings' fixes: the upgrade that clears them all
    summaries: list[str]  # its findings' summaries, most severe first, for the reviewer

    def draft_order(self) -> tuple:
        return (self.dev, not self.kev, -self.max_epss, -(self.max_cvss or 0), -self.findings)

    def draft_safe(self) -> bool:
        return self.dev or (
            not self.kev and self.max_epss < SAFE_EPSS and (self.max_cvss or 0) < SAFE_CVSS
        )


def candidates(conn: psycopg.Connection, row: dict) -> list[Candidate]:
    deps: dict[tuple, tools.Dependency] = {}
    for path in row["manifests"]:
        for d in tools.parse_manifest(repo_dir(row) / path).dependencies:
            deps.setdefault((d.ecosystem, d.package, d.version), d)
    findings = tools.osv_query(conn, list(deps.values()))
    cves = sorted({c for f in findings for c in f.cves})
    kev, epss = tools.kev_lookup(conn, cves), tools.epss_lookup(conn, cves)
    by_package: dict[tuple, list[tools.Finding]] = {}
    for f in findings:
        by_package.setdefault((f.ecosystem, f.package, f.version), []).append(f)
    out = []
    for (eco, pkg, version), fs in by_package.items():
        dep = deps[(eco, pkg, version)]
        scored = [epss[c] for f in fs for c in f.cves if c in epss]
        best = max(scored, key=lambda e: e.score, default=None)
        fs.sort(key=lambda f: (-tools.SEVERITY_ORDER.get(f.severity, 0), -(f.cvss_score or 0)))
        fixes = [f.fixed_in for f in fs if f.fixed_in]
        out.append(
            Candidate(
                key(eco, pkg, version),
                eco,
                pkg,
                version,
                dep.direct,
                dep.dev,
                len(fs),
                fs[0].severity,
                max((f.cvss_score for f in fs if f.cvss_score is not None), default=None),
                best.score if best else 0.0,
                best.cve if best else None,
                sorted({c for f in fs for c in f.cves if c in kev}),
                tools.extreme(eco, fixes, highest=True) if fixes else None,
                [f.summary or "" for f in fs[:5]],
            )
        )
    return sorted(out, key=Candidate.draft_order)


# ---- labels ---------------------------------------------------------------------------------


def load_labels() -> dict[str, dict]:
    if not LABELS.exists():
        return {}
    return {r["name"]: r for r in map(json.loads, LABELS.read_text().splitlines())}


def draft(conn: psycopg.Connection) -> None:
    """Draft labels from the signals: the top 5 by KEV, then EPSS, then CVSS, production before
    dev; safe as defined above. Rows already reviewed are kept as they are."""
    labels = load_labels()
    rows = []
    for repo in load():
        if repo["name"] in labels and labels[repo["name"]].get("review"):
            rows.append(labels[repo["name"]])
            continue
        cands = candidates(conn, repo)
        top = [c.key for c in cands[:TOP]]
        safe = [c.key for c in cands if c.draft_safe() and c.key not in top]
        rows.append(
            {"name": repo["name"], "top": top, "safe": safe, "draft": {"top": top, "safe": safe}}
        )
        print(
            f"{repo['name']:18} {len(cands):4} vulnerable package versions,"
            f" {len(safe)} drafted safe"
        )
    write_jsonl(LABELS, rows)


def apply_review(row: dict, body: dict, valid: set[str]) -> str | None:
    top, safe = body.get("top", []), body.get("safe", [])
    if len(top) != len(set(top)) or len(top) > TOP or not set(top) | set(safe) <= valid:
        return "bad labels"
    if set(top) & set(safe):
        return "a package can't be both a priority and safe"
    row["top"], row["safe"] = top, sorted(safe)
    changed = top != row["draft"]["top"] or sorted(safe) != sorted(row["draft"]["safe"])
    row["review"] = {"status": "edited" if changed else "kept", "note": str(body.get("note", ""))}
    return None


def review(conn: psycopg.Connection, port: int) -> None:
    labels = load_labels()
    repos = {r["name"]: r for r in load()}
    cands = {name: candidates(conn, repo) for name, repo in repos.items()}
    rows = [labels[name] for name in repos if name in labels]

    def data() -> dict:
        return {
            "rows": [
                {
                    **row,
                    "repo": repos[row["name"]],
                    "candidates": [asdict(c) for c in cands[row["name"]]],
                }
                for row in rows
            ]
        }

    def save(body: dict) -> str | None:
        row = labels.get(body.get("name"))
        if row is None:
            return "unknown repo"
        error = apply_review(row, body, {c.key for c in cands[row["name"]]})
        if not error:
            write_jsonl(LABELS, rows)
        return error

    serve(PAGE, data, save, port, f"labelling {LABELS.name}")


# ---- the systems ----------------------------------------------------------------------------


def first_distinct(keys: list[str], n: int = TOP) -> list[str]:
    return list(dict.fromkeys(keys))[:n]


def drop_non_strings(tree: dict) -> None:
    """npm 6 writes `"resolved": false` for packages bundled inside another (fsevents' in
    jitsi-meet, dezalgo's in NodeGoat); osv-scanner 2.7 can't parse the lockfile then."""
    for entry in tree.values():
        for field_name in ("resolved", "integrity"):
            if field_name in entry and not isinstance(entry[field_name], str):
                del entry[field_name]
        drop_non_strings(entry.get("dependencies", {}))


def scan(paths: list[Path]) -> tuple[subprocess.CompletedProcess, float]:
    # --no-resolve: scan only the pinned packages, as the agent does. By default it resolves a
    # requirements file's transitive dependencies against today's registry (certifi 2026.7.22
    # in a 2021 snapshot).
    args = [OSV_SCANNER, "scan", "--no-resolve", "--format", "json"]
    for path in paths:
        # It picks a parser by file name, so requirements/prod.txt needs naming as one.
        parse_as = "requirements.txt:" if path.suffix == ".txt" else ""
        args += ["-L", parse_as + str(path.resolve())]
    start = time.monotonic()
    proc = subprocess.run(args, capture_output=True, text=True)
    return proc, round(time.monotonic() - start, 1)


def osv_scanner(repo: dict, dest: Path) -> dict:
    """osv-scanner on the repo's manifests; its package versions sorted by their highest CVSS
    (ties: more vulnerabilities first, then name). Uses the live OSV API. If it can't read a
    lockfile, it gets a second try on a copy without the fields it chokes on (same packages),
    and the first failure is recorded."""
    paths = [repo_dir(repo) / p for p in repo["manifests"]]
    proc, seconds = scan(paths)
    out: dict = {"steps": 1}
    if proc.returncode not in (0, 1):  # 1 means vulnerabilities were found
        out["raw_error"] = proc.stderr.strip().splitlines()[-1][:300]
        fixed = []
        for path in paths:
            copy = dest.parent / "osv-input" / repo["name"] / path.relative_to(repo_dir(repo))
            copy.parent.mkdir(parents=True, exist_ok=True)
            if path.name == "package-lock.json":
                data = json.loads(path.read_text())
                drop_non_strings(data.get("dependencies", {}))
                copy.write_text(json.dumps(data))
            else:
                copy.write_bytes(path.read_bytes())
            fixed.append(copy)
        proc, retry_seconds = scan(fixed)
        seconds += retry_seconds
        out["steps"] = 2
        if proc.returncode not in (0, 1):
            error = proc.stderr.strip().splitlines()[-1][:300]
            return {**out, "order": [], "seconds": seconds, "error": error}
    dest.write_text(proc.stdout)
    ranked = []
    for result in json.loads(proc.stdout)["results"]:
        for p in result["packages"]:
            cvss = [float(g["max_severity"]) for g in p.get("groups", []) if g.get("max_severity")]
            pkg = p["package"]
            k = key(pkg["ecosystem"], pkg["name"], pkg["version"])
            ranked.append((-max(cvss, default=0), -len(p.get("groups", [])), k))
    return {
        **out,
        "order": first_distinct([k for *_, k in sorted(ranked)], 10**6),
        "seconds": seconds,
    }


def agent_order(result) -> list[str]:
    """The agent's package versions in its order: fix now, fix soon, then any it placed as
    probably safe itself; findings it left out don't rank."""
    tiers = {"fix now": 0, "fix soon": 1, "probably safe": 2}
    items = sorted(
        (t for t in result.triage or [] if t.ranked), key=lambda t: tiers[t.tier]
    )  # stable: keeps the submitted order within a tier
    eco = {fid: f.ecosystem for fid, f in result.findings.items()}
    return first_distinct([key(eco[t.finding], t.package, t.version) for t in items], 10**6)


# ---- scoring --------------------------------------------------------------------------------


def score_repo(order: list[str], label: dict) -> dict:
    top = first_distinct(order)
    wanted = label["top"]
    hits = [k for k in top if k in wanted]
    return {
        "top": top,
        "agreement": len(hits) / min(TOP, len(wanted)) if wanted else None,
        "false_positives": [k for k in top if k in label["safe"]],
    }


def summarize(run_id: str, results: dict[str, dict], labels: dict[str, dict]) -> str:
    lines = [
        f"# Agent eval · `{run_id}`",
        "",
        "| repo | system | agreement@5 | false pos. | steps | seconds | tokens in / out |",
        "|---|---|---|---|---|---|---|",
    ]
    totals: dict[str, list] = {}
    for name, systems in results.items():
        for system, r in systems.items():
            s = score_repo(r["order"], labels[name])
            t = totals.setdefault(system, [])
            t.append((s["agreement"], len(s["false_positives"]), r["steps"], r["seconds"]))
            agreement = "–" if s["agreement"] is None else f"{s['agreement']:.2f}"
            tokens = f"{r['input_tokens']} / {r['output_tokens']}" if "input_tokens" in r else "–"
            lines.append(
                f"| {name} | {system} | {agreement} | {len(s['false_positives'])} | {r['steps']}"
                f" | {r['seconds']:.1f} | {tokens} |"
            )
    # The draft labels' own top 5, as a reference: the KEV/EPSS/CVSS sort the review started
    # from. It is biased upwards, since the labels were edited from it.
    for name in results:
        s = score_repo(labels[name]["draft"]["top"], labels[name])
        totals.setdefault("draft (signal sort)", []).append(
            (s["agreement"], len(s["false_positives"]), 0, 0.0)
        )
    lines += [
        "",
        "| system | repos | mean agreement@5 | false positives | mean steps | mean s |",
        "|---|---|---|---|---|---|",
    ]
    for system, t in totals.items():
        scored = [a for a, *_ in t if a is not None]
        lines.append(
            f"| {system} | {len(t)} | {sum(scored) / len(scored):.2f} | {sum(x[1] for x in t)}"
            f" | {sum(x[2] for x in t) / len(t):.1f} | {sum(x[3] for x in t) / len(t):.1f} |"
        )
    return "\n".join(lines) + "\n"


def run_id() -> str:
    sha = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=ROOT
    ).stdout.strip()
    return f"{datetime.now(UTC):%Y-%m-%d}-{sha}-agent"


def evaluate(
    conn: psycopg.Connection, run_name: str, model: str, think: bool, only: list[str]
) -> None:
    out = OUT / run_name
    out.mkdir(parents=True, exist_ok=True)
    results_path = out / "results.json"
    results = json.loads(results_path.read_text()) if results_path.exists() else {}
    for repo in load():
        name = repo["name"]
        if only and name not in only:
            continue
        systems = results.setdefault(name, {})
        if "osv-scanner" not in systems:
            systems["osv-scanner"] = osv_scanner(repo, out / f"{name}.osv-scanner.json")
        if "agent" not in systems:  # resumable: a finished repo isn't rerun
            with open(out / f"{name}.agent.jsonl", "w") as trace_file:

                def trace(event: dict) -> None:
                    trace_file.write(json.dumps(event, default=str) + "\n")
                    trace_file.flush()

                try:
                    result = run(repo_dir(repo), conn, ollama_chat(model, think), trace=trace)
                except (httpx.HTTPError, LLMUnavailableError) as e:
                    # Recorded, not fatal: the repo counts as a run that ranked nothing.
                    result = Result(None, {}, 0, 0, 0, 0.0, f"error: {type(e).__name__}")
            systems["agent"] = {
                "order": agent_order(result),
                "steps": result.steps,
                "seconds": result.seconds,
                "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens,
                "stopped": result.stopped,
                "unsupported": sum(len(t.unsupported) for t in result.triage or []),
            }
        results_path.write_text(json.dumps(results, indent=1))
        print(
            f"{name:18} done: agent {systems['agent']['steps']} steps,"
            f" {systems['agent']['seconds']} s, {systems['agent']['stopped']}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["draft", "review", "run", "score"])
    parser.add_argument("--run", help="run ID to resume or score (default: today's)")
    parser.add_argument("--model", default="qwen3:8b")
    parser.add_argument("--think", action="store_true")
    parser.add_argument("--only", nargs="*", default=[], help="repo names")
    parser.add_argument("--port", type=int, default=8767)
    args = parser.parse_args()
    with psycopg.connect(os.environ.get("DATABASE_URL", DEFAULT_DSN)) as conn:
        if args.command == "draft":
            draft(conn)
        elif args.command == "review":
            review(conn, args.port)
        else:
            run_name = args.run or run_id()
            if args.command == "run":
                evaluate(conn, run_name, args.model, args.think, args.only)
            labels = load_labels()
            results = json.loads((OUT / run_name / "results.json").read_text())
            text = summarize(run_name, results, labels)
            (OUT / f"{run_name}.md").write_text(text)
            print(text)


if __name__ == "__main__":
    main()
