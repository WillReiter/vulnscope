"""Fetch the agent eval's repositories (Phase 4, step 3): only their manifests, at the pinned
commit in evals/data/agent_repos.jsonl, into data/agent-repos/<name>/ (gitignored).

    uv run python -m evals.agent_repos            # fetch what's missing, then count findings

Each repo is pinned to its last commit on or before 2021-07-01: old enough that its dependencies
have since gained advisories, and late enough for current lockfile formats.
"""

import json
import os
from pathlib import Path

import httpx
import psycopg

from agent import tools
from ingest.__main__ import DEFAULT_DSN

ROOT = Path(__file__).parent.parent
REPOS = ROOT / "evals" / "data" / "agent_repos.jsonl"
DATA = ROOT / "data" / "agent-repos"
RAW = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"


def load() -> list[dict]:
    return [json.loads(line) for line in REPOS.read_text().splitlines()]


def repo_dir(row: dict) -> Path:
    return DATA / row["name"]


def fetch(row: dict) -> None:
    for path in row["manifests"]:
        dest = repo_dir(row) / path
        if dest.exists():
            continue
        resp = httpx.get(RAW.format(path=path, **row), timeout=120, follow_redirects=True)
        resp.raise_for_status()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(resp.content)


def main() -> None:
    with psycopg.connect(os.environ.get("DATABASE_URL", DEFAULT_DSN)) as conn:
        for row in load():
            fetch(row)
            deps, skipped = [], 0
            for path in row["manifests"]:
                manifest = tools.parse_manifest(repo_dir(row) / path)
                deps += manifest.dependencies
                skipped += len(manifest.skipped)
            findings = tools.osv_query(conn, deps)
            packages = {(f.package, f.version) for f in findings}
            print(
                f"{row['name']:18} {len(deps):5} pinned {skipped:4} skipped"
                f" {len(findings):4} findings in {len(packages):3} package versions"
            )


if __name__ == "__main__":
    main()
