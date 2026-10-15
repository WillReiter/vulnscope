"""Generate the auto-graded eval set from the database.

    uv run python -m evals.generate

Writes evals/data/auto.jsonl (one question per line) and auto.meta.json (seed, counts, snapshot).
Every expected answer is computed from the tables, never from a model. Same seed + same database
snapshot = same file.

Slices:
  cwe            "What CWE is {id}?"                                    -> set of CWE IDs
  version-in     "Is {package} {version} affected by {id}?" (affected)   -> "yes"
  version-out    same, with a version just outside the range             -> "no"
  package-below  "Which advisories affect {package} below {version}?"   -> set of advisory groups

Version questions are npm and PyPI only (see api/versions.py). Boundary versions come from the
advisory's own range bounds or the OSV record's list of affected versions; when neither gives a
neighbor, a patch-level neighbor is made up and the item is marked `synthetic_version`.
"""

import argparse
import json
import logging
import os
import random
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from api.versions import SUPPORTED, is_affected, version_key
from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("generate")

SEED = 20261015
COUNTS = {"cwe": 500, "version": 500, "package-below": 500}  # version: 500 in + 500 out pairs
OUT = Path(__file__).parent / "data"
ECOSYSTEMS = tuple(SUPPORTED)
PACKAGE_GROUPS = (2, 12)  # package-below: packages with this many advisory groups, inclusive

PLAIN = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


class Groups:
    """Advisories that describe the same vulnerability under different IDs (e.g. a GHSA record
    and its PYSEC copy), joined through shared aliases."""

    def __init__(self, rows: list[tuple[str, list[str]]]):
        parent: dict[str, str] = {}

        def find(x: str) -> str:
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for adv_id, aliases in rows:
            for a in aliases:
                parent[find(a)] = find(adv_id)
        members = defaultdict(list)
        for adv_id, _ in rows:
            members[find(adv_id)].append(adv_id)
        self.aliases = dict(rows)
        self.of = {i: sorted(m) for m in members.values() for i in m}
        # Any advisory ID or alias -> its group, for mapping cited IDs (often CVEs) to groups.
        self.by_name = {}
        for adv_id, aliases in rows:
            for name in [adv_id, *aliases]:
                self.by_name.setdefault(name, tuple(self.of[adv_id]))

    def group(self, name: str) -> tuple | None:
        return self.by_name.get(name)

    def query_id(self, adv_id: str) -> str:
        """How a user would name the vulnerability: its CVE if it has one, else the advisory ID."""
        cves = sorted(a for i in self.of[adv_id] for a in self.aliases[i] if a.startswith("CVE-"))
        return cves[0] if cves else adv_id


def load(conn: psycopg.Connection) -> dict:
    live = "SELECT id FROM advisories WHERE withdrawn IS NULL"
    data = {
        "advisories": conn.execute(
            "SELECT id, aliases FROM advisories WHERE withdrawn IS NULL ORDER BY id"
        ).fetchall(),
        "cwes": conn.execute(
            f"SELECT advisory_id, cwe_id FROM cwe_map WHERE advisory_id IN ({live}) ORDER BY 1, 2"
        ).fetchall(),
        "intervals": conn.execute(
            "SELECT advisory_id, ecosystem, package, introduced, fixed, last_affected"
            f" FROM affected WHERE advisory_id IN ({live}) AND range_type <> 'GIT'"
            " AND ecosystem = ANY(%s) ORDER BY id",
            [list(ECOSYSTEMS)],
        ).fetchall(),
        "explicit": conn.execute(
            "SELECT advisory_id, ecosystem, package, version FROM affected_versions"
            f" WHERE advisory_id IN ({live}) AND ecosystem = ANY(%s) ORDER BY 1, 2, 3, 4",
            [list(ECOSYSTEMS)],
        ).fetchall(),
        # OSV's enumerated affected versions: real releases to pick boundary neighbors from.
        "known": conn.execute(
            "SELECT DISTINCT e->'package'->>'ecosystem', e->'package'->>'name', v"
            " FROM advisories a, jsonb_array_elements(a.raw->'affected') e,"
            " jsonb_array_elements_text(coalesce(e->'versions', '[]')) v"
            " WHERE a.withdrawn IS NULL AND e->'package'->>'ecosystem' = ANY(%s) ORDER BY 1, 2, 3",
            [list(ECOSYSTEMS)],
        ).fetchall(),
        "snapshot": conn.execute(
            "SELECT count(*), max(modified) FROM advisories WHERE withdrawn IS NULL"
        ).fetchone(),
    }
    return data


def sortable(ecosystem: str, versions) -> list[str]:
    """Versions that parse, in ascending order; unparsable ones are dropped."""
    keyed = []
    for v in set(versions):
        try:
            keyed.append((version_key(ecosystem, v), v))
        except ValueError:
            continue
    return [v for _, v in sorted(keyed)]


def bump(version: str, step: int) -> str | None:
    """A made-up patch-level neighbor, for when no real release is known."""
    m = PLAIN.match(version)
    if not m:
        return None
    major, minor, patch = (int(g) for g in m.groups())
    if patch + step < 0:
        return None
    return f"{major}.{minor}.{patch + step}"


def cwe_items(data: dict, groups: Groups, rng: random.Random) -> list[dict]:
    cwes = defaultdict(set)
    for adv_id, cwe in data["cwes"]:
        cwes[adv_id].add(cwe)
    # One candidate per group, so duplicates of the same vulnerability aren't sampled twice.
    seen, candidates = set(), []
    for adv_id in sorted(cwes):
        group = tuple(groups.of[adv_id])
        if group not in seen:
            seen.add(group)
            candidates.append(group)
    items = []
    for group in rng.sample(candidates, COUNTS["cwe"]):
        qid = groups.query_id(group[0])
        items.append(
            {
                "slice": "cwe",
                "question": f"What CWE is {qid}?",
                "answer": sorted(set().union(*(cwes[i] for i in group))),
                "answer_type": "set",
                "source_ids": list(group),
            }
        )
    return items


def version_items(data: dict, groups: Groups, rng: random.Random) -> list[dict]:
    rows = defaultdict(list)  # (advisory, ecosystem, package) -> intervals
    for adv_id, eco, pkg, intro, fixed, last in data["intervals"]:
        rows[(adv_id, eco, pkg)].append((intro, fixed, last))
    explicit = defaultdict(list)
    for adv_id, eco, pkg, v in data["explicit"]:
        explicit[(adv_id, eco, pkg)].append(v)
    # Real releases for this package: OSV's enumerated versions plus every range bound any
    # advisory mentions (bounds are published versions, so they're real too).
    known = defaultdict(list)
    for eco, pkg, v in data["known"]:
        known[(eco, pkg)].append(v)
    for (_, eco, pkg), intervals in rows.items():
        known[(eco, pkg)] += [v for i in intervals for v in i if v and v != "0"]
    known = {k: sortable(k[0], vs) for k, vs in known.items()}

    def affected(key, version) -> bool:
        return is_affected(key[1], version, rows.get(key, []), explicit.get(key, []))

    def neighbor(eco, pkg, version, step) -> tuple[str | None, bool]:
        """The closest known release below (step=-1) or above (step=1); else a made-up one."""
        k = version_key(eco, version)
        pool = known.get((eco, pkg), [])
        if step < 0:
            side = [v for v in pool if version_key(eco, v) < k]
        else:
            side = [v for v in pool if version_key(eco, v) > k]
        if side:
            return (side[-1] if step < 0 else side[0]), False
        return bump(version, step), True

    def boundary_pairs(key, intro, fixed, last):
        """(edge, inside, outside, synthetic) candidates for one interval."""
        _, eco, pkg = key
        if fixed is not None:
            inside, synthetic = neighbor(eco, pkg, fixed, -1)
            yield "upper", inside, fixed, synthetic
        elif last is not None:
            outside, synthetic = neighbor(eco, pkg, last, 1)
            yield "upper", last, outside, synthetic
        if intro != "0":
            outside, synthetic = neighbor(eco, pkg, intro, -1)
            yield "lower", intro, outside, synthetic

    candidates = []
    for key in sorted(rows):
        adv_id, eco, pkg = key
        for intro, fixed, last in rows[key]:
            if fixed is None and last is None:
                continue  # open-ended: the answer depends on releases we can't see
            try:
                for edge, inside, outside, synthetic in boundary_pairs(key, intro, fixed, last):
                    candidates.append((key, edge, inside, outside, synthetic))
            except ValueError:
                continue  # a bound that doesn't parse

    rng.shuffle(candidates)
    # Equal pairs per ecosystem; PyPI has about twice npm's ranges and would otherwise dominate.
    quota = {eco: COUNTS["version"] // len(ECOSYSTEMS) for eco in ECOSYSTEMS}
    items, used = [], set()
    for key, edge, inside, outside, synthetic in candidates:
        adv_id, eco, pkg = key
        group = tuple(groups.of[adv_id])
        if not quota[eco] or (group, pkg) in used or inside is None or outside is None:
            continue
        # Duplicate records of the same vulnerability must agree, or the question has no single
        # right answer. Their ranges for this package must give the same verdicts.
        members = [m for m in ((i, eco, pkg) for i in group) if m in rows or m in explicit]
        try:
            verdicts = {(affected(m, inside), affected(m, outside)) for m in members}
            if verdicts != {(True, False)}:
                continue
            # A pre-release neighbor of a release is a confusing question; skip those.
            if eco == "npm" and any("-" in v for v in (inside, outside)):
                continue
        except ValueError:
            continue
        used.add((group, pkg))
        quota[eco] -= 1
        qid = groups.query_id(adv_id)
        pair = (("version-in", inside, "yes"), ("version-out", outside, "no"))
        for slice_, version, answer in pair:
            items.append(
                {
                    "slice": slice_,
                    "question": f"Is {eco} package {pkg} {version} affected by {qid}?",
                    "answer": answer,
                    "answer_type": "bool",
                    "source_ids": list(group),
                    "meta": {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": version,
                        "edge": edge,
                        "synthetic_version": synthetic,
                    },
                }
            )
        if not any(quota.values()):
            break
    return items


def package_below_items(data: dict, groups: Groups, rng: random.Random) -> list[dict]:
    by_pkg = defaultdict(list)  # (ecosystem, package) -> [(advisory, introduced, fixed, last)]
    for adv_id, eco, pkg, intro, fixed, last in data["intervals"]:
        by_pkg[(eco, pkg)].append((adv_id, intro, fixed, last))
    explicit = defaultdict(list)
    for adv_id, eco, pkg, v in data["explicit"]:
        explicit[(eco, pkg)].append((adv_id, v))

    lo, hi = PACKAGE_GROUPS
    candidates = []
    for (eco, pkg), rows in sorted(by_pkg.items()):
        pkg_groups = {tuple(groups.of[r[0]]) for r in rows}
        if not lo <= len(pkg_groups) <= hi:
            continue
        # Ask about versions below a real fix boundary in this package.
        bounds = sortable(eco, {r[2] for r in rows if r[2]})
        if bounds:
            candidates.append((eco, pkg, bounds))

    items = []
    for eco, pkg, bounds in rng.sample(candidates, min(len(candidates), COUNTS["package-below"])):
        version = rng.choice(bounds)
        k = version_key(eco, version)
        hits = set()
        try:
            for adv_id, intro, _fixed, _last in by_pkg[(eco, pkg)]:
                # An interval reaches below `version` exactly when it starts below it.
                if intro == "0" or version_key(eco, intro) < k:
                    hits.add(tuple(groups.of[adv_id]))
            for adv_id, v in explicit.get((eco, pkg), []):
                if version_key(eco, v) < k:
                    hits.add(tuple(groups.of[adv_id]))
        except ValueError:
            continue
        if not hits:
            continue
        answer = sorted(list(g) for g in hits)
        items.append(
            {
                "slice": "package-below",
                "question": f"Which advisories affect {eco} package {pkg} below version {version}?",
                "answer": answer,
                "answer_type": "groups",
                "source_ids": sorted(i for g in answer for i in g),
                "meta": {"ecosystem": eco, "package": pkg, "version": version},
            }
        )
    return items


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    with psycopg.connect(args.dsn) as conn:
        data = load(conn)
    groups = Groups(data["advisories"])

    # Each slice gets its own generator, so changing one slice's size doesn't reshuffle the others.
    items = (
        cwe_items(data, groups, random.Random(f"{args.seed}-cwe"))
        + version_items(data, groups, random.Random(f"{args.seed}-version"))
        + package_below_items(data, groups, random.Random(f"{args.seed}-package-below"))
    )
    OUT.mkdir(exist_ok=True)
    with (OUT / "auto.jsonl").open("w") as f:
        for n, item in enumerate(items, 1):
            f.write(json.dumps({"id": f"auto-{n:04d}", **item}) + "\n")

    counts = defaultdict(int)
    for item in items:
        counts[item["slice"]] += 1
    synthetic = sum(1 for i in items if i.get("meta", {}).get("synthetic_version"))
    advisories, newest = data["snapshot"]
    meta = {
        "seed": args.seed,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "snapshot": {"advisories": advisories, "newest_modified": newest.isoformat()},
        "counts": dict(counts),
        "synthetic_versions": synthetic,
    }
    (OUT / "auto.meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    for slice_, n in counts.items():
        log.info("%-14s %5d", slice_, n)
    log.info("%-14s %5d  (%d with a made-up boundary version)", "total", len(items), synthetic)


if __name__ == "__main__":
    main()
