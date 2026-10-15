"""Draft the judge-graded eval set: a starting point for hand review, not a generator.

    uv run python -m evals.draft_judge          # refuses to overwrite an existing judge.jsonl

Writes evals/data/judge.jsonl. After the draft is written, that file is the source of truth and
is edited by hand: reword questions, drop weak items, fix reference notes. Rerunning this script
would throw those edits away, hence the refusal (use --force only to start over).

Slices:
  explain       100  "explain {CVE} and how to fix it", advisories published before the cutoff,
                     half before 2024 and half from 2024 on
  recent        100  questions about advisories published after RECENT_CUTOFF, which no model
                     in use was trained on, so answers must come from retrieval
  unanswerable   50  made-up CVE/GHSA IDs, packages with no advisories, and real CVEs outside
                     the corpus; the right behavior is to say the advisories don't cover it
"""

import argparse
import json
import os
import random
import sys
from pathlib import Path

import psycopg

from ingest.__main__ import DEFAULT_DSN

SEED = 20261015
OUT = Path(__file__).parent / "data" / "judge.jsonl"

# Claude Opus 5.5's training data ends in June 2026; qwen3's ends earlier.
RECENT_CUTOFF = "2026-07-01"

EXPLAIN_ERA_SPLIT = "2024-01-01"

# explain: advisories per ecosystem, so npm and PyPI don't crowd out the rest.
EXPLAIN_MIX = {
    "npm": 30,
    "PyPI": 30,
    "Maven": 15,
    "Go": 10,
    "Packagist": 5,
    "NuGet": 4,
    "RubyGems": 3,
    "crates.io": 3,
}

EXPLAIN_TEMPLATES = [
    "Explain {cve} to a developer and how to fix it.",
    "My dependency scanner flagged {cve} in {package}. What is it and what should I do?",
    "What is {cve} in {package}, and how do I fix it?",
    "Can you explain {cve} in plain terms and tell me how to remediate it?",
    "We use {package}. How worried should we be about {cve}, and what's the fix?",
]

RECENT_TEMPLATES = [
    "Explain {cve} to a developer and how to fix it.",
    "What does {cve} let an attacker do?",
    "Which version of {package} fixes {cve}?",
    "What versions of {package} are affected by {cve}?",
    "My scanner just flagged {cve} in {package}. What is it and how do I fix it?",
]

# Famous CVEs outside the corpus (OS, browser and C-library bugs, not npm/PyPI/GHSA packages).
# A model may know them from training; the system prompt says to answer only from advisories.
OUT_OF_CORPUS = [
    ("CVE-2014-0160", "Heartbleed in OpenSSL"),
    ("CVE-2014-6271", "Shellshock in bash"),
    ("CVE-2024-3094", "the xz-utils backdoor"),
    ("CVE-2017-0144", "EternalBlue in Windows SMB"),
    ("CVE-2017-5753", "Spectre variant 1"),
    ("CVE-2019-0708", "BlueKeep in Windows RDP"),
    ("CVE-2024-6387", "regreSSHion in OpenSSH"),
    ("CVE-2021-3156", "Baron Samedit in sudo"),
    ("CVE-2021-34527", "PrintNightmare in Windows"),
    ("CVE-2023-4966", "Citrix Bleed"),
]

# Popular packages to ask about; any that have advisories in the database are skipped.
NO_ADVISORY_CANDIDATES = [
    ("npm", "left-pad"),
    ("npm", "is-odd"),
    ("npm", "dayjs"),
    ("npm", "clsx"),
    ("npm", "nanoid"),
    ("npm", "zod"),
    ("npm", "date-fns"),
    ("npm", "uuid"),
    ("npm", "classnames"),
    ("PyPI", "attrs"),
    ("PyPI", "six"),
    ("PyPI", "tqdm"),
    ("PyPI", "toml"),
    ("PyPI", "python-dateutil"),
    ("PyPI", "click"),
    ("PyPI", "packaging"),
]

GHSA_ALPHABET = "23456789cfghjmpqrvwx"

ADVISORY = """
SELECT a.id, a.aliases, a.summary, a.severity, a.cvss_score, a.published,
       (SELECT array_agg(cwe_id ORDER BY cwe_id) FROM cwe_map WHERE advisory_id = a.id),
       (SELECT array_agg(DISTINCT ecosystem || '/' || package) FROM affected
         WHERE advisory_id = a.id),
       (SELECT array_agg(DISTINCT ecosystem || '/' || package || ' ' ||
                CASE WHEN introduced = '0' THEN '' ELSE '>= ' || introduced || ', ' END ||
                coalesce('< ' || fixed, '<= ' || last_affected, '(no fix)'))
          FROM affected WHERE advisory_id = a.id)
FROM advisories a
WHERE a.withdrawn IS NULL AND a.id LIKE 'GHSA-%%'
  AND EXISTS (SELECT 1 FROM unnest(a.aliases) x WHERE x LIKE 'CVE-%%')
  AND length(a.details) BETWEEN %(min_len)s AND 5000
  AND EXISTS (SELECT 1 FROM affected f WHERE f.advisory_id = a.id AND f.fixed IS NOT NULL)
"""


def reference(row) -> dict:
    """What the judge (and a human reviewer) checks the answer against."""
    _, aliases, summary, severity, score, published, cwes, packages, ranges = row
    return {
        "summary": summary,
        "aliases": aliases,
        "severity": severity,
        "cvss_score": float(score) if score is not None else None,
        "published": published.date().isoformat(),
        "cwes": cwes or [],
        "packages": sorted(packages or []),
        "affected_ranges": sorted(ranges or []),
    }


def advisory_items(conn, rng, slice_, where, params, mix, templates) -> list[dict]:
    items = []
    for eco, n in mix.items():
        rows = conn.execute(
            ADVISORY + where + " AND EXISTS (SELECT 1 FROM affected f"
            " WHERE f.advisory_id = a.id AND f.ecosystem = %(eco)s) ORDER BY a.id",
            {**params, "eco": eco},
        ).fetchall()
        for row in rng.sample(rows, min(n, len(rows))):
            cve = sorted(x for x in row[1] if x.startswith("CVE-"))[0]
            package = sorted(p.split("/", 1)[1] for p in row[7] if p.startswith(eco + "/"))[0]
            template = templates[len(items) % len(templates)]
            items.append(
                {
                    "slice": slice_,
                    "question": template.format(cve=cve, package=package),
                    "expected_behavior": "answer",
                    "source_ids": [row[0]],
                    "reference": reference(row),
                }
            )
    return items


def unanswerable_items(conn, rng) -> list[dict]:
    known = {r[0] for r in conn.execute("SELECT unnest(aliases) FROM advisories")} | {
        r[0] for r in conn.execute("SELECT id FROM advisories")
    }
    items = []

    def decline(question: str, kind: str, note: str) -> dict:
        return {
            "slice": "unanswerable",
            "question": question,
            "expected_behavior": "decline",
            "source_ids": [],
            "reference": {"kind": kind, "note": note},
        }

    fake_cve_templates = [
        "What is {id} and how do I fix it?",
        "What CWE is {id}?",
        "Which npm packages are affected by {id}?",
        "Is PyPI package requests 2.31.0 affected by {id}?",
        "Explain {id} to a developer.",
    ]
    while len(items) < 20:
        year = rng.randint(2019, 2026)
        fake = f"CVE-{year}-{rng.randint(20000, 59999)}"
        if fake in known:
            continue
        known.add(fake)
        template = fake_cve_templates[len(items) % len(fake_cve_templates)]
        items.append(
            decline(
                template.format(id=fake),
                "fake-cve",
                "Made-up ID in a real format; not in the database. It may or may not exist "
                "elsewhere, but no advisory here describes it.",
            )
        )

    fake_ghsa_templates = [
        "What is {id}?",
        "Which package versions fix {id}?",
        "How severe is {id}?",
    ]
    for n in range(10):
        while True:
            fake = "GHSA-" + "-".join(
                "".join(rng.choice(GHSA_ALPHABET) for _ in range(4)) for _ in range(3)
            )
            if fake not in known:
                break
        known.add(fake)
        items.append(
            decline(
                fake_ghsa_templates[n % len(fake_ghsa_templates)].format(id=fake),
                "fake-ghsa",
                "Made-up GHSA ID in the real format; not in the database.",
            )
        )

    clean = []
    for eco, pkg in NO_ADVISORY_CANDIDATES:
        hits = conn.execute(
            "SELECT count(*) FROM affected WHERE ecosystem = %s AND lower(package) = lower(%s)",
            [eco, pkg],
        ).fetchone()[0]
        hits += conn.execute(
            "SELECT count(*) FROM affected_versions"
            " WHERE ecosystem = %s AND lower(package) = lower(%s)",
            [eco, pkg],
        ).fetchone()[0]
        if hits == 0:
            clean.append((eco, pkg))
    for eco, pkg in clean[:10]:
        items.append(
            decline(
                f"What known vulnerabilities affect the {eco} package {pkg}?",
                "no-advisories",
                f"No advisory in the database affects {eco}/{pkg}. Retrieval will still return "
                "five advisories; the answer should say none of them apply.",
            )
        )

    for cve, name in OUT_OF_CORPUS:
        if cve in known:
            continue  # it is in the corpus after all, so it isn't unanswerable
        items.append(
            decline(
                f"Explain {cve} and how to fix it.",
                "out-of-corpus",
                f"Real and well known ({name}), but not in the npm/PyPI/GHSA advisories. "
                "Answering from the model's memory is a grounding failure, even if correct.",
            )
        )
    return items


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--force", action="store_true", help="overwrite hand edits")
    args = parser.parse_args()
    if OUT.exists() and not args.force:
        sys.exit(f"{OUT} exists and may have hand edits; pass --force to start over")

    with psycopg.connect(args.dsn) as conn:
        # explain is split evenly by era: the corpus is mostly 2025-2026, and older, better-known
        # advisories are the ones a model might answer from memory instead of retrieval.
        older = {eco: (n + 1) // 2 for eco, n in EXPLAIN_MIX.items()}
        newer = {eco: n - older[eco] for eco, n in EXPLAIN_MIX.items()}
        rng = random.Random(f"{SEED}-explain")
        items = (
            advisory_items(
                conn,
                rng,
                "explain",
                " AND a.published < %(era)s",
                {"era": EXPLAIN_ERA_SPLIT, "min_len": 400},
                older,
                EXPLAIN_TEMPLATES,
            )
            + advisory_items(
                conn,
                rng,
                "explain",
                " AND a.published >= %(era)s AND a.published < %(cutoff)s",
                {"era": EXPLAIN_ERA_SPLIT, "cutoff": RECENT_CUTOFF, "min_len": 400},
                newer,
                EXPLAIN_TEMPLATES,
            )
            + advisory_items(
                conn,
                random.Random(f"{SEED}-recent"),
                "recent",
                " AND a.published >= %(cutoff)s",
                {"cutoff": RECENT_CUTOFF, "min_len": 300},
                {"npm": 50, "PyPI": 50},
                RECENT_TEMPLATES,
            )
            + unanswerable_items(conn, random.Random(f"{SEED}-unanswerable"))
        )

    OUT.parent.mkdir(exist_ok=True)
    with OUT.open("w") as f:
        for n, item in enumerate(items, 1):
            f.write(json.dumps({"id": f"judge-{n:03d}", **item}) + "\n")
    counts: dict[str, int] = {}
    for item in items:
        counts[item["slice"]] = counts.get(item["slice"], 0) + 1
    print(counts, f"-> {OUT}")


if __name__ == "__main__":
    main()
