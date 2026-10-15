"""Compare a sample of stored advisories against the live osv.dev API.

    uv run python -m ingest.spot_check [-n 10] [--seed 0]

Prints a link for each record so it can also be checked by hand on the website.
"""

import argparse
import json
import os
import urllib.request

import psycopg

from ingest.__main__ import DEFAULT_DSN
from ingest.parse import parse


def fetch(advisory_id: str) -> dict:
    with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{advisory_id}", timeout=30) as r:
        return json.load(r)


def web_url(advisory_id: str) -> str:
    if advisory_id.startswith("GHSA-"):
        return f"https://github.com/advisories/{advisory_id}"
    return f"https://osv.dev/vulnerability/{advisory_id}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-n", type=int, default=10)
    parser.add_argument("--seed", type=float, default=0.42, help="setseed() value, -1 to 1")
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()

    with psycopg.connect(args.dsn) as conn:
        conn.execute("SELECT setseed(%s)", [args.seed])
        ids = [
            r[0]
            for r in conn.execute(
                "SELECT id FROM advisories WHERE withdrawn IS NULL ORDER BY random() LIMIT %s",
                [args.n],
            )
        ]
        mismatches = 0
        for advisory_id in ids:
            row = conn.execute(
                "SELECT aliases, summary, severity, cvss_score, modified FROM advisories"
                " WHERE id = %s",
                [advisory_id],
            ).fetchone()
            stored_affected = sorted(
                conn.execute(
                    "SELECT ecosystem, package, range_type, introduced, fixed, last_affected,"
                    " last_known_affected_range FROM affected WHERE advisory_id = %s",
                    [advisory_id],
                ).fetchall()
            )
            live = parse(fetch(advisory_id), "osv")

            stored = {
                "aliases": row[0],
                "summary": row[1],
                "severity": row[2],
                "cvss_score": float(row[3]) if row[3] is not None else None,
                "affected": stored_affected,
            }
            expected = {
                "aliases": live.aliases,
                "summary": live.summary,
                "severity": live.severity,
                "cvss_score": live.cvss_score,
                "affected": sorted(live.affected),
            }
            diffs = [k for k in stored if stored[k] != expected[k]]
            newer = live.modified > row[4]
            status = "OK" if not diffs else ("CHANGED UPSTREAM" if newer else "MISMATCH")
            mismatches += bool(diffs) and not newer
            print(f"{status:16} {advisory_id:24} {web_url(advisory_id)}")
            print(f"{'':16} {row[2] or '-'} {stored['cvss_score'] or '-'}  {row[1] or ''}"[:120])
            for k in diffs:
                print(
                    f"{'':18}{k}: stored={stored[k]!r}\n{'':18}{' ' * len(k)}  live={expected[k]!r}"
                )
        print(
            f"\n{len(ids) - mismatches}/{len(ids)} match (records modified upstream since the"
            " snapshot are not counted as mismatches)"
        )


if __name__ == "__main__":
    main()
