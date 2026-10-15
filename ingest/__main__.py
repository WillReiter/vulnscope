"""Load GHSA and OSV advisories into Postgres.

    uv run python -m ingest --ghsa data/advisory-database --osv data/osv/npm.zip data/osv/PyPI.zip

Safe to rerun: an advisory is only rewritten when its `modified` time is newer than the stored one.
"""

import argparse
import json
import logging
import os
import zipfile
from collections import Counter
from collections.abc import Iterator
from itertools import batched
from pathlib import Path

import psycopg

from ingest.load import upsert
from ingest.parse import Advisory, parse

log = logging.getLogger("ingest")

DEFAULT_DSN = "postgresql://vulnscope:vulnscope@localhost:5432/vulnscope"
BATCH_SIZE = 500


def read_ghsa(repo: Path) -> Iterator[Advisory]:
    for path in sorted((repo / "advisories" / "github-reviewed").rglob("*.json")):
        yield parse(json.loads(path.read_text()), "ghsa")


def read_osv(archive: Path, include_malicious: bool) -> Iterator[Advisory]:
    with zipfile.ZipFile(archive) as zf:
        for name in sorted(zf.namelist()):
            # MAL- records are OpenSSF malicious-package reports, not vulnerabilities, and
            # outnumber real advisories about 4 to 1 in the npm export.
            if name.startswith("MAL-") and not include_malicious:
                continue
            yield parse(json.loads(zf.read(name)), "osv")


def ingest(conn: psycopg.Connection, label: str, advisories: Iterator[Advisory]) -> None:
    seen, inserted, updated = Counter(), Counter(), Counter()
    skipped_affected = 0
    for batch in batched(advisories, BATCH_SIZE):
        for adv in batch:
            skipped_affected += adv.skipped_affected
            for eco in adv.ecosystems or {"(none)"}:
                seen[eco] += 1
        new, changed = upsert(conn, batch)
        for counter, advs in ((inserted, new), (updated, changed)):
            for adv in advs:
                for eco in adv.ecosystems or {"(none)"}:
                    counter[eco] += 1

    log.info("%-16s %8s %8s %8s %10s", label, "seen", "inserted", "updated", "unchanged")
    for eco, n in seen.most_common():
        log.info(
            "  %-14s %8d %8d %8d %10d",
            eco,
            n,
            inserted[eco],
            updated[eco],
            n - inserted[eco] - updated[eco],
        )
    if skipped_affected:
        log.info("  skipped %d affected entries with no package", skipped_affected)


def report(conn: psycopg.Connection) -> None:
    log.info("database totals per ecosystem:")
    rows = conn.execute("""
        SELECT ecosystem, count(DISTINCT advisory_id), count(*)
        FROM affected GROUP BY ecosystem ORDER BY 2 DESC
    """).fetchall()
    log.info("  %-14s %10s %10s", "ecosystem", "advisories", "ranges")
    for eco, advisories, ranges in rows:
        log.info("  %-14s %10d %10d", eco, advisories, ranges)
    for table in ("advisories", "affected", "affected_versions", "advisory_references", "cwe_map"):
        log.info(
            "  %-20s %8d rows", table, conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ghsa", type=Path, help="checkout of github/advisory-database")
    parser.add_argument("--osv", type=Path, nargs="*", default=[], help="OSV all.zip exports")
    parser.add_argument(
        "--include-malicious",
        action="store_true",
        help="also load MAL- malicious-package records from OSV exports",
    )
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    with psycopg.connect(args.dsn, autocommit=True) as conn:
        # GHSA first: the OSV exports mirror GHSA records, and ties on `modified` keep the
        # first copy loaded.
        if args.ghsa:
            ingest(conn, "ghsa", read_ghsa(args.ghsa))
        for archive in args.osv:
            ingest(conn, f"osv:{archive.stem}", read_osv(archive, args.include_malicious))
        report(conn)


if __name__ == "__main__":
    main()
