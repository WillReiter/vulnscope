"""Load the exploitation signals the triage agent ranks by (Phase 4): CISA's Known Exploited
Vulnerabilities catalog into `kev` and FIRST's EPSS scores into `epss`.

    ingest/fetch.sh                      # downloads both into data/threat/
    uv run python -m ingest.threat

Each table is replaced in full: both feeds are complete snapshots, so a CVE dropped from one
should drop out here too.
"""

import argparse
import csv
import gzip
import io
import json
import logging
import os
import re
from datetime import date
from pathlib import Path

import psycopg

from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("threat")

SCHEMA = Path(__file__).parent.parent / "infra" / "schema.sql"
DATA = Path(__file__).parent.parent / "data" / "threat"
SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


def kev_rows(feed: dict) -> list[tuple]:
    catalog = feed["catalogVersion"]
    return [
        (
            v["cveID"],
            v["vendorProject"],
            v["product"],
            v["vulnerabilityName"],
            date.fromisoformat(v["dateAdded"]),
            date.fromisoformat(v["dueDate"]) if v.get("dueDate") else None,
            v.get("knownRansomwareCampaignUse") == "Known",
            catalog,
        )
        for v in feed["vulnerabilities"]
    ]


def epss_rows(text: str) -> list[tuple]:
    """The scores CSV: a `#model_version:...,score_date:...` line, a header, then one CVE per
    line."""
    first, _, rest = text.partition("\n")
    m = SCORE_DATE.search(first)
    if not m:
        raise ValueError(f"no score_date in the EPSS header: {first!r}")
    day = date.fromisoformat(m.group(1))
    return [
        (r["cve"], float(r["epss"]), float(r["percentile"]), day)
        for r in csv.DictReader(io.StringIO(rest))
    ]


def replace(conn: psycopg.Connection, table: str, columns: str, rows: list[tuple]) -> None:
    conn.execute(f"TRUNCATE {table}")
    with conn.cursor().copy(f"COPY {table} ({columns}) FROM STDIN") as copy:
        for row in rows:
            copy.write_row(row)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--kev", type=Path, default=DATA / "kev.json")
    parser.add_argument("--epss", type=Path, default=DATA / "epss.csv.gz")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    kev = kev_rows(json.loads(args.kev.read_text()))
    epss = epss_rows(gzip.decompress(args.epss.read_bytes()).decode())
    with psycopg.connect(args.dsn) as conn:
        conn.execute(SCHEMA.read_text())  # idempotent: creates the tables if missing
        replace(
            conn,
            "kev",
            "cve_id, vendor, product, name, date_added, due_date, ransomware, catalog",
            kev,
        )
        replace(conn, "epss", "cve_id, score, percentile, score_date", epss)
        # How many of each touch an advisory in the database, through its CVE aliases.
        for table, rows in (("kev", kev), ("epss", epss)):
            linked = conn.execute(
                f"SELECT count(*) FROM {table} t WHERE EXISTS (SELECT 1 FROM advisories a"
                " WHERE a.aliases @> ARRAY[t.cve_id] OR a.id = t.cve_id)"
            ).fetchone()[0]
            log.info("%s: %d CVEs loaded, %d of them in an advisory", table, len(rows), linked)


if __name__ == "__main__":
    main()
