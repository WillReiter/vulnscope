"""Build the full-text index (`chunk_search`) over retrieval chunks, for hybrid retrieval.

    uv run python -m ingest.fts

Incremental: only chunks with no row, or whose content changed, are indexed. Run it after
`ingest.embed`. Takes about a minute from scratch.
"""

import argparse
import logging
import os
from pathlib import Path

import psycopg

from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("fts")
SCHEMA = Path(__file__).parent.parent / "infra" / "schema.sql"

# 'english' stems words and drops stop words; IDs and package names survive as whole tokens.
UPSERT = """
INSERT INTO chunk_search (chunk_id, content_md5, tsv)
SELECT c.id, md5(c.content), to_tsvector('english', c.content)
FROM chunks c LEFT JOIN chunk_search s ON s.chunk_id = c.id
WHERE s.chunk_id IS NULL OR s.content_md5 <> md5(c.content)
ON CONFLICT (chunk_id) DO UPDATE SET content_md5 = EXCLUDED.content_md5, tsv = EXCLUDED.tsv
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    with psycopg.connect(args.dsn) as conn:
        conn.execute(SCHEMA.read_text())  # idempotent: creates chunk_search if missing
        n = conn.execute(UPSERT).rowcount
        total = conn.execute("SELECT count(*) FROM chunk_search").fetchone()[0]
    log.info("indexed %d chunks; chunk_search has %d rows", n, total)


if __name__ == "__main__":
    main()
