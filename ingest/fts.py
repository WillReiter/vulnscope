"""Build the full-text index (`chunk_search`) over retrieval chunks, for hybrid retrieval.

    uv run python -m ingest.fts
    uv run python -m ingest.fts --chunking per-advisory-enriched   # for the enriched chunks
    uv run python -m ingest.fts --chunking fixed-size              # for the fixed-size windows
    uv run python -m ingest.fts --chunking fixed-size --model BAAI/bge-m3   # for its bge-m3 copy

Incremental: only chunks with no row, or whose content changed, are indexed. Run it after
`ingest.embed`. Takes about a minute from scratch.
"""

import argparse
import logging
import os
from pathlib import Path

import psycopg
from psycopg import sql

from api.config import CHUNK_TABLES, OPTIONS, chunk_tables
from api.embeddings import MODEL_NAME
from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("fts")
SCHEMA = Path(__file__).parent.parent / "infra" / "schema.sql"

# 'english' stems words and drops stop words; IDs and package names survive as whole tokens.
UPSERT = """
INSERT INTO {search} (chunk_id, content_md5, tsv)
SELECT c.id, md5(c.content), to_tsvector('english', c.content)
FROM {chunks} c LEFT JOIN {search} s ON s.chunk_id = c.id
WHERE s.chunk_id IS NULL OR s.content_md5 <> md5(c.content)
ON CONFLICT (chunk_id) DO UPDATE SET content_md5 = EXCLUDED.content_md5, tsv = EXCLUDED.tsv
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--chunking", choices=list(CHUNK_TABLES), default="per-advisory")
    parser.add_argument("--model", choices=OPTIONS["embedding_model"], default=MODEL_NAME)
    args = parser.parse_args()
    tables = chunk_tables(args.chunking, args.model)
    if tables is None:
        parser.error(f"no {args.model} tables for {args.chunking} (api/config.py, MODEL_TABLES)")
    chunks, search = (sql.Identifier(t) for t in tables)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    with psycopg.connect(args.dsn) as conn:
        conn.execute(SCHEMA.read_text())  # idempotent: creates chunk_search if missing
        n = conn.execute(sql.SQL(UPSERT).format(chunks=chunks, search=search)).rowcount
        total = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(search)).fetchone()[0]
    log.info("indexed %d chunks; %s has %d rows", n, tables[1], total)


if __name__ == "__main__":
    main()
