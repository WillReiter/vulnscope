"""Build one retrieval chunk per advisory and embed it into `chunks`.

    uv run python -m ingest.embed

Incremental: only advisories with no chunk, or modified since their chunk was built, are embedded.
Withdrawn advisories are left out of the index (and their chunks removed).
"""

import argparse
import logging
import os
import time

import psycopg
from pgvector.psycopg import register_vector

from api.embeddings import MODEL_NAME, embed_documents
from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("embed")

# ~13 chunks/s on an M1 Pro CPU (512-token inputs), so a full build takes about an hour.
BATCH_SIZE = 256

STALE = """
SELECT a.id, a.aliases, a.summary, a.details, a.modified,
       (SELECT array_agg(DISTINCT p ORDER BY p) FROM (
            SELECT ecosystem || '/' || package AS p FROM affected WHERE advisory_id = a.id
            UNION
            SELECT ecosystem || '/' || package FROM affected_versions WHERE advisory_id = a.id
       ) pkgs) AS packages
FROM advisories a
LEFT JOIN chunks c ON c.advisory_id = a.id AND c.chunk_index = 0
WHERE a.withdrawn IS NULL
  AND (c.id IS NULL OR c.advisory_modified < a.modified OR c.embedding_model <> %s)
ORDER BY a.id
"""

UPSERT = """
INSERT INTO chunks (advisory_id, chunk_index, content, embedding_model, embedding,
                    advisory_modified)
VALUES (%s, 0, %s, %s, %s, %s)
ON CONFLICT (advisory_id, chunk_index) DO UPDATE SET
    content = EXCLUDED.content, embedding_model = EXCLUDED.embedding_model,
    embedding = EXCLUDED.embedding, advisory_modified = EXCLUDED.advisory_modified
"""


def chunk_text(advisory_id, aliases, summary, details, packages) -> str:
    lines = [f"Advisory: {advisory_id}"]
    if aliases:
        lines.append(f"Aliases: {', '.join(aliases)}")
    if packages:
        lines.append(f"Packages: {', '.join(packages)}")
    if summary:
        lines.append(f"Summary: {summary}")
    if details:
        lines.append(f"Details: {details}")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # model download chatter

    with psycopg.connect(args.dsn) as conn:
        register_vector(conn)
        removed = conn.execute(
            "DELETE FROM chunks c USING advisories a"
            " WHERE c.advisory_id = a.id AND a.withdrawn IS NOT NULL"
        ).rowcount
        rows = conn.execute(STALE, [MODEL_NAME]).fetchall()
        conn.commit()
        log.info("%d advisories to embed (%d withdrawn chunks removed)", len(rows), removed)

        start = time.monotonic()
        for i in range(0, len(rows), BATCH_SIZE):
            batch = rows[i : i + BATCH_SIZE]
            texts = [chunk_text(r[0], r[1], r[2], r[3], r[5]) for r in batch]
            vectors = embed_documents(texts)
            with conn.cursor() as cur:
                cur.executemany(
                    UPSERT,
                    [
                        (r[0], text, MODEL_NAME, vec, r[4])
                        for r, text, vec in zip(batch, texts, vectors, strict=True)
                    ],
                )
            conn.commit()
            done = i + len(batch)
            if done % (BATCH_SIZE * 20) == 0 or done == len(rows):
                rate = done / (time.monotonic() - start)
                log.info("  %d/%d embedded (%.0f/s)", done, len(rows), rate)

        total = conn.execute("SELECT count(*) FROM chunks").fetchone()[0]
        log.info("chunks table: %d rows", total)


if __name__ == "__main__":
    main()
