"""Build one retrieval chunk per advisory and embed it into `chunks`.

    uv run python -m ingest.embed
    uv run python -m ingest.embed --chunking per-advisory-enriched   # into `chunks_enriched`

The enriched option adds a header of CWEs, severity and affected ranges to each chunk (Phase 3,
experiment 2a); each option has its own table (api/config.py, CHUNK_TABLES).

Incremental: only advisories with no chunk, or modified since their chunk was built, are embedded.
Withdrawn advisories are left out of the index (and their chunks removed).
"""

import argparse
import logging
import os
import time
from pathlib import Path

import psycopg
from pgvector.psycopg import register_vector
from psycopg import sql

from api.config import CHUNK_TABLES
from api.embeddings import MODEL_NAME, embed_documents
from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("embed")

# ~13 chunks/s on an M1 Pro CPU (512-token inputs), so a full build takes about an hour.
BATCH_SIZE = 256
SCHEMA = Path(__file__).parent.parent / "infra" / "schema.sql"
MAX_RANGE_LINES = 20  # 80 advisories have more (up to 406); the rest are summarized as a count

STALE = """
SELECT a.id, a.aliases, a.summary, a.details, a.modified,
       (SELECT array_agg(DISTINCT p ORDER BY p) FROM (
            SELECT ecosystem || '/' || package AS p FROM affected WHERE advisory_id = a.id
            UNION
            SELECT ecosystem || '/' || package FROM affected_versions WHERE advisory_id = a.id
       ) pkgs) AS packages,
       (SELECT array_agg(cwe_id ORDER BY cwe_id) FROM cwe_map WHERE advisory_id = a.id) AS cwes,
       a.severity, a.cvss_score,
       (SELECT array_agg(ARRAY[ecosystem || '/' || package, introduced, fixed, last_affected]
                         ORDER BY ecosystem, package, id)
          FROM affected WHERE advisory_id = a.id AND range_type <> 'GIT') AS ranges
FROM advisories a
LEFT JOIN {chunks} c ON c.advisory_id = a.id AND c.chunk_index = 0
WHERE a.withdrawn IS NULL
  AND (c.id IS NULL OR c.advisory_modified < a.modified OR c.embedding_model <> %s)
ORDER BY a.id
"""

UPSERT = """
INSERT INTO {chunks} (advisory_id, chunk_index, content, embedding_model, embedding,
                    advisory_modified)
VALUES (%s, 0, %s, %s, %s, %s)
ON CONFLICT (advisory_id, chunk_index) DO UPDATE SET
    content = EXCLUDED.content, embedding_model = EXCLUDED.embedding_model,
    embedding = EXCLUDED.embedding, advisory_modified = EXCLUDED.advisory_modified
"""


def range_text(package: str, introduced: str, fixed: str | None, last: str | None) -> str:
    """One affected range in the form the judge's references use: `npm/x >= 1.0, < 1.2.3`."""
    lower = "" if introduced in ("0", "") else f">= {introduced}, "
    upper = f"< {fixed}" if fixed else f"<= {last}" if last else "(no fix)"
    return f"{package} {lower}{upper}"


def enriched_header(cwes, severity, cvss_score, ranges) -> list[str]:
    """CWEs, severity and affected ranges: the structured fields questions ask about, which the
    plain chunk leaves to free text (or leaves out, in the case of CWEs)."""
    lines = []
    if cwes:
        lines.append(f"CWEs: {', '.join(cwes)}")
    if severity:
        score = f" (CVSS {cvss_score})" if cvss_score is not None else ""
        lines.append(f"Severity: {severity}{score}")
    affected = list(dict.fromkeys(range_text(*r) for r in ranges or []))
    for line in affected[:MAX_RANGE_LINES]:
        lines.append(f"Affected: {line}")
    if len(affected) > MAX_RANGE_LINES:
        lines.append(f"Affected: {len(affected) - MAX_RANGE_LINES} more ranges not listed")
    return lines


def chunk_text(advisory_id, aliases, summary, details, packages, header=()) -> str:
    lines = [f"Advisory: {advisory_id}"]
    if aliases:
        lines.append(f"Aliases: {', '.join(aliases)}")
    if packages:
        lines.append(f"Packages: {', '.join(packages)}")
    lines.extend(header)
    if summary:
        lines.append(f"Summary: {summary}")
    if details:
        lines.append(f"Details: {details}")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--chunking", choices=list(CHUNK_TABLES), default="per-advisory")
    args = parser.parse_args()
    table = sql.Identifier(CHUNK_TABLES[args.chunking][0])
    enriched = args.chunking == "per-advisory-enriched"
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # model download chatter

    with psycopg.connect(args.dsn) as conn:
        conn.execute(SCHEMA.read_text())  # idempotent: creates the option's tables if missing
        register_vector(conn)
        removed = conn.execute(
            sql.SQL(
                "DELETE FROM {} c USING advisories a"
                " WHERE c.advisory_id = a.id AND a.withdrawn IS NOT NULL"
            ).format(table)
        ).rowcount
        rows = conn.execute(sql.SQL(STALE).format(chunks=table), [MODEL_NAME]).fetchall()
        conn.commit()
        log.info("%d advisories to embed (%d withdrawn chunks removed)", len(rows), removed)

        start = time.monotonic()
        for i in range(0, len(rows), BATCH_SIZE):
            batch = rows[i : i + BATCH_SIZE]
            texts = [
                chunk_text(
                    r[0], r[1], r[2], r[3], r[5], enriched_header(*r[6:]) if enriched else ()
                )
                for r in batch
            ]
            vectors = embed_documents(texts)
            with conn.cursor() as cur:
                cur.executemany(
                    sql.SQL(UPSERT).format(chunks=table),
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

        total = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(table)).fetchone()[0]
        log.info("%s table: %d rows", CHUNK_TABLES[args.chunking][0], total)


if __name__ == "__main__":
    main()
