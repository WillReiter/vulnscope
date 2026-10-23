"""Build retrieval chunks for each advisory and embed them into `chunks`.

    uv run python -m ingest.embed
    uv run python -m ingest.embed --chunking per-advisory-enriched   # into `chunks_enriched`
    uv run python -m ingest.embed --chunking fixed-size              # into `chunks_fixed`
    OLLAMA_URL=... uv run python -m ingest.embed --chunking fixed-size --model BAAI/bge-m3

The enriched option adds a header of CWEs, severity and affected ranges to each chunk (Phase 3,
experiment 2a). The fixed-size option keeps that header and splits long details into overlapping
windows, one chunk each, every one repeating the header and summary (experiment 2b). Each option
has its own table (api/config.py, CHUNK_TABLES), and so does each other embedding model
(MODEL_TABLES; experiment 4, bge-m3 served by Ollama).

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

from api.config import CHUNK_TABLES, OPTIONS, chunk_tables
from api.embeddings import MODEL_NAME, embed_documents
from ingest.__main__ import DEFAULT_DSN

log = logging.getLogger("embed")

# ~13 chunks/s on an M1 Pro CPU (512-token inputs), so a full build takes about an hour.
BATCH_SIZE = 256
SCHEMA = Path(__file__).parent.parent / "infra" / "schema.sql"
MAX_RANGE_LINES = 20  # 80 advisories have more (up to 406); the rest are summarized as a count
# Fixed-size windows over `details` (experiment 2b). 1,500 characters is about 400 tokens, which
# leaves room for the header within the embedding model's 512.
WINDOW_CHARS = 1500
WINDOW_OVERLAP = 200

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
VALUES (%s, %s, %s, %s, %s, %s)
ON CONFLICT (advisory_id, chunk_index) DO UPDATE SET
    content = EXCLUDED.content, embedding_model = EXCLUDED.embedding_model,
    embedding = EXCLUDED.embedding, advisory_modified = EXCLUDED.advisory_modified
"""
# Windows left over from an earlier, longer version of an advisory.
TRIM = "DELETE FROM {chunks} WHERE advisory_id = %s AND chunk_index >= %s"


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


def chunk_text(
    advisory_id, aliases, summary, details, packages, header=(), details_label="Details"
) -> str:
    lines = [f"Advisory: {advisory_id}"]
    if aliases:
        lines.append(f"Aliases: {', '.join(aliases)}")
    if packages:
        lines.append(f"Packages: {', '.join(packages)}")
    lines.extend(header)
    if summary:
        lines.append(f"Summary: {summary}")
    if details:
        lines.append(f"{details_label}: {details}")
    return "\n".join(lines)


def windows(text: str, size: int = WINDOW_CHARS, overlap: int = WINDOW_OVERLAP) -> list[str]:
    """Split text into windows of at most `size` characters, each starting `overlap` characters
    before the previous one ended. Cuts fall on a paragraph, line, sentence or word break in the
    window's second half where there is one, and windows start on a word."""
    text = text.strip()
    out = []
    start = 0
    while len(text) - start > size:
        end = start + size
        for sep in ("\n\n", "\n", ". ", " "):
            cut = text.rfind(sep, start + size // 2, end)
            if cut != -1:
                end = cut + len(sep)
                break
        out.append(text[start:end].strip())
        nxt = max(end - overlap, start + 1)
        space = text.find(" ", nxt, end)
        start = space + 1 if space != -1 else nxt
    out.append(text[start:].strip())
    return out


def chunk_texts(advisory_id, aliases, summary, details, packages, header=(), window=False):
    """The advisory's chunks: one, or with `window`, one per window of its details."""
    parts = windows(details) if window and details else [details]
    if len(parts) == 1:
        return [chunk_text(advisory_id, aliases, summary, parts[0], packages, header)]
    return [
        chunk_text(
            advisory_id,
            aliases,
            summary,
            part,
            packages,
            header,
            f"Details (part {i} of {len(parts)})",
        )
        for i, part in enumerate(parts, 1)
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    parser.add_argument("--chunking", choices=list(CHUNK_TABLES), default="per-advisory")
    parser.add_argument("--model", choices=OPTIONS["embedding_model"], default=MODEL_NAME)
    args = parser.parse_args()
    tables = chunk_tables(args.chunking, args.model)
    if tables is None:
        parser.error(f"no {args.model} tables for {args.chunking} (api/config.py, MODEL_TABLES)")
    table = sql.Identifier(tables[0])
    enriched = args.chunking in ("per-advisory-enriched", "fixed-size")
    window = args.chunking == "fixed-size"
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
        rows = conn.execute(sql.SQL(STALE).format(chunks=table), [args.model]).fetchall()
        conn.commit()
        log.info("%d advisories to embed (%d withdrawn chunks removed)", len(rows), removed)

        start = time.monotonic()
        for i in range(0, len(rows), BATCH_SIZE):
            batch = rows[i : i + BATCH_SIZE]
            per_advisory = [
                chunk_texts(
                    r[0],
                    r[1],
                    r[2],
                    r[3],
                    r[5],
                    enriched_header(*r[6:]) if enriched else (),
                    window,
                )
                for r in batch
            ]
            keyed = [
                (r, i, text)
                for r, texts in zip(batch, per_advisory, strict=True)
                for i, text in enumerate(texts)
            ]
            vectors = embed_documents([text for _, _, text in keyed], name=args.model)
            with conn.cursor() as cur:
                cur.executemany(
                    sql.SQL(UPSERT).format(chunks=table),
                    [
                        (r[0], i, text, args.model, vec, r[4])
                        for (r, i, text), vec in zip(keyed, vectors, strict=True)
                    ],
                )
                cur.executemany(
                    sql.SQL(TRIM).format(chunks=table),
                    [(r[0], len(texts)) for r, texts in zip(batch, per_advisory, strict=True)],
                )
            conn.commit()
            done = i + len(batch)
            if done % (BATCH_SIZE * 20) == 0 or done == len(rows):
                rate = done / (time.monotonic() - start)
                log.info("  %d/%d advisories embedded (%.0f/s)", done, len(rows), rate)

        total = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(table)).fetchone()[0]
        log.info("%s table: %d rows", tables[0], total)


if __name__ == "__main__":
    main()
