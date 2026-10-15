"""Idempotent upsert of parsed advisories, keyed on advisory ID and `modified`."""

from collections.abc import Iterable

from psycopg import Connection
from psycopg.types.json import Jsonb

from ingest.parse import Advisory

UPSERT_ADVISORY = """
INSERT INTO advisories (id, aliases, summary, details, severity, cvss_vector, cvss_score,
                        published, modified, withdrawn, source, raw)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (id) DO UPDATE SET
    aliases = EXCLUDED.aliases, summary = EXCLUDED.summary, details = EXCLUDED.details,
    severity = EXCLUDED.severity, cvss_vector = EXCLUDED.cvss_vector,
    cvss_score = EXCLUDED.cvss_score, published = EXCLUDED.published,
    modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn, source = EXCLUDED.source,
    raw = EXCLUDED.raw, ingested_at = now()
WHERE advisories.modified < EXCLUDED.modified
"""


def upsert(conn: Connection, batch: Iterable[Advisory]) -> tuple[list[Advisory], list[Advisory]]:
    """Write advisories that are new or newer than the stored copy, in one transaction.

    Returns (inserted, updated). Anything else was already up to date and is left untouched.
    """
    latest: dict[str, Advisory] = {}
    for adv in batch:
        if adv.id not in latest or adv.modified > latest[adv.id].modified:
            latest[adv.id] = adv

    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT id, modified FROM advisories WHERE id = ANY(%s)", [list(latest)])
        stored = dict(cur.fetchall())
        inserted = [a for a in latest.values() if a.id not in stored]
        updated = [a for a in latest.values() if a.id in stored and a.modified > stored[a.id]]
        changed = inserted + updated
        if not changed:
            return [], []

        # Child rows are replaced wholesale; deleting them first keeps reruns from duplicating.
        if updated:
            ids = [a.id for a in updated]
            for table in ("affected", "affected_versions", "advisory_references", "cwe_map"):
                cur.execute(f"DELETE FROM {table} WHERE advisory_id = ANY(%s)", [ids])

        cur.executemany(
            UPSERT_ADVISORY,
            [
                (
                    a.id,
                    a.aliases,
                    a.summary,
                    a.details,
                    a.severity,
                    a.cvss_vector,
                    a.cvss_score,
                    a.published,
                    a.modified,
                    a.withdrawn,
                    a.source,
                    Jsonb(a.raw),
                )
                for a in changed
            ],
        )
        cur.executemany(
            "INSERT INTO affected (advisory_id, ecosystem, package, range_type, introduced,"
            " fixed, last_affected, last_known_affected_range)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            [(a.id, *row) for a in changed for row in a.affected],
        )
        cur.executemany(
            "INSERT INTO affected_versions (advisory_id, ecosystem, package, version)"
            " VALUES (%s, %s, %s, %s)",
            [(a.id, *row) for a in changed for row in a.affected_versions],
        )
        cur.executemany(
            "INSERT INTO advisory_references (advisory_id, type, url) VALUES (%s, %s, %s)",
            [(a.id, *row) for a in changed for row in a.references],
        )
        cur.executemany(
            "INSERT INTO cwe_map (advisory_id, cwe_id) VALUES (%s, %s)",
            [(a.id, cwe) for a in changed for cwe in a.cwes],
        )
    return inserted, updated
