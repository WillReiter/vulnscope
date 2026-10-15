"""Turn an OSV-format record (GHSA repo or OSV export) into rows for infra/schema.sql."""

from dataclasses import dataclass, field
from datetime import datetime

import cvss

SEVERITY_LABELS = {"low", "moderate", "high", "critical"}
# Prefer v3: it is on far more records than v4, so scores stay comparable across advisories.
CVSS_PREFERENCE = ("CVSS_V3", "CVSS_V4")


@dataclass
class Advisory:
    id: str
    aliases: list[str]
    summary: str | None
    details: str | None
    severity: str | None
    cvss_vector: str | None
    cvss_score: float | None
    published: datetime | None
    modified: datetime
    withdrawn: datetime | None
    source: str
    raw: dict
    affected: list[tuple] = field(default_factory=list)
    affected_versions: list[tuple] = field(default_factory=list)
    references: list[tuple] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    skipped_affected: int = 0  # affected entries with no package (e.g. GIT-only ranges)

    @property
    def ecosystems(self) -> set[str]:
        return {a[0] for a in self.affected} | {v[0] for v in self.affected_versions}


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def parse_cvss(severity: list[dict]) -> tuple[str | None, float | None]:
    by_type = {s["type"]: s["score"] for s in severity}
    for kind in CVSS_PREFERENCE:
        if kind not in by_type:
            continue
        vector = by_type[kind].strip().rstrip("/")  # some GHSA v4 vectors end in a stray '/'
        try:
            score = (cvss.CVSS3 if kind == "CVSS_V3" else cvss.CVSS4)(vector).base_score
        except Exception:
            return vector, None
        return vector, float(score)
    return None, None


def label_from_score(score: float | None) -> str | None:
    """Map a CVSS base score to GHSA's severity labels (same bands as CVSS qualitative ratings)."""
    if score is None or score == 0:
        return None
    if score < 4:
        return "low"
    if score < 7:
        return "moderate"
    if score < 9:
        return "high"
    return "critical"


def flatten_events(events: list[dict]) -> list[tuple[str, str | None, str | None]]:
    """Split an OSV event list into (introduced, fixed, last_affected) intervals.

    An `introduced` with no closing event yields an open interval (fixed and last_affected NULL).
    """
    intervals = []
    start = None
    for event in events:
        if "introduced" in event:
            if start is not None:
                intervals.append((start, None, None))
            start = event["introduced"]
        elif "fixed" in event or "last_affected" in event:
            intervals.append((start or "0", event.get("fixed"), event.get("last_affected")))
            start = None
        # `limit` events only bound GIT range walks; there is nothing to store for them.
    if start is not None:
        intervals.append((start, None, None))
    return intervals


def parse(record: dict, source: str) -> Advisory:
    db_specific = record.get("database_specific") or {}
    vector, score = parse_cvss(record.get("severity") or [])

    label = str(db_specific.get("severity", "")).lower()
    severity = label if label in SEVERITY_LABELS else label_from_score(score)

    adv = Advisory(
        id=record["id"],
        aliases=sorted(set(record.get("aliases") or [])),
        summary=record.get("summary") or None,
        details=record.get("details") or None,
        severity=severity,
        cvss_vector=vector,
        cvss_score=score,
        published=parse_time(record.get("published")),
        modified=parse_time(record["modified"]),
        withdrawn=parse_time(record.get("withdrawn")),
        source=source,
        raw=record,
        cwes=sorted(set(db_specific.get("cwe_ids") or [])),
    )

    seen_versions = set()
    for entry in record.get("affected") or []:
        pkg = entry.get("package")
        if not pkg:
            adv.skipped_affected += 1
            continue
        eco, name = pkg["ecosystem"], pkg["name"]
        hint = (entry.get("database_specific") or {}).get("last_known_affected_version_range")
        ranges = entry.get("ranges") or []
        for rng in ranges:
            for introduced, fixed, last_affected in flatten_events(rng.get("events") or []):
                # The hint only describes the open-ended interval it stands in for.
                open_ended = fixed is None and last_affected is None
                adv.affected.append(
                    (
                        eco,
                        name,
                        rng["type"],
                        introduced,
                        fixed,
                        last_affected,
                        hint if open_ended else None,
                    )
                )
        if not ranges:
            for version in entry.get("versions") or []:
                if (eco, name, version) not in seen_versions:
                    seen_versions.add((eco, name, version))
                    adv.affected_versions.append((eco, name, version))

    seen_refs = set()
    for ref in record.get("references") or []:
        key = (ref.get("type") or "WEB", ref["url"])
        if key not in seen_refs:
            seen_refs.add(key)
            adv.references.append(key)

    return adv
