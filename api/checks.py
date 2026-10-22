"""Version checks computed from the advisory data, for the model to answer from (Phase 3,
experiment 5).

Two question shapes are recognized, for npm and PyPI (the ecosystems api/versions.py orders):

    Is <ecosystem> package <name> <version> affected by <ID>?
    Which advisories affect <ecosystem> package <name> below version <version>?

For the first, the named advisory's ranges for that package give a verdict; for the second,
every advisory with an affected version below the given one is listed. Both use the same
`affected` and `affected_versions` rows, and the same rules, as the eval set's expected answers
(evals/generate.py). Anything else returns None and the model answers as before.
"""

import re
from dataclasses import dataclass, field

import psycopg

from api.versions import SUPPORTED, is_affected, version_key

ECOSYSTEMS = {e.lower(): e for e in SUPPORTED}
_PACKAGE = r"\b([\w.]+)\s+package\s+`?([@\w][\w.@/-]*?)`?"
_VERSION = r"v?(\d[\w.+-]*?)"
_END = r"(?=[\s?,;:!]|\.?$|\.\s)"
AFFECTED_QUESTION = re.compile(_PACKAGE + r"\s+" + _VERSION + _END, re.IGNORECASE)
BELOW_QUESTION = re.compile(
    _PACKAGE + r"\s+below\s+(?:version\s+)?" + _VERSION + _END, re.IGNORECASE
)
ID_PATTERN = re.compile(r"\b(GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+|CVE-\d{4}-\d{4,})\b")
MAX_LINES = 40  # list lines in one block; longer lists end with a count

LIVE = "SELECT id FROM advisories WHERE withdrawn IS NULL"
INTERVALS_SQL = f"""
SELECT advisory_id, introduced, fixed, last_affected FROM affected
WHERE ecosystem = %(eco)s AND lower(package) = lower(%(pkg)s) AND range_type <> 'GIT'
  AND advisory_id IN ({LIVE}) {{only}}
ORDER BY advisory_id, id
"""
EXPLICIT_SQL = f"""
SELECT advisory_id, version FROM affected_versions
WHERE ecosystem = %(eco)s AND lower(package) = lower(%(pkg)s) AND advisory_id IN ({LIVE}) {{only}}
ORDER BY advisory_id, version
"""
NAMED_SQL = """
SELECT id, aliases FROM advisories
WHERE withdrawn IS NULL AND (id = ANY(%(ids)s) OR aliases && %(ids)s)
"""


@dataclass
class Facts:
    text: str  # the <version_check> block for the prompt
    advisory_ids: list[str] = field(default_factory=list)  # advisories the block names
    listed: list[str] = field(default_factory=list)  # for list answers: one advisory per group


def range_text(introduced: str, fixed: str | None, last: str | None) -> str:
    lower = "" if introduced in ("0", "") else f">= {introduced}, "
    upper = f"< {fixed}" if fixed else f"<= {last}" if last else "(no fix)"
    return f"{lower}{upper}"


def groups_of(rows: list[tuple[str, list[str]]]) -> list[list[str]]:
    """Advisories that are the same vulnerability under different IDs, joined through shared
    aliases (as evals/generate.py's Groups, over just these rows)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for adv, aliases in rows:
        for a in aliases:
            parent[find(a)] = find(adv)
    members: dict[str, list[str]] = {}
    for adv, _ in rows:
        members.setdefault(find(adv), []).append(adv)
    return sorted(sorted(m) for m in members.values())


def package_data(conn: psycopg.Connection, eco: str, pkg: str, only: list[str] | None = None):
    """{advisory: (intervals, explicit versions)} for one package."""
    clause = "AND advisory_id = ANY(%(only)s)" if only is not None else ""
    params = {"eco": eco, "pkg": pkg, "only": only}
    data: dict[str, tuple[list, list]] = {}
    for adv, intro, fixed, last in conn.execute(INTERVALS_SQL.format(only=clause), params):
        data.setdefault(adv, ([], []))[0].append((intro, fixed, last))
    for adv, v in conn.execute(EXPLICIT_SQL.format(only=clause), params):
        data.setdefault(adv, ([], []))[1].append(v)
    return data


def describe(eco: str, intervals: list, explicit: list) -> str:
    parts = [range_text(*i) for i in dict.fromkeys(intervals)]
    if explicit:
        shown = ", ".join(sorted(explicit, key=lambda v: version_key(eco, v))[:10])
        more = f" and {len(explicit) - 10} more" if len(explicit) > 10 else ""
        parts.append(f"versions {shown}{more}")
    return "; ".join(parts)


def check_affected(conn, eco: str, pkg: str, version: str, ids: list[str]) -> Facts | None:
    version_key(eco, version)  # ValueError if it doesn't parse
    named = conn.execute(NAMED_SQL, {"ids": ids}).fetchall()
    asked = ", ".join(ids)
    if not named:
        return Facts(
            f"No advisory in the database has the ID {asked}, so there is nothing to check."
        )
    names = sorted({n for adv, aliases in named for n in (adv, *aliases)})
    group = conn.execute(NAMED_SQL, {"ids": names}).fetchall()
    advisories = sorted(adv for adv, _ in group)
    data = package_data(conn, eco, pkg, advisories)
    target = f"{eco} package {pkg} {version}"
    if not data:
        return Facts(
            f"None of the advisories for {asked} ({', '.join(advisories)}) list {eco} package"
            f" {pkg}, so they don't say whether {target} is affected.",
            advisories,
        )
    lines = []
    verdicts = set()
    for adv, (intervals, explicit) in sorted(data.items()):
        hit = is_affected(eco, version, intervals, explicit)
        verdicts.add(hit)
        lines.append(
            f"- {adv} ({eco}/{pkg} {describe(eco, intervals, explicit)}):"
            f" {version} is {'inside' if hit else 'outside'} these ranges"
        )
    if verdicts == {True}:
        head = f"{target} IS affected by {asked}."
    elif verdicts == {False}:
        head = f"{target} is NOT affected by {asked}."
    else:
        head = f"The advisories for {asked} disagree about {target}:"
    return Facts("\n".join([head, *lines]), sorted(data))


def check_below(conn, eco: str, pkg: str, version: str) -> Facts | None:
    k = version_key(eco, version)
    data = package_data(conn, eco, pkg)
    if not data:
        return None  # not a package the database knows: nothing to compute
    hits = []
    for adv, (intervals, explicit) in data.items():
        # An interval reaches below `version` exactly when it starts below it (as generate.py).
        reaches = any(i[0] in ("0", "") or version_key(eco, i[0]) < k for i in intervals)
        if reaches or any(version_key(eco, v) < k for v in explicit):
            hits.append(adv)
    rows = conn.execute("SELECT id, aliases FROM advisories WHERE id = ANY(%s)", [hits]).fetchall()
    groups = groups_of(rows)
    target = f"{eco} package {pkg} below version {version}"
    if not groups:
        return Facts(f"No advisory lists affected versions of {target}.", sorted(data))
    lines = []
    for members in groups[:MAX_LINES]:
        first, *rest = members
        same = f" (same vulnerability: {', '.join(rest)})" if rest else ""
        lines.append(f"- {first}{same}: {eco}/{pkg} {describe(eco, *data[first])}")
    if len(groups) > MAX_LINES:
        lines.append(f"- and {len(groups) - MAX_LINES} more")
    head = (
        f"{len(groups)} advisories list affected versions of {target}. All {len(groups)} apply,"
        " including any not among the advisories above; the answer lists every one:"
    )
    return Facts("\n".join([head, *lines]), sorted(hits), [g[0] for g in groups])


def version_facts(conn: psycopg.Connection, question: str) -> Facts | None:
    """The computed check for a recognized version question, or None."""
    try:
        if m := BELOW_QUESTION.search(question):
            eco, pkg, version = m.groups()
            if eco.lower() in ECOSYSTEMS:
                return check_below(conn, ECOSYSTEMS[eco.lower()], pkg, version)
        ids = list(dict.fromkeys(ID_PATTERN.findall(question)))
        if ids and (m := AFFECTED_QUESTION.search(question)):
            eco, pkg, version = m.groups()
            if eco.lower() in ECOSYSTEMS:
                return check_affected(conn, ECOSYSTEMS[eco.lower()], pkg, version, ids)
    except ValueError:  # a version that doesn't parse in its ecosystem: leave it to the model
        return None
    return None
