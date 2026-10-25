"""The triage agent's deterministic tools (Phase 4, step 1). Each is plain code over the
database or a file, unit-tested on its own; the agent only chooses which to call.

    parse_manifest   package-lock.json or requirements.txt -> pinned (ecosystem, package, version)
    osv_query        the advisories affecting each pinned package, grouped by vulnerability
    kev_lookup       which CVEs are in CISA's Known Exploited Vulnerabilities catalog
    epss_lookup      each CVE's EPSS score: the chance of exploitation in the next 30 days
    version_in_range whether one version falls in one affected range (Phase 3's check)

The lookups take lists, so one call covers a whole manifest: a lockfile has hundreds of
packages and a run is capped at a few dozen tool calls.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import psycopg

from api.checks import describe, groups_of
from api.versions import SUPPORTED, in_interval, is_affected, version_key

# PEP 503: PyPI names compare case-insensitively, with runs of -, _ and . equal. npm names are
# lowercase already but `.` and `-` differ, so npm is only lowercased.
PYPI_SEPARATORS = re.compile(r"[-_.]+")
NORMALIZED = (
    "CASE ecosystem WHEN 'PyPI' THEN regexp_replace(lower(package), '[-_.]+', '-', 'g')"
    " ELSE lower(package) END"
)


def normalize(ecosystem: str, package: str) -> str:
    name = package.lower()
    return PYPI_SEPARATORS.sub("-", name) if ecosystem == "PyPI" else name


# ---- parse_manifest -------------------------------------------------------------------------


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    package: str
    version: str
    direct: bool | None = None  # declared by the project itself; None when the file can't say
    dev: bool = False  # only needed for development (npm's devDependencies)


@dataclass
class Manifest:
    dependencies: list[Dependency]
    skipped: list[str] = field(default_factory=list)  # entries with no single pinned version


# One requirement: name, optional [extras], then the specifier, up to a marker or option.
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*?)\s*(?:;.*)?$")
PIN = re.compile(r"^===?\s*([^\s,;*]+)$")  # == or ===, one version, no wildcard


def parse_requirements(text: str) -> Manifest:
    """Pinned lines (`name==1.2.3`) become dependencies. Ranges, wildcards, URLs, editable
    installs and includes can't be checked against one version, so they are listed as skipped.
    A requirements file doesn't say which packages are direct, so `direct` is None."""
    deps, skipped = [], []
    for raw in text.replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*", "", raw).strip()
        if not line:
            continue
        if line.startswith(("-", ".", "/")) or "://" in line:  # options, includes, paths, URLs
            skipped.append(line)
            continue
        line = re.sub(r"\s--[\w-]+(?:=\S+|\s+[^\s-]\S*)?", "", line).strip()  # --hash=... after it
        m = REQUIREMENT.match(line)
        pin = PIN.match(m.group(2)) if m else None
        if not pin:
            skipped.append(line)
            continue
        deps.append(Dependency("PyPI", m.group(1), pin.group(1)))
    return Manifest(list(dict.fromkeys(deps)), skipped)


def parse_lockfile(data: dict) -> Manifest:
    """npm's package-lock.json, lockfileVersion 1 (nested `dependencies`) or 2 and 3
    (`packages`, keyed by install path). Linked workspaces and versions that aren't plain semver
    (git, file and tarball URLs) are skipped."""
    found: dict[tuple[str, str], list[bool]] = {}  # (package, version) -> [direct, dev]
    skipped = []

    def add(name: str, version: str | None, direct: bool, dev: bool) -> None:
        try:
            version_key("npm", version or "")
        except ValueError:
            skipped.append(f"{name}@{version}")
            return
        seen = found.setdefault((name, version), [direct, dev])
        seen[0] |= direct
        seen[1] &= dev  # dev only if every copy is

    if "packages" in data:
        root = data["packages"].get("", {})
        declared = {
            *root.get("dependencies", {}),
            *root.get("devDependencies", {}),
            *root.get("optionalDependencies", {}),
            *root.get("peerDependencies", {}),
        }
        for path, entry in data["packages"].items():
            if not path or entry.get("link") or "node_modules/" not in path:
                continue  # the project itself, or a linked workspace
            installed_as = path.rsplit("node_modules/", 1)[1]
            name = entry.get("name", installed_as)
            top = path == f"node_modules/{installed_as}"
            add(
                name,
                entry.get("version"),
                top and installed_as in declared,
                entry.get("dev", False),
            )
    else:

        def walk(tree: dict, direct: bool) -> None:
            for name, entry in tree.items():
                version = entry.get("version", "")
                if version.startswith("npm:"):  # an alias: "npm:real-name@1.2.3"
                    name, _, version = version[4:].rpartition("@")
                add(name, version, direct, entry.get("dev", False))
                walk(entry.get("dependencies", {}), False)

        # Version 1 doesn't record what the project declared; top level is the closest guess
        # but also holds hoisted transitive packages, so `direct` is None for all of them.
        walk(data.get("dependencies", {}), False)
        return Manifest(
            [Dependency("npm", n, v, None, dev) for (n, v), (_, dev) in found.items()], skipped
        )
    return Manifest(
        [Dependency("npm", n, v, direct, dev) for (n, v), (direct, dev) in found.items()],
        skipped,
    )


def parse_manifest(path: str | Path) -> Manifest:
    """A package-lock.json or a requirements file (any *.txt), by file name."""
    path = Path(path)
    text = path.read_text()
    if path.name == "package-lock.json":
        return parse_lockfile(json.loads(text))
    if path.suffix == ".txt":
        return parse_requirements(text)
    raise ValueError(f"not a manifest this tool reads: {path.name}")


# ---- osv_query ------------------------------------------------------------------------------


@dataclass
class Finding:
    ecosystem: str
    package: str
    version: str
    advisory_ids: list[str]  # one vulnerability: the advisories joined through shared aliases
    cves: list[str]
    summary: str | None
    severity: str | None  # the highest any of the advisories gives
    cvss_score: float | None
    affected: str  # the ranges that contain `version`, as the version checks print them
    fixed_in: str | None  # the lowest upgrade every advisory agrees fixes it; None if no fix


INTERVALS_SQL = f"""
SELECT ecosystem, {NORMALIZED} AS norm, advisory_id, introduced, fixed, last_affected
FROM affected
WHERE range_type <> 'GIT'
  AND ({NORMALIZED}, ecosystem) IN (SELECT * FROM unnest(%(names)s::text[], %(ecos)s::text[]))
  AND advisory_id IN (SELECT id FROM advisories WHERE withdrawn IS NULL)
ORDER BY advisory_id, id
"""
EXPLICIT_SQL = f"""
SELECT ecosystem, {NORMALIZED} AS norm, advisory_id, version
FROM affected_versions
WHERE ({NORMALIZED}, ecosystem) IN (SELECT * FROM unnest(%(names)s::text[], %(ecos)s::text[]))
  AND advisory_id IN (SELECT id FROM advisories WHERE withdrawn IS NULL)
"""
ADVISORIES_SQL = """
SELECT id, aliases, summary, severity, cvss_score FROM advisories WHERE id = ANY(%s)
"""
SEVERITY_ORDER = {"low": 1, "moderate": 2, "high": 3, "critical": 4}

# {(ecosystem, normalized package): {advisory: (intervals, explicit versions)}}
PackageData = dict[tuple[str, str], dict[str, tuple[list, list]]]


def package_data(conn: psycopg.Connection, deps: list[Dependency]) -> PackageData:
    keys = sorted({(d.ecosystem, normalize(d.ecosystem, d.package)) for d in deps})
    params = {"ecos": [e for e, _ in keys], "names": [n for _, n in keys]}
    data: PackageData = {}
    for eco, norm, adv, intro, fixed, last in conn.execute(INTERVALS_SQL, params):
        data.setdefault((eco, norm), {}).setdefault(adv, ([], []))[0].append((intro, fixed, last))
    for eco, norm, adv, version in conn.execute(EXPLICIT_SQL, params):
        data.setdefault((eco, norm), {}).setdefault(adv, ([], []))[1].append(version)
    return data


def affecting(dep: Dependency, advisories: dict[str, tuple[list, list]]) -> dict[str, tuple]:
    """The advisories whose ranges contain the dependency's version: {advisory: (those ranges,
    the explicit versions that match, the lowest of those ranges' fixes)}. The fix is None when
    no containing range has one: an open-ended range, or only an explicit version list."""
    hits = {}
    for adv, (intervals, explicit) in advisories.items():
        inside = [i for i in intervals if in_interval(dep.ecosystem, dep.version, *i)]
        listed = [v for v in explicit if is_affected(dep.ecosystem, dep.version, [], [v])]
        if inside or listed:
            hits[adv] = (inside, listed, extreme(dep.ecosystem, [i[1] for i in inside if i[1]]))
    return hits


def extreme(ecosystem: str, versions: list[str], highest: bool = False) -> str | None:
    pick = max if highest else min
    return pick(versions, key=lambda v: version_key(ecosystem, v)) if versions else None


def group_fix(ecosystem: str, hits: list[tuple]) -> str | None:
    """The version that leaves every advisory in the group behind: the highest of their fixes.
    Advisories that only list versions don't vote; one with an open-ended range means no fix."""
    ranged = [h for h in hits if h[0]]
    if not ranged or any(h[2] is None for h in ranged):
        return None
    return extreme(ecosystem, [h[2] for h in ranged], highest=True)


def osv_query(conn: psycopg.Connection, deps: list[Dependency]) -> list[Finding]:
    """Every vulnerability affecting each dependency at its pinned version, one Finding per
    (dependency, vulnerability). Dependencies in an ecosystem without version ordering, or with
    a version that doesn't parse, are left out."""
    deps = [d for d in deps if d.ecosystem in SUPPORTED]
    data = package_data(conn, deps)
    per_dep = {}
    for dep in deps:
        try:
            hits = affecting(
                dep, data.get((dep.ecosystem, normalize(dep.ecosystem, dep.package)), {})
            )
        except ValueError:  # a version (the dependency's or a range's) that doesn't parse
            continue
        if hits:
            per_dep[dep] = hits
    ids = sorted({adv for hits in per_dep.values() for adv in hits})
    meta = {row[0]: row for row in conn.execute(ADVISORIES_SQL, [ids])}
    findings = []
    for dep, hits in per_dep.items():
        for group in groups_of([(adv, meta[adv][1]) for adv in hits]):
            rows = [meta[adv] for adv in group]
            group_hits = [hits[adv] for adv in group]
            findings.append(
                Finding(
                    dep.ecosystem,
                    dep.package,
                    dep.version,
                    group,
                    sorted({a for r in rows for a in r[1] if a.startswith("CVE-")}),
                    next((r[2] for r in rows if r[2]), None),
                    max((r[3] for r in rows if r[3]), key=SEVERITY_ORDER.get, default=None),
                    max((float(r[4]) for r in rows if r[4] is not None), default=None),
                    "; ".join(
                        dict.fromkeys(describe(dep.ecosystem, h[0], h[1]) for h in group_hits)
                    ),
                    group_fix(dep.ecosystem, group_hits),
                )
            )
    return findings


# ---- kev_lookup, epss_lookup ---------------------------------------------------------------


@dataclass
class KevEntry:
    cve: str
    name: str
    date_added: str
    due_date: str | None
    ransomware: bool  # known use in ransomware campaigns


@dataclass
class EpssScore:
    cve: str
    score: float  # probability of exploitation in the next 30 days
    percentile: float  # share of all scored CVEs at or below this score
    score_date: str


def kev_lookup(conn: psycopg.Connection, cves: list[str]) -> dict[str, KevEntry]:
    """The CVEs that are in the KEV catalog; the rest are absent from the result."""
    rows = conn.execute(
        "SELECT cve_id, name, date_added, due_date, ransomware FROM kev WHERE cve_id = ANY(%s)",
        [sorted(set(cves))],
    )
    return {
        cve: KevEntry(cve, name, added.isoformat(), due.isoformat() if due else None, ransomware)
        for cve, name, added, due, ransomware in rows
    }


def epss_lookup(conn: psycopg.Connection, cves: list[str]) -> dict[str, EpssScore]:
    """EPSS scores for the CVEs that have one (newly published CVEs may not yet)."""
    rows = conn.execute(
        "SELECT cve_id, score, percentile, score_date FROM epss WHERE cve_id = ANY(%s)",
        [sorted(set(cves))],
    )
    return {
        cve: EpssScore(cve, round(score, 5), round(pct, 5), day.isoformat())
        for cve, score, pct, day in rows
    }


# ---- version_in_range -----------------------------------------------------------------------


def version_in_range(
    ecosystem: str,
    version: str,
    introduced: str = "0",
    fixed: str | None = None,
    last_affected: str | None = None,
) -> bool:
    """Whether `version` is in the range from `introduced` (inclusive; "0" for no lower bound)
    up to `fixed` (exclusive) or `last_affected` (inclusive). Raises ValueError for an
    ecosystem without version ordering (npm and PyPI have one) or a version that doesn't
    parse."""
    return in_interval(ecosystem, version, introduced, fixed, last_affected)
