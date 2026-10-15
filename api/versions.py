"""Version ordering and range checks for the ecosystems VulnScope answers version questions about.

npm uses semver precedence; PyPI uses PEP 440. Other ecosystems raise ValueError rather than guess.
"""

import re
from collections.abc import Iterable

from packaging.version import Version

SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)


def semver_key(version: str) -> tuple:
    m = SEMVER.match(version)
    if not m:
        raise ValueError(f"not a semver version: {version!r}")
    core = tuple(int(g) for g in m.group(1, 2, 3))
    if m.group(4) is None:
        return (core, (1,))  # a release sorts after all of its prereleases
    # Numeric identifiers sort numerically, before alphanumeric ones; a shorter prefix sorts first.
    pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m.group(4).split("."))
    return (core, (0, pre))


SUPPORTED = {"npm": semver_key, "PyPI": Version}


def version_key(ecosystem: str, version: str):
    try:
        key = SUPPORTED[ecosystem]
    except KeyError:
        raise ValueError(f"unsupported ecosystem: {ecosystem}") from None
    return key(version)  # packaging's InvalidVersion is a ValueError too


def in_interval(
    ecosystem: str,
    version: str,
    introduced: str,
    fixed: str | None,
    last_affected: str | None,
) -> bool:
    """One OSV interval: introduced (inclusive, '0' = no lower bound) up to fixed (exclusive) or
    last_affected (inclusive). With neither upper bound, every version from introduced on."""
    v = version_key(ecosystem, version)
    if introduced != "0" and v < version_key(ecosystem, introduced):
        return False
    if fixed is not None:
        return v < version_key(ecosystem, fixed)
    if last_affected is not None:
        return v <= version_key(ecosystem, last_affected)
    return True


def is_affected(
    ecosystem: str,
    version: str,
    intervals: Iterable[tuple[str, str | None, str | None]],
    explicit: Iterable[str] = (),
) -> bool:
    """Whether `version` falls in any (introduced, fixed, last_affected) interval or is listed."""
    v = version_key(ecosystem, version)
    if any(v == version_key(ecosystem, e) for e in explicit):
        return True
    return any(in_interval(ecosystem, version, *i) for i in intervals)
