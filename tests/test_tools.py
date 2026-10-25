from datetime import date

import pytest

from agent import tools
from agent.tools import Dependency
from ingest.threat import epss_rows, kev_rows


def test_requirements_keep_pins_and_skip_the_rest():
    text = """\
# a comment
Django==3.2.0
PyYAML == 5.3  # trailing comment
jinja2[i18n]==2.10 --hash=sha256:abc \\
    --hash=sha256:def
pkg===1.0 ; python_version < "3.13"
requests>=2.0
flask==2.*
-r other.txt
-e .
git+https://github.com/x/y.git#egg=y
Django==3.2.0
"""
    m = tools.parse_requirements(text)
    assert [(d.package, d.version) for d in m.dependencies] == [
        ("Django", "3.2.0"),
        ("PyYAML", "5.3"),
        ("jinja2", "2.10"),
        ("pkg", "1.0"),
    ]
    assert all(d.ecosystem == "PyPI" and d.direct is None for d in m.dependencies)
    assert m.skipped == [
        "requests>=2.0",
        "flask==2.*",
        "-r other.txt",
        "-e .",
        "git+https://github.com/x/y.git#egg=y",
    ]


def test_lockfile_v3():
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4"}, "devDependencies": {"minimist": "1.2.0"}},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/minimist": {"version": "1.2.0", "dev": True},
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/a/node_modules/minimist": {"version": "0.0.8"},
            "node_modules/b/node_modules/minimist": {"version": "0.0.8", "dev": True},
            "node_modules/alias": {"name": "real", "version": "2.0.0"},
            "node_modules/@scope/pkg": {"version": "3.0.0-beta.1"},
            "node_modules/ws": {"resolved": "packages/ws", "link": True},
            "packages/ws": {"version": "0.1.0"},
            "node_modules/g": {"version": "git+https://example.com/g.git"},
        },
    }
    m = tools.parse_lockfile(lock)
    assert set(m.dependencies) == {
        Dependency("npm", "lodash", "4.17.20", True, False),
        Dependency("npm", "minimist", "1.2.0", True, True),
        Dependency("npm", "a", "1.0.0", False, False),
        Dependency("npm", "minimist", "0.0.8", False, False),  # dev only if every copy is
        Dependency("npm", "real", "2.0.0", False, False),
        Dependency("npm", "@scope/pkg", "3.0.0-beta.1", False, False),
    }
    assert m.skipped == ["g@git+https://example.com/g.git"]


def test_lockfile_v1():
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "lodash": {"version": "4.17.20"},
            "mocha": {
                "version": "8.0.0",
                "dev": True,
                "dependencies": {"minimist": {"version": "0.0.8", "dev": True}},
            },
            "strip": {"version": "npm:strip-ansi@6.0.0"},
        },
    }
    m = tools.parse_lockfile(lock)
    assert set(m.dependencies) == {
        Dependency("npm", "lodash", "4.17.20", None, False),
        Dependency("npm", "mocha", "8.0.0", None, True),
        Dependency("npm", "minimist", "0.0.8", None, True),
        Dependency("npm", "strip-ansi", "6.0.0", None, False),
    }


def test_parse_manifest_by_name(tmp_path):
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.0.0\n")
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {"node_modules/x": {"version": "1.0.0"}}}'
    )
    (tmp_path / "Pipfile").write_text("")
    assert (
        tools.parse_manifest(tmp_path / "requirements-dev.txt").dependencies[0].package == "pytest"
    )
    assert tools.parse_manifest(tmp_path / "package-lock.json").dependencies[0].package == "x"
    with pytest.raises(ValueError):
        tools.parse_manifest(tmp_path / "Pipfile")


@pytest.mark.parametrize(
    ("ecosystem", "name", "normalized"),
    [
        ("PyPI", "Foo_Bar.baz", "foo-bar-baz"),
        ("PyPI", "zope--interface", "zope-interface"),
        ("npm", "Foo_Bar.baz", "foo_bar.baz"),
    ],
)
def test_normalize(ecosystem, name, normalized):
    assert tools.normalize(ecosystem, name) == normalized


def test_affecting_keeps_only_containing_ranges():
    dep = Dependency("npm", "x", "1.5.0")
    hits = tools.affecting(
        dep,
        {
            "A": ([("0", "1.2.0", None), ("1.4.0", "1.6.0", None)], []),
            "B": ([("2.0.0", "2.1.0", None)], []),
            "C": ([], ["1.5.0", "1.7.0"]),
            "D": ([("1.0.0", None, None)], []),
        },
    )
    assert hits == {
        "A": ([("1.4.0", "1.6.0", None)], [], "1.6.0"),
        "C": ([], ["1.5.0"], None),
        "D": ([("1.0.0", None, None)], [], None),
    }


@pytest.mark.parametrize(
    ("hits", "fix"),
    [
        ([([1], [], "4.17.23"), ([1], [], "4.18.0")], "4.18.0"),  # every advisory satisfied
        ([([1], [], "1.2.3"), ([], ["1.0.0"], None)], "1.2.3"),  # a version list doesn't vote
        ([([1], [], "1.2.3"), ([1], [], None)], None),  # an open-ended range: no fix
        ([([], ["1.0.0"], None)], None),
    ],
)
def test_group_fix(hits, fix):
    assert tools.group_fix("npm", hits) == fix


class FakeConn:
    """Rows for each of osv_query's queries, picked by the table the SQL reads."""

    def __init__(self, intervals, explicit, advisories):
        self.rows = {"FROM affected\n": intervals, "FROM affected_versions": explicit}
        self.advisories = advisories

    def execute(self, sql, params):
        if "FROM advisories WHERE id" in sql:
            return [a for a in self.advisories if a[0] in params[0]]
        return next(rows for key, rows in self.rows.items() if key in sql)


def test_osv_query_groups_aliases_and_matches_pypi_names():
    conn = FakeConn(
        intervals=[
            ("PyPI", "py-yaml", "GHSA-1", "0", "5.4", None),
            ("PyPI", "py-yaml", "PYSEC-1", "0", "5.4", None),
            ("PyPI", "py-yaml", "GHSA-2", "5.1", "5.3.1", None),
            ("PyPI", "py-yaml", "GHSA-3", "0", "5.0", None),  # below the pinned version
        ],
        explicit=[],
        advisories=[
            ("GHSA-1", ["CVE-2020-14343", "PYSEC-1"], "Arbitrary code execution", "critical", 9.8),
            ("PYSEC-1", ["CVE-2020-14343", "GHSA-1"], None, None, None),
            ("GHSA-2", ["CVE-2020-1747"], "Another one", "high", 7.5),
        ],
    )
    findings = tools.osv_query(conn, [Dependency("PyPI", "Py_YAML", "5.3")])
    assert [(f.advisory_ids, f.cves, f.severity, f.fixed_in) for f in findings] == [
        (["GHSA-1", "PYSEC-1"], ["CVE-2020-14343"], "critical", "5.4"),
        (["GHSA-2"], ["CVE-2020-1747"], "high", "5.3.1"),
    ]
    assert findings[0].affected == "< 5.4"
    assert findings[1].affected == ">= 5.1, < 5.3.1"


def test_osv_query_skips_unparseable_versions_and_ecosystems():
    conn = FakeConn(
        [("npm", "x", "GHSA-1", "0", "2.0.0", None)], [], [("GHSA-1", [], "", None, None)]
    )
    deps = [Dependency("npm", "x", "not-a-version"), Dependency("Go", "x", "1.0.0")]
    assert tools.osv_query(conn, deps) == []


@pytest.mark.parametrize(
    ("args", "inside"),
    [
        (("npm", "1.2.3", "0", "1.2.4"), True),
        (("npm", "1.2.4", "0", "1.2.4"), False),
        (("npm", "1.2.4", "1.0.0", None, "1.2.4"), True),
        (("PyPI", "2.0rc1", "1.0", "2.0"), True),
        (("PyPI", "0.9", "1.0"), False),
    ],
)
def test_version_in_range(args, inside):
    assert tools.version_in_range(*args) is inside


def test_version_in_range_rejects_other_ecosystems():
    with pytest.raises(ValueError):
        tools.version_in_range("Go", "1.0.0", "0", "2.0.0")


def test_kev_rows():
    feed = {
        "catalogVersion": "2026.10.23",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
            }
        ],
    }
    assert kev_rows(feed) == [
        (
            "CVE-2021-44228",
            "Apache",
            "Log4j2",
            "Apache Log4j2 Remote Code Execution Vulnerability",
            date(2021, 12, 10),
            date(2021, 12, 24),
            True,
            "2026.10.23",
        )
    ]


def test_epss_rows():
    text = (
        "#model_version:v2026.06.15,score_date:2026-10-25T12:03:13Z\n"
        "cve,epss,percentile\nCVE-1999-0001,0.04753,0.91816\n"
    )
    assert epss_rows(text) == [("CVE-1999-0001", 0.04753, 0.91816, date(2026, 10, 25))]
    with pytest.raises(ValueError):
        epss_rows("cve,epss,percentile\n")
