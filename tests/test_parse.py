from ingest.parse import flatten_events, label_from_score, parse

GHSA_RECORD = {
    "id": "GHSA-xxxx-yyyy-zzzz",
    "modified": "2024-05-01T12:00:00Z",
    "published": "2024-04-01T12:00:00Z",
    "aliases": ["CVE-2024-0001", "CVE-2024-0001"],
    "summary": "Prototype pollution in example",
    "details": "Long details",
    "severity": [
        # Trailing '/' as seen on a few real GHSA v4 vectors.
        {
            "type": "CVSS_V4",
            "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/",
        },
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    ],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "example"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}],
        },
        {
            "package": {"ecosystem": "npm", "name": "example-legacy"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}]}],
            "database_specific": {"last_known_affected_version_range": "<= 2.4.0"},
        },
        {"package": {"ecosystem": "npm", "name": "node-ipc"}, "versions": ["9.2.2", "9.2.2"]},
        {"ranges": [{"type": "GIT", "repo": "https://example.com/r", "events": []}]},
    ],
    "references": [
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"},
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"},
        {"type": "WEB", "url": "https://example.com"},
    ],
    "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-1321"]},
}


def test_parse_ghsa_record():
    adv = parse(GHSA_RECORD, "ghsa")
    assert adv.aliases == ["CVE-2024-0001"]
    assert adv.severity == "moderate"  # GHSA's own label wins over the CVSS-derived one
    assert adv.cvss_vector.startswith("CVSS:3.1/")
    assert adv.cvss_score == 9.8
    assert adv.modified.year == 2024 and adv.modified.tzinfo is not None
    assert adv.affected == [
        ("npm", "example", "SEMVER", "0", "1.2.3", None, None),
        ("npm", "example-legacy", "SEMVER", "2.0.0", None, None, "<= 2.4.0"),
    ]
    assert adv.affected_versions == [("npm", "node-ipc", "9.2.2")]
    assert adv.skipped_affected == 1
    assert len(adv.references) == 2
    assert adv.cwes == ["CWE-1321"]


def test_v4_vector_with_trailing_slash_is_scored():
    record = {**GHSA_RECORD, "severity": GHSA_RECORD["severity"][:1], "database_specific": {}}
    adv = parse(record, "osv")
    assert not adv.cvss_vector.endswith("/")
    assert adv.cvss_score is not None
    assert adv.severity == label_from_score(adv.cvss_score)


def test_record_without_severity_or_summary():
    adv = parse({"id": "PYSEC-2006-4", "modified": "2021-01-01T00:00:00Z", "details": "x"}, "osv")
    assert adv.severity is None and adv.cvss_score is None and adv.summary is None
    assert adv.affected == [] and adv.ecosystems == set()


def test_flatten_events_multiple_intervals():
    events = [
        {"introduced": "0"},
        {"fixed": "1.0"},
        {"introduced": "2.0"},
        {"last_affected": "2.5"},
        {"introduced": "3.0"},
    ]
    assert flatten_events(events) == [
        ("0", "1.0", None),
        ("2.0", None, "2.5"),
        ("3.0", None, None),
    ]


def test_label_from_score_bands():
    assert [label_from_score(s) for s in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == [
        None,
        "low",
        "moderate",
        "moderate",
        "high",
        "high",
        "critical",
    ]
