from ingest.embed import MAX_RANGE_LINES, chunk_text, enriched_header, range_text


def test_range_text_matches_the_judge_reference_format():
    assert range_text("PyPI/piccolo", "0", "1.1.1", None) == "PyPI/piccolo < 1.1.1"
    assert range_text("npm/x", "2.6.0", "2.6.3", None) == "npm/x >= 2.6.0, < 2.6.3"
    assert range_text("npm/x", "1.0", None, "1.4") == "npm/x >= 1.0, <= 1.4"
    assert range_text("npm/x", "0", None, None) == "npm/x (no fix)"


def test_enriched_header_lists_cwes_severity_and_ranges():
    header = enriched_header(["CWE-22", "CWE-23"], "high", 7.5, [("PyPI/a", "0", "1.2", None)])
    assert header == ["CWEs: CWE-22, CWE-23", "Severity: high (CVSS 7.5)", "Affected: PyPI/a < 1.2"]


def test_enriched_header_skips_missing_fields_and_duplicate_ranges():
    rng = ("npm/a", "0", "2.0", None)
    assert enriched_header(None, "low", None, [rng, rng]) == [
        "Severity: low",
        "Affected: npm/a < 2.0",
    ]
    assert enriched_header(None, None, None, None) == []


def test_enriched_header_caps_long_range_lists():
    ranges = [("npm/a", "0", f"1.{i}", None) for i in range(MAX_RANGE_LINES + 5)]
    header = enriched_header(None, None, None, ranges)
    assert len(header) == MAX_RANGE_LINES + 1
    assert header[-1] == "Affected: 5 more ranges not listed"


def test_the_header_goes_between_packages_and_summary():
    text = chunk_text("GHSA-1", ["CVE-1"], "Sum", "Det", ["npm/a"], ["CWEs: CWE-79"])
    assert text.splitlines() == [
        "Advisory: GHSA-1",
        "Aliases: CVE-1",
        "Packages: npm/a",
        "CWEs: CWE-79",
        "Summary: Sum",
        "Details: Det",
    ]


def test_plain_chunks_are_unchanged():
    assert chunk_text("GHSA-1", [], "Sum", None, []) == "Advisory: GHSA-1\nSummary: Sum"
