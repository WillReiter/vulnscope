from ingest.embed import (
    MAX_RANGE_LINES,
    chunk_text,
    chunk_texts,
    enriched_header,
    range_text,
    windows,
)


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


def test_short_details_stay_one_window():
    assert windows("Short text.") == ["Short text."]


def test_windows_overlap_and_cover_the_text():
    words = [f"w{i:04d}" for i in range(1000)]  # 6,000 characters
    parts = windows(" ".join(words), size=1500, overlap=200)
    assert len(parts) == 5
    assert all(len(p) <= 1500 for p in parts)
    covered = [w for p in parts for w in p.split()]
    assert set(covered) == set(words)  # nothing lost
    for a, b in zip(parts, parts[1:], strict=False):
        assert a.split()[-1] in b.split()[:40]  # the next window starts inside this one's tail
        assert not b[0].isspace() and b.split()[0] in words  # and on a whole word


def test_windows_prefer_paragraph_breaks():
    text = "a" * 1000 + "\n\n" + "b " * 600
    assert windows(text, size=1500, overlap=200)[0] == "a" * 1000


def test_each_window_repeats_the_header_and_is_numbered():
    header = ["CWEs: CWE-79"]
    texts = chunk_texts("GHSA-1", ["CVE-1"], "XSS", "word " * 700, ["npm/a"], header, True)
    assert len(texts) == 3
    for i, text in enumerate(texts, 1):
        assert text.startswith("Advisory: GHSA-1\nAliases: CVE-1\nPackages: npm/a\nCWEs: CWE-79")
        assert "\nSummary: XSS\n" in text
        assert f"\nDetails (part {i} of 3): word" in text


def test_unwindowed_chunk_texts_match_chunk_text():
    args = ("GHSA-1", [], "S", "word " * 700, ["npm/a"], ["CWEs: CWE-79"])
    assert chunk_texts(*args) == [chunk_text(*args)]
    assert chunk_texts(*args[:3], None, *args[4:], window=True) == [
        chunk_text(*args[:3], None, *args[4:])
    ]
