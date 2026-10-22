import pytest

from api import checks, rag
from evals import judge


@pytest.mark.parametrize(
    ("question", "found"),
    [
        (
            "Is PyPI package requests 2.31.0 affected by CVE-2019-51452?",
            ("PyPI", "requests", "2.31.0"),
        ),
        (
            "Is npm package @plone/volto 16.34.1 affected by CVE-2025-61668?",
            ("npm", "@plone/volto", "16.34.1"),
        ),
        (
            "Is PyPI package tensorflow-gpu 2.6.0rc2 affected by CVE-2022-23581?",
            ("PyPI", "tensorflow-gpu", "2.6.0rc2"),
        ),
        (
            "Is the npm package `lodash` v4.17.20 affected by CVE-2021-23337?",
            ("npm", "lodash", "4.17.20"),
        ),
        ("Which npm packages are affected by CVE-2020-26668?", None),
    ],
)
def test_affected_question(question, found):
    m = checks.AFFECTED_QUESTION.search(question)
    assert (m.groups() if m else None) == found


@pytest.mark.parametrize(
    ("question", "found"),
    [
        (
            "Which advisories affect npm package @hapi/hoek below version 9.0.3?",
            ("npm", "@hapi/hoek", "9.0.3"),
        ),
        (
            "Which advisories affect PyPI package capstone below version 3.0.5rc2?",
            ("PyPI", "capstone", "3.0.5rc2"),
        ),
        ("What affects PyPI package piccolo below 1.1.1.", ("PyPI", "piccolo", "1.1.1")),
        ("Is PyPI package requests 2.31.0 affected by CVE-2019-51452?", None),
    ],
)
def test_below_question(question, found):
    m = checks.BELOW_QUESTION.search(question)
    assert (m.groups() if m else None) == found


def test_range_text():
    assert checks.range_text("0", "1.2", None) == "< 1.2"
    assert checks.range_text("1.0", None, "1.4") == ">= 1.0, <= 1.4"
    assert checks.range_text("2.0", None, None) == ">= 2.0, (no fix)"


def test_groups_join_duplicates_through_shared_aliases():
    rows = [
        ("GHSA-a", ["CVE-1"]),
        ("PYSEC-1", ["CVE-1", "GHSA-a"]),
        ("GHSA-b", ["CVE-2"]),
    ]
    assert checks.groups_of(rows) == [["GHSA-a", "PYSEC-1"], ["GHSA-b"]]


def test_unsupported_ecosystems_get_no_check():
    # Maven isn't ordered by api/versions.py, so the parser match is ignored before any query.
    assert checks.version_facts(None, "Is Maven package x 1.0.0 affected by CVE-2021-1234?") is None
    assert checks.version_facts(None, "Which advisories affect Go package x below 1.0.0?") is None


def test_the_check_goes_between_advisories_and_question():
    facts = checks.Facts("npm package a 1.0.0 IS affected by CVE-1.")
    prompt = rag.build_prompt("Is it?", [rag.Source("GHSA-1", 1.0, "body")], facts)
    assert prompt.index("</advisories>") < prompt.index("<version_check>")
    assert prompt.index("</version_check>") < prompt.index("Question: Is it?")
    assert rag.build_prompt("Is it?", [rag.Source("GHSA-1", 1.0, "body")]).count("version") == 0


def test_the_judge_prompt_is_unchanged_without_a_check():
    args = ("q", "answer", {"x": 1}, "ref", [("GHSA-1", "body")], "ans")
    assert judge.build_prompt(*args) == judge.build_prompt(*args, None)
    assert "<version_check>" in judge.build_prompt(*args, "<version_check>x</version_check>")
