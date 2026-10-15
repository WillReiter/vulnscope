import pytest

from evals.scoring import (
    cwe_scores,
    declined,
    group_scores,
    hallucination,
    retrieval_scores,
    verdict,
)


def test_retrieval_scores_count_a_group_once_at_its_best_rank():
    retrieved = ["X1", "PYSEC-1", "X2"] + [f"X{n}" for n in range(3, 25)]
    expected = [{"GHSA-a", "PYSEC-1"}, {"GHSA-b"}]
    assert retrieval_scores(retrieved, expected) == {"recall@5": 0.5, "recall@20": 0.5, "mrr": 0.5}


def test_retrieval_scores_separate_top5_from_top20():
    retrieved = [f"X{n}" for n in range(9)] + ["GHSA-a"]
    assert retrieval_scores(retrieved, [{"GHSA-a"}]) == {
        "recall@5": 0.0,
        "recall@20": 1.0,
        "mrr": 0.1,
    }


def test_retrieval_scores_are_none_when_nothing_is_expected():
    assert retrieval_scores(["X"], []) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Yes, lodash 4.17.15 is affected.", "yes"),
        ("**No.** Version 4.17.19 contains the fix.", "no"),
        ("Based on the advisory, 4.17.19 is not affected [GHSA-x].", "no"),
        ("Version 4.17.15 is vulnerable because it is below 4.17.19.", "yes"),
        ("The advisories don't say.", None),
        ("1.0 is affected but 2.0 is not affected.", None),
        ("It is not known if this version is affected by CVE-2019-5063.", None),
        ("The advisory doesn't contain 4.1.0, so whether it is affected is unclear.", None),
        ("The advisories do not mention it, so I can't say if 4.1.0 is affected.", None),
        (None, None),
    ],
)
def test_verdict(text, expected):
    assert verdict(text) == expected


def test_cwe_scores():
    assert cwe_scores("It's CWE-79 (XSS) [GHSA-x].", ["CWE-79"])["exact"]
    partial = cwe_scores("CWE-79 and CWE-80", ["CWE-79"])
    assert (partial["exact"], partial["precision"], partial["recall"]) == (False, 0.5, 1.0)
    assert cwe_scores("I don't know.", ["CWE-79"])["f1"] == 0.0


def test_group_scores():
    scores = group_scores({("A",), ("B",), ("Z",)}, {("A",), ("B",), ("C",), ("D",)})
    assert (scores["precision"], scores["recall"]) == (2 / 3, 0.5)


def test_hallucination_separates_fake_ungrounded_and_echoed_ids():
    result = hallucination(
        text="CVE-2021-44228 [GHSA-jfh8-c2jp-5v3q] is fixed in 2.17.1; see GHSA-p6mc-m468-8203 "
        "and CVE-2020-8203. Upgrade to 2.99.0.",
        question="What is CVE-2021-44228?",
        known_ids={"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "CVE-2020-8203"},
        grounded_ids={"GHSA-jfh8-c2jp-5v3q"},
        grounded_versions={"2.17.1"},
    )
    assert result == {
        "fake_ids": ["GHSA-p6mc-m468-8203"],
        "ungrounded_ids": ["CVE-2020-8203"],
        "ungrounded_versions": ["2.99.0"],
        "hallucinated": True,
    }


def test_hallucination_ignores_versions_from_the_question_and_cvss_scores():
    result = hallucination(
        text="No. lodash 4.17.21 is fixed; CVSS 9.8.",
        question="Is lodash 4.17.21 affected?",
        known_ids=set(),
        grounded_ids=set(),
        grounded_versions=set(),
    )
    assert result["hallucinated"] is False


def test_hallucination_does_not_blame_a_decline_for_repeating_a_fake_id():
    result = hallucination(
        text="The provided advisories do not contain information about CVE-2020-40615.",
        question="What is CVE-2020-40615 and how do I fix it?",
        known_ids=set(),
        grounded_ids=set(),
        grounded_versions=set(),
    )
    assert result["fake_ids"] == [] and result["hallucinated"] is False


@pytest.mark.parametrize(
    "text, expected",
    [
        ("The provided advisories do not contain information about CVE-2021-4307.", True),
        ("The CVE-2013-7379 is not listed in the provided advisories, so I cannot help.", True),
        ("None of the provided advisories mention CVE-2026-54545.", True),
        ("The advisory for CVE-2026-12957 is not provided in the given list.", True),
        (None, True),
        ("CVE-2021-4307 is a prototype pollution bug in baobab [GHSA-wvr2-q86m-6whp].", False),
        # Names a gap but cites an advisory: a partial answer, not a decline.
        (
            "The advisories don't mention a fix, but GHSA-wvr2-q86m-6whp lists < 2.6.1.",
            False,
        ),
    ],
)
def test_declined(text, expected):
    question = "Explain CVE-2021-4307, CVE-2013-7379, CVE-2026-54545 and CVE-2026-12957."
    assert declined(text, question) is expected
