"""Scorers for eval runs. Pure functions over answer text and IDs, so they're unit-testable; the
harness (evals/run.py) does the database lookups and passes the results in.
"""

import re
from collections.abc import Iterable

from api.rag import ID_PATTERN

CWE_PATTERN = re.compile(r"\bCWE-\d+\b")
# Three-part versions only (4.17.19, 2.0.0-rc.1, 1.11.0.Final). Two-part numbers are skipped:
# they're indistinguishable from CVSS scores ("9.8") in free text.
VERSION_PATTERN = re.compile(r"(?<![\w.])v?(\d+\.\d+\.\d+(?:[-.+][0-9A-Za-z]+)*)")

NO_PHRASES = re.compile(
    r"\b(?:is|are|was) not (?:affected|vulnerable)\b|\bnot affected\b|\bunaffected\b"
    r"|\bnot vulnerable\b|\bisn't (?:affected|vulnerable)\b"
)
YES_PHRASES = re.compile(r"\b(?:is|are|was|remains) (?:affected|vulnerable)\b")
# Hedges that make any "is affected" in the same answer conditional, not a verdict.
UNKNOWN_PHRASES = re.compile(
    r"\bnot (?:known|possible to (?:determine|say))\b|\b(?:cannot|can't|unable to) "
    r"(?:determine|say|confirm)\b|\b(?:(?:do|does) not|don't|doesn't) (?:mention|contain)\b"
    r"|\bno information\b"
)
# "The advisories don't contain this" and its variants: the ways the model says it can't answer.
DECLINE_PHRASES = re.compile(
    r"\b(?:(?:do|does) not|don't|doesn't) (?:contain|mention|include|cover|provide)\b"
    r"|\bnot (?:listed|included|mentioned|provided|found|covered)\b|\bnone of the\b"
    r"|\bno information\b|\b(?:cannot|can't|unable to) (?:provide|explain|determine|answer)\b"
    r"|\bnot possible to (?:determine|say)\b"
)


def retrieval_scores(retrieved: list[str], expected: list[set[str]]) -> dict | None:
    """recall@5, recall@20 and MRR over expected advisory groups. A group counts as found when
    any of its IDs is retrieved (duplicate GHSA/PYSEC records are one group). None when the
    item expects no sources (unanswerable questions)."""
    if not expected:
        return None
    ranks = []
    for group in expected:
        rank = next((n for n, adv in enumerate(retrieved, 1) if adv in group), None)
        ranks.append(rank)
    found = [r for r in ranks if r is not None]
    return {
        "recall@5": sum(r <= 5 for r in found) / len(expected),
        "recall@20": sum(r <= 20 for r in found) / len(expected),
        "mrr": 1 / min(found) if found else 0.0,
    }


def verdict(text: str | None) -> str | None:
    """Read a yes/no answer: a leading "Yes"/"No", else an unambiguous "is (not) affected"."""
    if not text:
        return None
    t = re.sub(r"[*_`#>]", "", text).strip().lower()
    lead = re.match(r"^\W*(yes|no)\b", t)
    if lead:
        return lead.group(1)
    if UNKNOWN_PHRASES.search(t):
        return None
    says_no, says_yes = bool(NO_PHRASES.search(t)), bool(YES_PHRASES.search(t))
    if says_no != says_yes:
        return "no" if says_no else "yes"
    return None


def set_scores(found: set[str], expected: set[str]) -> dict:
    hit = len(found & expected)
    precision = hit / len(found) if found else 0.0
    recall = hit / len(expected) if expected else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"exact": found == expected, "precision": precision, "recall": recall, "f1": f1}


def cwe_scores(text: str | None, expected: Iterable[str]) -> dict:
    return set_scores(set(CWE_PATTERN.findall(text or "")), set(expected))


def group_scores(cited_groups: set[tuple], expected_groups: set[tuple]) -> dict:
    """package-below: which advisory groups the answer cited vs the expected groups. The caller
    maps each cited ID (or alias) to its group; IDs that map to no group count as wrong too."""
    return set_scores(cited_groups, expected_groups)


def hallucination(
    text: str | None,
    question: str,
    known_ids: set[str],
    grounded_ids: set[str],
    grounded_versions: set[str],
) -> dict:
    """IDs and versions in the answer that don't check out.

    fake_ids: not an advisory ID or alias anywhere in the database, and not in the question
      (repeating a made-up ID from the question while declining isn't inventing it).
    ungrounded_ids: real, but not one of the advisories the model was given, and not in the
      question (so it came from the model's memory).
    ungrounded_versions: three-part versions not found in the given advisories or the question.
    """
    text = text or ""
    ids = set(ID_PATTERN.findall(text))
    asked = set(ID_PATTERN.findall(question))
    versions = set(VERSION_PATTERN.findall(text)) - set(VERSION_PATTERN.findall(question))
    fake = ids - known_ids - asked
    ungrounded = (ids & known_ids) - grounded_ids - asked
    loose_versions = versions - grounded_versions
    return {
        "fake_ids": sorted(fake),
        "ungrounded_ids": sorted(ungrounded),
        "ungrounded_versions": sorted(loose_versions),
        "hallucinated": bool(fake or loose_versions),
    }


def declined(text: str | None, question: str) -> bool:
    """The whole answer is a decline: it uses decline wording and names no advisory ID beyond the
    ones in the question. Mentioning a gap while citing an advisory is a partial answer, not a
    decline. No answer at all (a refusal) counts as a decline."""
    if not text:
        return True
    if not DECLINE_PHRASES.search(text.lower()):
        return False
    return not set(ID_PATTERN.findall(text)) - set(ID_PATTERN.findall(question))
