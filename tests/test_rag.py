import pytest

from api import rag
from api.rag import ID_PATTERN, Source, build_prompt
from ingest.embed import chunk_text


def test_id_pattern_finds_each_id_family_once_in_order():
    text = (
        "See [GHSA-jfh8-c2jp-5v3q] (CVE-2021-44228); also PYSEC-2023-74, "
        "OSV-2025-409 and GSD-2022-1000008. Not an ID: GHSA-123."
    )
    assert ID_PATTERN.findall(text) == [
        "GHSA-jfh8-c2jp-5v3q",
        "CVE-2021-44228",
        "PYSEC-2023-74",
        "OSV-2025-409",
        "GSD-2022-1000008",
    ]


def test_chunk_text_skips_missing_fields():
    text = chunk_text("PYSEC-2006-4", [], None, "Overflow in foo.", ["PyPI/foo"])
    assert text == "Advisory: PYSEC-2006-4\nPackages: PyPI/foo\nDetails: Overflow in foo."


def test_build_prompt_wraps_each_source_with_its_id():
    prompt = build_prompt("Is foo affected?", [Source("GHSA-aaaa-bbbb-cccc", 0.9, "body")])
    assert '<advisory id="GHSA-aaaa-bbbb-cccc">\nbody\n</advisory>' in prompt
    assert prompt.endswith("Question: Is foo affected?")


def test_generate_ollama_reports_missing_server(monkeypatch):
    monkeypatch.setattr(rag, "OLLAMA_URL", "http://127.0.0.1:9")  # nothing listens here
    with pytest.raises(rag.LLMUnavailableError):
        rag.generate_ollama("hi", "qwen3:8b")


@pytest.mark.parametrize(
    ("question", "found"),
    [
        ("Is PyPI package requests 2.31.0 affected by CVE-2019-51452?", [("PyPI", "requests")]),
        (
            "Which advisories affect npm package @hapi/hoek below version 9.0.3?",
            [("npm", "@hapi/hoek")],
        ),
        ("What known vulnerabilities affect the PyPI package attrs?", [("PyPI", "attrs")]),
        ("Is the npm package `lodash.merge` safe?", [("npm", "lodash.merge")]),
        ("Which npm packages are affected by CVE-2020-26668?", []),
        ("Explain CVE-2021-44228.", []),
    ],
)
def test_package_pattern(question, found):
    assert rag.PACKAGE_PATTERN.findall(question) == found


def test_best_per_advisory_keeps_each_advisorys_first_row():
    rows = [("A", 1), ("B", 2), ("A", 3), ("C", 4), ("B", 5)]
    assert rag.best_per_advisory(rows, 10) == [("A", 1), ("B", 2), ("C", 4)]
    assert rag.best_per_advisory(rows, 2) == [("A", 1), ("B", 2)]


def test_reranking_keeps_named_advisories_first_and_reorders_the_rest(monkeypatch):
    from api import config

    cfg = config.load(config.CONFIGS / "reranker.yaml")
    named = Source("GHSA-aaaa-aaaa-aaaa", 1.0, "named", named=True)
    found = [Source(f"GHSA-bbbb-bbbb-000{i}", 0.1, f"chunk {i}") for i in range(3)]
    asked = {}

    def candidates(conn, question, k, cfg):
        asked["k"] = k
        return [named, *found]

    monkeypatch.setattr(rag, "retrieve_candidates", candidates)
    monkeypatch.setattr(rag, "rerank", lambda q, sources, name: sources[::-1])
    out = rag.retrieve(None, "q", 3, cfg)
    assert asked["k"] == 20  # reranks the top 20 even when fewer are kept
    assert [s.content for s in out] == ["named", "chunk 2", "chunk 1"]


def test_rerank_orders_by_score_and_keeps_ties_in_retrieval_order(monkeypatch):
    from api import rerank

    class Fake:
        def rerank(self, question, docs):
            return [{"a": 0.1, "b": 0.9, "c": 0.1}[d] for d in docs]

    monkeypatch.setattr(rerank, "model", lambda name: Fake())
    sources = [Source(x, 0.0, x) for x in "abc"]
    assert [s.content for s in rerank.rerank("q", sources, "m")] == ["b", "a", "c"]


@pytest.mark.parametrize(
    ("question", "lookup"),
    [
        ("What CWE is GHSA-jf8c-36vw-98x4?", True),
        ("Which version of n8n fixes CVE-2026-72765?", True),
        ("What is the CVSS score of CVE-2021-44228?", True),
        ("What CWE is most common in npm?", False),  # no advisory named
        ("Explain CVE-2021-44228 and how to fix it.", False),
        ("What does CVE-2021-44228 let an attacker do?", False),
    ],
)
def test_lookups_name_an_advisory_and_ask_one_field(question, lookup):
    assert rag.is_lookup(question, None) is lookup


def test_lookups_go_to_the_lookup_model_and_the_rest_to_llm_model():
    from api import config
    from api.checks import Facts

    cfg = config.load(config.CONFIGS / "routing-4b.yaml")
    assert rag.answer_model("Explain CVE-2021-44228.", None, cfg) == "qwen3:8b"
    assert rag.answer_model("Is npm package x 1.0 affected?", Facts("checked", []), cfg) == (
        "qwen3:4b-instruct"
    )
    plain = config.load(config.CONFIGS / "version-checks.yaml")
    assert rag.answer_model("What CWE is CVE-2021-44228?", None, plain) == "qwen3:8b"
