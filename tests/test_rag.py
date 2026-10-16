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
