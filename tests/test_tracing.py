from api import tracing
from api.rag import Source


def test_setup_is_off_without_an_endpoint(monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    assert tracing.setup() is False


def test_documents_in_order():
    attrs = tracing.documents([Source("GHSA-a", 1.0, "first"), Source("CVE-1", 0.5, "second")])
    assert attrs["retrieval.documents.0.document.id"] == "GHSA-a"
    assert attrs["retrieval.documents.1.document.score"] == 0.5
    assert attrs["retrieval.documents.1.document.content"] == "second"


def test_generation_counts_tokens():
    attrs = tracing.generation("qwen3:8b", "prompt", None, 100, 20)
    assert attrs["llm.token_count.total"] == 120 and attrs["output.value"] == "(refused)"
