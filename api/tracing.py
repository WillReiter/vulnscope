"""Request tracing (Phase 4, step 5): OpenTelemetry spans for each question, sent over OTLP to
Phoenix (docker compose --profile demo) when OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is set.

Without it nothing is set up and the spans are OpenTelemetry's no-ops, so eval runs and tests
send nothing. Attribute names follow OpenInference, which Phoenix reads to show the retrieved
advisories, the prompt, the answer and token counts.
"""

import os

from opentelemetry import trace

PROJECT = "vulnscope"
KIND = "openinference.span.kind"  # CHAIN, RETRIEVER, TOOL or LLM

tracer = trace.get_tracer("vulnscope")  # a proxy: it uses whatever provider setup() installs


def setup() -> bool:
    """Send spans to the OTLP endpoint in the environment, if there is one."""
    if not os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"):
        return False
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create(
        {"service.name": "vulnscope-api", "openinference.project.name": PROJECT}
    )
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))  # endpoint from the env
    trace.set_tracer_provider(provider)
    return True


def documents(sources) -> dict:
    """A retriever span's attributes for the sources, in order."""
    out = {}
    for i, s in enumerate(sources):
        prefix = f"retrieval.documents.{i}.document"
        out |= {f"{prefix}.id": s.advisory_id, f"{prefix}.score": s.score}
        out[f"{prefix}.content"] = s.content
    return out


def generation(model: str, prompt: str, text: str | None, tokens_in: int, tokens_out: int):
    """An LLM span's attributes."""
    return {
        "llm.model_name": model,
        "input.value": prompt,
        "output.value": text if text is not None else "(refused)",
        "llm.token_count.prompt": tokens_in,
        "llm.token_count.completion": tokens_out,
        "llm.token_count.total": tokens_in + tokens_out,
    }
