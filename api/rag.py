"""Naive RAG baseline: embed the question, take the top-k advisories by cosine, ask an LLM.

The LLM is chosen by LLM_PROVIDER: "ollama" (default; a local model, free) or "anthropic".
"""

import os
import re
import time
from dataclasses import asdict, dataclass, field
from functools import cache

import anthropic
import httpx
import psycopg
from pgvector.psycopg import register_vector

from api.embeddings import MODEL_NAME, embed_query

PROVIDER = os.environ.get("LLM_PROVIDER", "ollama")
ANTHROPIC_MODEL = "claude-opus-5-5"
EFFORT = "medium"
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:8b")
# Ollama's default context window is too small for five advisories plus the system prompt.
OLLAMA_NUM_CTX = 16384
TOP_K = 5

SYSTEM_PROMPT = """\
You answer questions about software security advisories for developers.

Use only the advisories provided in the user's message. Cite the advisory ID in square brackets \
(e.g. [GHSA-xxxx-xxxx-xxxx]) after each claim that relies on it. Copy each ID exactly as it \
appears in its <advisory id="..."> tag; don't combine it with a CVE number or retype it from \
memory. Every answer that uses an advisory cites it at least once. If the provided advisories \
don't contain the answer, say so plainly instead of guessing; don't supply IDs, versions or \
facts from memory."""

# IDs an answer might cite: GHSA, PYSEC, CVE and the other OSV prefixes in the database.
ID_PATTERN = re.compile(
    r"\b(GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+|CVE-\d{4}-\d{4,}|OSV-\d{4}-\d+"
    r"|EEF-[A-Z0-9-]+|GSD-\d{4}-\d+)\b"
)


@dataclass
class Source:
    advisory_id: str
    score: float
    content: str


@dataclass
class Answer:
    question: str
    answer: str | None
    citations: list[str]  # IDs cited in the answer, in order of first mention
    sources: list[Source]
    refused: bool = False
    model: str = ""
    usage: dict = field(default_factory=dict)
    latency_ms: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Generation:
    text: str | None  # None when the model refused
    model: str
    input_tokens: int
    output_tokens: int


class MissingCredentialsError(RuntimeError):
    pass


class LLMUnavailableError(RuntimeError):
    """The local model server is down or doesn't have the model."""


@cache
def client() -> anthropic.Anthropic:
    return anthropic.Anthropic()


def retrieve(conn: psycopg.Connection, question: str, k: int = TOP_K) -> list[Source]:
    register_vector(conn)
    rows = conn.execute(
        "SELECT advisory_id, 1 - (embedding <=> %(q)s) AS score, content FROM chunks"
        " WHERE embedding_model = %(model)s ORDER BY embedding <=> %(q)s LIMIT %(k)s",
        {"q": embed_query(question), "model": MODEL_NAME, "k": k},
    ).fetchall()
    return [Source(r[0], float(r[1]), r[2]) for r in rows]


def build_prompt(question: str, sources: list[Source]) -> str:
    docs = "\n\n".join(
        f'<advisory id="{s.advisory_id}">\n{s.content}\n</advisory>' for s in sources
    )
    return f"<advisories>\n{docs}\n</advisories>\n\nQuestion: {question}"


def generate_anthropic(prompt: str) -> Generation:
    try:
        response = client().beta.messages.create(
            model=ANTHROPIC_MODEL,
            max_tokens=16000,
            output_config={"effort": EFFORT},
            # Advisory text is security content; if a safety classifier declines, the API reruns
            # the request on its recommended fallback model instead of returning the refusal.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        )
    except TypeError as e:
        # With no API key, auth token or `ant auth login` profile, the SDK raises
        # TypeError at request time rather than an API error.
        if "authentication" in str(e):
            raise MissingCredentialsError("set ANTHROPIC_API_KEY") from e
        raise
    refused = response.stop_reason == "refusal"
    return Generation(
        text=None if refused else "".join(b.text for b in response.content if b.type == "text"),
        model=response.model,
        input_tokens=response.usage.input_tokens,
        output_tokens=response.usage.output_tokens,
    )


def generate_ollama(prompt: str) -> Generation:
    try:
        resp = httpx.post(
            f"{OLLAMA_URL}/api/chat",
            json={
                "model": OLLAMA_MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "stream": False,
                "think": False,  # thinking roughly triples local generation time
                "options": {"num_ctx": OLLAMA_NUM_CTX, "temperature": 0},
            },
            timeout=600,
        )
    except httpx.ConnectError as e:
        raise LLMUnavailableError(f"Ollama is not running at {OLLAMA_URL}") from e
    if resp.status_code == 404:
        raise LLMUnavailableError(f"run `ollama pull {OLLAMA_MODEL}` first")
    resp.raise_for_status()
    body = resp.json()
    return Generation(
        text=body["message"]["content"],
        model=body["model"],
        input_tokens=body.get("prompt_eval_count", 0),
        output_tokens=body.get("eval_count", 0),
    )


def generate(prompt: str) -> Generation:
    if PROVIDER == "anthropic":
        return generate_anthropic(prompt)
    if PROVIDER == "ollama":
        return generate_ollama(prompt)
    raise ValueError(f"unknown LLM_PROVIDER {PROVIDER!r}")


def answer(question: str, sources: list[Source], retrieval_ms: int = 0) -> Answer:
    """Generate an answer from already-retrieved sources (the eval harness retrieves more than
    it passes on, to score recall@20)."""
    t0 = time.perf_counter()
    gen = generate(build_prompt(question, sources))
    generation_ms = round((time.perf_counter() - t0) * 1000)

    citations = list(dict.fromkeys(ID_PATTERN.findall(gen.text or "")))
    return Answer(
        question=question,
        answer=gen.text,
        citations=citations,
        sources=sources,
        refused=gen.text is None,
        model=gen.model,
        usage={"input_tokens": gen.input_tokens, "output_tokens": gen.output_tokens},
        latency_ms={
            "retrieval": retrieval_ms,
            "generation": generation_ms,
            "total": retrieval_ms + generation_ms,
        },
    )


def ask(conn: psycopg.Connection, question: str, k: int = TOP_K) -> Answer:
    t0 = time.perf_counter()
    sources = retrieve(conn, question, k)
    return answer(question, sources, round((time.perf_counter() - t0) * 1000))
