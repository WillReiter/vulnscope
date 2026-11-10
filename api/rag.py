"""RAG pipeline: retrieve advisories for a question, then ask an LLM to answer from them.

Every stage is chosen by a Config (api/config.py, configs/*.yaml). The baseline config is the
Phase 1 pipeline: the top 5 advisories by cosine similarity, answered by a local model.
"""

import re
import time
from dataclasses import asdict, dataclass, field
from functools import cache

import anthropic
import httpx
import psycopg
from pgvector.psycopg import register_vector
from psycopg import sql

from api.checks import Facts, version_facts
from api.config import Config, chunk_tables
from api.embeddings import MODEL_NAME, OLLAMA_URL, embed_query
from api.rerank import DEPTH as RERANK_DEPTH
from api.rerank import rerank
from api.tracing import KIND, documents, generation, tracer

EFFORT = "medium"
# Ollama's default context window is too small for five advisories plus the system prompt. The
# judge needs 24k (the answer's sources plus the reference), and Ollama reloads the model, about
# 14 s, whenever num_ctx changes between requests, so answers use the judge's size too.
OLLAMA_NUM_CTX = 24576
OLLAMA_KEEP_ALIVE = "30m"  # keep the model loaded between items; the default 5 min can lapse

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
    named: bool = False  # named by ID in the question (hybrid's exact-ID path)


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
    facts: Facts | None = None  # the computed version check given to the model, if any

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


def retrieve(conn: psycopg.Connection, question: str, k: int, cfg: Config) -> list[Source]:
    """The top k chunks for the question, by the config's retrieval mode and reranker."""
    if chunk_tables(cfg.chunking, cfg.embedding_model) is None:
        raise ValueError(f"no {cfg.embedding_model} chunks for {cfg.chunking}")
    if cfg.reranker == "none":
        return retrieve_candidates(conn, question, k, cfg)
    # Advisories named by ID stay first; the cross-encoder orders the rest.
    candidates = retrieve_candidates(conn, question, max(k, RERANK_DEPTH), cfg)
    named = [s for s in candidates if s.named]
    rest = rerank(question, [s for s in candidates if not s.named], cfg.reranker)
    return (named + rest)[:k]


def retrieve_candidates(
    conn: psycopg.Connection, question: str, k: int, cfg: Config
) -> list[Source]:
    """The top k chunks by the config's retrieval mode alone."""
    chunks, search = chunk_tables(cfg.chunking, cfg.embedding_model)
    model = cfg.embedding_model
    if cfg.retrieval == "dense":
        return retrieve_dense(conn, question, k, chunks, model=model)
    if cfg.retrieval == "hybrid":
        return retrieve_hybrid(conn, question, k, chunks, search, model=model)
    if cfg.retrieval == "hybrid-package":
        only = package_advisories(conn, question)
        return retrieve_hybrid(conn, question, k, chunks, search, only, model)
    raise ValueError(f"no retriever for {cfg.retrieval}")


# Chunk tables with several chunks (windows) per advisory. Retrieval over them returns each
# advisory once, with its best window, so searches fetch WINDOW_FETCH times as many rows.
WINDOWED = {"chunks_fixed", "chunks_fixed_m3"}
WINDOW_FETCH = 4
# pgvector's HNSW search returns at most ef_search rows (default 40), whatever the LIMIT. Set on
# every query so one search's depth can't leak into the next.
HNSW_EF_SEARCH = 40


def best_per_advisory(rows, k: int) -> list:
    """The first row for each advisory, in order, up to k advisories."""
    seen: set[str] = set()
    out = []
    for row in rows:
        if row[0] not in seen and len(out) < k:
            seen.add(row[0])
            out.append(row)
    return out


def retrieve_dense(
    conn: psycopg.Connection,
    question: str,
    k: int,
    chunks: str = "chunks",
    only: list[str] | None = None,
    model: str = MODEL_NAME,
) -> list[Source]:
    """The k nearest advisories by their best chunk. With `only`, an exact search over those
    advisories' chunks instead of the approximate index."""
    register_vector(conn)
    fetch = k * WINDOW_FETCH if chunks in WINDOWED else k
    params = {"q": embed_query(question, model), "model": model, "k": fetch, "only": only}
    if only is None:
        ef = max(HNSW_EF_SEARCH, fetch) if chunks in WINDOWED else HNSW_EF_SEARCH
        conn.execute("SELECT set_config('hnsw.ef_search', %s, false)", [str(ef)])
        source = sql.Identifier(chunks)
    else:
        # OFFSET 0 keeps the planner from flattening the subquery into an index scan, which
        # would filter the approximate top rows instead of ranking the package's chunks.
        source = sql.SQL("(SELECT * FROM {} WHERE advisory_id = ANY(%(only)s) OFFSET 0) c").format(
            sql.Identifier(chunks)
        )
    rows = conn.execute(
        sql.SQL(
            "SELECT advisory_id, 1 - (embedding <=> %(q)s) AS score, content FROM {}"
            " WHERE embedding_model = %(model)s ORDER BY embedding <=> %(q)s LIMIT %(k)s"
        ).format(source),
        params,
    ).fetchall()
    return [Source(r[0], float(r[1]), r[2]) for r in best_per_advisory(rows, k)]


# Hybrid retrieval (Phase 3, experiment 1): exact IDs first, then dense and full-text search
# merged by reciprocal rank fusion.
RRF_K = 60  # the standard constant; damps the difference between ranks 1 and 2
FUSION_DEPTH = 50  # candidates taken from each retriever before fusing
COMMON_LEXEME_SHARE = 0.05  # lexemes in more chunks than this carry no signal; leave them out

# Two indexed lookups (primary key and the GIN index on aliases): the advisories that are, or
# alias, an asked ID; then every chunk for any ID those share, to reach duplicate records
# (a GHSA and its PYSEC copies).
EXACT_ID_SQL = """
SELECT id, aliases FROM advisories WHERE id = ANY(%(ids)s) OR aliases && %(ids)s
"""
GROUP_CHUNKS_SQL = """
SELECT c.advisory_id, c.content
FROM {chunks} c JOIN advisories a ON a.id = c.advisory_id
WHERE a.id = ANY(%(ids)s) OR a.aliases && %(ids)s
ORDER BY c.embedding <=> %(q)s, c.chunk_index
"""

FULLTEXT_SQL = """
SELECT c.advisory_id, c.content
FROM {search} s JOIN {chunks} c ON c.id = s.chunk_id
WHERE s.tsv @@ to_tsquery('simple', %(q)s)
  AND (%(only)s::text[] IS NULL OR c.advisory_id = ANY(%(only)s))
ORDER BY ts_rank_cd(s.tsv, to_tsquery('simple', %(q)s)) DESC, c.advisory_id
LIMIT %(k)s
"""


_lexeme_counts: dict[str, tuple[dict[str, int], int]] = {}


def lexeme_doc_counts(
    conn: psycopg.Connection, search: str = "chunk_search"
) -> tuple[dict[str, int], int]:
    """How many chunks each lexeme appears in (Postgres's ts_rank has no IDF of its own).
    Computed once per process and full-text table; about 1.5 s."""
    if search not in _lexeme_counts:
        # ts_stat takes its query as text; the table name comes from CHUNK_TABLES, not input.
        stat = sql.SQL("SELECT word, ndoc FROM ts_stat({})").format(
            sql.Literal(f"SELECT tsv FROM {search}")
        )
        counts = dict(conn.execute(stat).fetchall())
        total = conn.execute(
            sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(search))
        ).fetchone()[0]
        _lexeme_counts[search] = (counts, total)
    return _lexeme_counts[search]


def fulltext_query(
    conn: psycopg.Connection, question: str, search: str = "chunk_search"
) -> str | None:
    """An OR query over the question's distinctive lexemes, or None if it has none."""
    lexemes = conn.execute(
        "SELECT tsvector_to_array(to_tsvector('english', %s))", [question]
    ).fetchone()[0]
    counts, total = lexeme_doc_counts(conn, search)
    keep = [w for w in lexemes if counts.get(w, 0) <= COMMON_LEXEME_SHARE * total]
    if not keep:
        return None
    return " | ".join("'" + w.replace("'", "''") + "'" for w in keep)


# Package filter (Phase 3, experiment 2b): "<ecosystem> package <name>", as in "Is PyPI package
# requests 2.31.0 affected ...?" or "the npm package `lodash`". Only a package in `affected` (or
# `affected_versions`) counts; anything else leaves search unfiltered.
PACKAGE_PATTERN = re.compile(r"\b([\w.]+)\s+package\s+`?([@\w][\w.@/-]*?)`?(?=[\s?,;:!]|\.?$)")
PACKAGE_ADVISORIES_SQL = """
SELECT advisory_id FROM affected WHERE ecosystem = %(eco)s AND lower(package) = lower(%(pkg)s)
UNION
SELECT advisory_id FROM affected_versions
WHERE ecosystem = %(eco)s AND lower(package) = lower(%(pkg)s)
ORDER BY 1
"""

_ecosystems: dict[str, str] = {}


def package_advisories(conn: psycopg.Connection, question: str) -> list[str] | None:
    """The advisories for the package the question names with its ecosystem, or None if it
    names none that has advisories. Ecosystem and name must match together: npm `toml` is not
    PyPI `toml`."""
    if not _ecosystems:
        for (eco,) in conn.execute("SELECT DISTINCT ecosystem FROM affected"):
            _ecosystems[eco.lower()] = eco
    ids: list[str] = []
    for eco, pkg in PACKAGE_PATTERN.findall(question):
        if eco.lower() in _ecosystems:
            params = {"eco": _ecosystems[eco.lower()], "pkg": pkg}
            ids += [r[0] for r in conn.execute(PACKAGE_ADVISORIES_SQL, params)]
    return sorted(set(ids)) or None


def retrieve_hybrid(
    conn: psycopg.Connection,
    question: str,
    k: int,
    chunks: str = "chunks",
    search: str = "chunk_search",
    only: list[str] | None = None,
    model: str = MODEL_NAME,
) -> list[Source]:
    """Advisories named by ID in the question first (with their duplicate records), then the
    rest by reciprocal rank fusion of dense and full-text rankings. Scores are fusion scores,
    with named advisories above every fused one. With `only`, the fused rankings are limited to
    those advisories; named IDs are always included. Each advisory appears once, with its best
    chunk."""
    tables = {"chunks": sql.Identifier(chunks), "search": sql.Identifier(search)}
    ids = list(dict.fromkeys(ID_PATTERN.findall(question)))
    out: list[Source] = []
    if ids:
        hits = conn.execute(EXACT_ID_SQL, {"ids": ids}).fetchall()
        group = sorted({i for adv, aliases in hits for i in (adv, *aliases)})
        group_sql = sql.SQL(GROUP_CHUNKS_SQL).format(**tables)
        register_vector(conn)
        params = {"ids": group, "q": embed_query(question, model)}
        rows = conn.execute(group_sql, params).fetchall() if group else []
        rows = best_per_advisory(rows, len(rows))  # each advisory's chunk nearest the question
        # Advisories named in the question first, then their duplicate records.
        rows.sort(key=lambda r: (r[0] not in ids, r[0]))
        out = [Source(adv, 1.0, content, named=True) for adv, content in rows][:k]
    taken = {s.advisory_id for s in out}

    dense = retrieve_dense(conn, question, FUSION_DEPTH, chunks, only, model)
    query = fulltext_query(conn, question, search)
    fulltext_sql = sql.SQL(FULLTEXT_SQL).format(**tables)
    fetch = FUSION_DEPTH * WINDOW_FETCH if chunks in WINDOWED else FUSION_DEPTH
    params = {"q": query, "k": fetch, "only": only}
    text = conn.execute(fulltext_sql, params).fetchall() if query else []
    text = best_per_advisory(text, FUSION_DEPTH)
    fused: dict[str, float] = {}
    contents: dict[str, str] = {}
    for ranking in ([(s.advisory_id, s.content) for s in dense], text):
        for rank, (adv, content) in enumerate(ranking, 1):
            fused[adv] = fused.get(adv, 0.0) + 1 / (RRF_K + rank)
            contents.setdefault(adv, content)  # dense's best chunk if it has one
    for adv in sorted(fused, key=lambda a: (-fused[a], a)):
        if len(out) >= k:
            break
        if adv not in taken:
            out.append(Source(adv, fused[adv], contents[adv]))
    return out


FACTS_PREAMBLE = (
    "Computed by code from the advisories' affected version ranges, not inferred. Use it for "
    "whether a version is affected and for which advisories apply, and cite the advisory IDs "
    "it names."
)


def facts_block(facts: Facts) -> str:
    return f"<version_check>\n{FACTS_PREAMBLE}\n{facts.text}\n</version_check>"


def check_versions(conn: psycopg.Connection, question: str, cfg: Config) -> Facts | None:
    """The config's version check for the question (experiment 5), or None."""
    return version_facts(conn, question) if cfg.version_checks == "computed" else None


# A list check can name more advisories than top_k; the model lists only those it can read, so
# they're shown too, up to this many sources in all.
MAX_CHECKED_SOURCES = 15
CHECKED_CHUNKS_SQL = """
SELECT advisory_id, content FROM {chunks}
WHERE advisory_id = ANY(%(ids)s)
ORDER BY embedding <=> %(q)s, chunk_index
"""


def with_checked(
    conn: psycopg.Connection,
    question: str,
    sources: list[Source],
    facts: Facts | None,
    cfg: Config,
) -> list[Source]:
    """The sources plus each advisory a list check names that isn't among them, with its chunk
    nearest the question, in the check's order."""
    if not facts or not facts.listed:
        return sources
    have = {s.advisory_id for s in sources}
    missing = [a for a in facts.listed if a not in have]
    room = MAX_CHECKED_SOURCES - len(sources)
    if not missing or room <= 0:
        return sources
    register_vector(conn)
    chunks = sql.Identifier(chunk_tables(cfg.chunking, cfg.embedding_model)[0])
    rows = conn.execute(
        sql.SQL(CHECKED_CHUNKS_SQL).format(chunks=chunks),
        {"ids": missing, "q": embed_query(question, cfg.embedding_model)},
    ).fetchall()
    best = dict(reversed(rows))  # the first (nearest) chunk per advisory wins
    extra = [Source(a, 0.0, best[a]) for a in missing if a in best][:room]
    return sources + extra


def build_prompt(question: str, sources: list[Source], facts: Facts | None = None) -> str:
    docs = "\n\n".join(
        f'<advisory id="{s.advisory_id}">\n{s.content}\n</advisory>' for s in sources
    )
    check = f"{facts_block(facts)}\n\n" if facts else ""
    return f"<advisories>\n{docs}\n</advisories>\n\n{check}Question: {question}"


def generate_anthropic(prompt: str, model: str) -> Generation:
    try:
        response = client().beta.messages.create(
            model=model,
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


def generate_ollama(prompt: str, model: str) -> Generation:
    try:
        resp = httpx.post(
            f"{OLLAMA_URL}/api/chat",
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "stream": False,
                "think": False,  # thinking roughly triples local generation time
                "options": {"num_ctx": OLLAMA_NUM_CTX, "temperature": 0},
                "keep_alive": OLLAMA_KEEP_ALIVE,
            },
            timeout=600,
        )
    except httpx.ConnectError as e:
        raise LLMUnavailableError(f"Ollama is not running at {OLLAMA_URL}") from e
    if resp.status_code == 404:
        raise LLMUnavailableError(f"run `ollama pull {model}` first")
    resp.raise_for_status()
    body = resp.json()
    return Generation(
        text=body["message"]["content"],
        model=body["model"],
        input_tokens=body.get("prompt_eval_count", 0),
        output_tokens=body.get("eval_count", 0),
    )


def generate(prompt: str, cfg: Config, model: str | None = None) -> Generation:
    model = model or cfg.llm_model
    if cfg.llm_provider == "anthropic":
        return generate_anthropic(prompt, model)
    if cfg.llm_provider == "ollama":
        return generate_ollama(prompt, model)
    raise ValueError(f"unknown llm_provider {cfg.llm_provider!r}")


# Model routing (Phase 3, experiment 6): a question that names an advisory and asks for one of
# its fields. With a version check, code already holds the answer, so those are lookups too.
LOOKUP_PATTERN = re.compile(r"\b(?:CWE|weakness|severity|CVSS)\b|\bwhich version\b.*\bfix", re.I)


def is_lookup(question: str, facts: Facts | None) -> bool:
    return facts is not None or bool(
        ID_PATTERN.search(question) and LOOKUP_PATTERN.search(question)
    )


def answer_model(question: str, facts: Facts | None, cfg: Config) -> str:
    """The model that answers: the config's lookup model for lookups, else llm_model."""
    if cfg.lookup_model != "none" and is_lookup(question, facts):
        return cfg.lookup_model
    return cfg.llm_model


def answer(
    question: str,
    sources: list[Source],
    cfg: Config,
    retrieval_ms: int = 0,
    facts: Facts | None = None,
) -> Answer:
    """Generate an answer from already-retrieved sources (the eval harness retrieves more than
    it passes on, to score recall@20) and any computed version check."""
    t0 = time.perf_counter()
    prompt = build_prompt(question, sources, facts)
    with tracer.start_as_current_span("generate", attributes={KIND: "LLM"}) as span:
        gen = generate(prompt, cfg, answer_model(question, facts, cfg))
        span.set_attributes(
            generation(gen.model, prompt, gen.text, gen.input_tokens, gen.output_tokens)
        )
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
        facts=facts,
    )


def ask(conn: psycopg.Connection, question: str, cfg: Config, k: int | None = None) -> Answer:
    with tracer.start_as_current_span("ask", attributes={KIND: "CHAIN"}) as span:
        span.set_attributes({"input.value": question, "pipeline": cfg.name})
        t0 = time.perf_counter()
        with tracer.start_as_current_span("retrieve", attributes={KIND: "RETRIEVER"}) as step:
            step.set_attribute("input.value", question)
            sources = retrieve(conn, question, k or cfg.top_k, cfg)
            step.set_attributes(documents(sources))
        with tracer.start_as_current_span("check_versions", attributes={KIND: "TOOL"}) as step:
            facts = check_versions(conn, question, cfg)
            sources = with_checked(conn, question, sources, facts, cfg)
            step.set_attribute("output.value", facts_block(facts) if facts else "(none)")
        result = answer(question, sources, cfg, round((time.perf_counter() - t0) * 1000), facts)
        span.set_attribute("output.value", result.answer or "(refused)")
        return result
