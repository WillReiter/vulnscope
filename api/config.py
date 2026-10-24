"""Pipeline configuration: everything an experiment varies, in one YAML file per variant.

    uv run python -m evals.run --config configs/baseline.yaml     # or: make eval CONFIG=...

A config names an option for each stage. Options that Phase 3 hasn't built yet are rejected when
the file is loaded, not halfway through a 16-hour run. Each run records its full config, so a
results file says exactly what produced it.
"""

from dataclasses import MISSING, asdict, dataclass, fields
from pathlib import Path

import yaml

CONFIGS = Path(__file__).parent.parent / "configs"
BASELINE = CONFIGS / "baseline.yaml"

# What each stage can be set to today. Phase 3 experiments add to these as they're built.
OPTIONS = {
    "retrieval": ("dense", "hybrid", "hybrid-package"),
    "chunking": ("per-advisory", "per-advisory-enriched", "fixed-size"),
    "reranker": ("none", "BAAI/bge-reranker-base", "Xenova/ms-marco-MiniLM-L-6-v2"),
    "embedding_model": ("BAAI/bge-small-en-v1.5", "BAAI/bge-m3"),
    "llm_provider": ("ollama", "anthropic"),
    "version_checks": ("none", "computed"),
    "lookup_model": ("none", "qwen3:1.7b", "qwen3:4b-instruct"),
}
# Where each chunking option's chunks live: (embedded chunks, full-text index). Each option has
# its own tables, so building one never touches another's and earlier configs still run as they
# did. Built by `python -m ingest.embed --chunking <option>`, then `python -m ingest.fts` likewise.
CHUNK_TABLES = {
    "per-advisory": ("chunks", "chunk_search"),
    "per-advisory-enriched": ("chunks_enriched", "chunk_search_enriched"),
    "fixed-size": ("chunks_fixed", "chunk_search_fixed"),
}
# Chunks embedded with a model other than the default (experiment 4), by (chunking, model): the
# same chunks in their own tables, so the default model's stay as they were.
MODEL_TABLES = {
    ("fixed-size", "BAAI/bge-m3"): ("chunks_fixed_m3", "chunk_search_fixed_m3"),
}
DEFAULT_EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"
# The model to use when only a provider is named (the API's LLM_PROVIDER override).
DEFAULT_MODELS = {"ollama": "qwen3:8b", "anthropic": "claude-opus-5-5"}


@dataclass(frozen=True)
class Config:
    name: str
    # How candidates are found: dense vectors; hybrid (exact IDs, then dense + full-text); or
    # hybrid-package, which also limits search to a package the question names.
    retrieval: str
    # Which chunks are searched: one per advisory, plain or with a metadata header; or fixed-size
    # windows of the details, each with that header.
    chunking: str
    # Experiment 3: a cross-encoder that reorders the candidates (at least 20) before the top_k
    # are kept; advisories named by ID stay first. "none" keeps retrieval's own order.
    reranker: str
    embedding_model: str  # must match the model the chunks were embedded with
    llm_provider: str
    llm_model: str
    top_k: int  # advisories shown to the model
    retrieve_k: int  # candidates retrieved; the eval scores recall@retrieve_k
    # Experiment 5: "computed" answers recognized version questions from the affected tables
    # (api/checks.py) and gives the result to the model. Optional, so earlier configs and the
    # configs saved with earlier runs load unchanged.
    version_checks: str = "none"
    # Experiment 6: a smaller model for lookups (questions with a version check, or asking one
    # field of a named advisory); "none" answers everything with llm_model. Same provider.
    lookup_model: str = "none"

    def to_dict(self) -> dict:
        return asdict(self)


def chunk_tables(chunking: str, model: str) -> tuple[str, str] | None:
    """(embedded chunks, full-text index) for a chunking option and embedding model, or None
    if those chunks aren't built."""
    if model == DEFAULT_EMBEDDING_MODEL:
        return CHUNK_TABLES.get(chunking)
    return MODEL_TABLES.get((chunking, model))


def load(path: str | Path = BASELINE) -> Config:
    path = Path(path)
    raw = yaml.safe_load(path.read_text()) or {}
    names = {f.name for f in fields(Config)}
    optional = {f.name: f.default for f in fields(Config) if f.default is not MISSING}
    unknown = set(raw) - names
    missing = names - set(raw) - {"name"} - set(optional)
    if unknown or missing:
        raise ValueError(f"{path}: unknown keys {sorted(unknown)}, missing keys {sorted(missing)}")
    raw = {**optional, **raw}
    for key, allowed in OPTIONS.items():
        if raw[key] not in allowed:
            raise ValueError(f"{path}: {key} {raw[key]!r} isn't built yet; options: {allowed}")
    if chunk_tables(raw["chunking"], raw["embedding_model"]) is None:
        raise ValueError(f"{path}: no {raw['embedding_model']} chunks for {raw['chunking']}")
    if raw["lookup_model"] != "none" and raw["llm_provider"] != "ollama":
        raise ValueError(f"{path}: lookup_model is an Ollama model; llm_provider must be ollama")
    if not 1 <= raw["top_k"] <= raw["retrieve_k"]:
        raise ValueError(f"{path}: need 1 <= top_k <= retrieve_k")
    return Config(**{"name": path.stem, **raw})
