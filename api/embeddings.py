"""The embedding models shared by indexing and querying. A config names one (embedding_model);
the chunks it searches must have been embedded with the same model."""

import os
from functools import cache, lru_cache

import httpx
import numpy as np
from fastembed import TextEmbedding

MODEL_NAME = "BAAI/bge-small-en-v1.5"  # the default, run locally by fastembed
DIM = 384
# BGE's recommended instruction for short queries against passages; documents get no prefix.
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "

# Point this at another machine to embed and generate there (e.g. a PC with a GPU on the LAN).
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
# Models served by Ollama instead (experiment 4), by config name. bge-m3 takes no query prefix.
OLLAMA_MODELS = {"BAAI/bge-m3": "bge-m3"}
OLLAMA_BATCH = 128  # inputs per request; larger batches gain little on the PC's GPU


@cache
def model() -> TextEmbedding:
    return TextEmbedding(MODEL_NAME)


def embed_ollama(texts: list[str], name: str) -> list[np.ndarray]:
    out: list[np.ndarray] = []
    for i in range(0, len(texts), OLLAMA_BATCH):
        resp = httpx.post(
            f"{OLLAMA_URL}/api/embed",
            json={"model": OLLAMA_MODELS[name], "input": texts[i : i + OLLAMA_BATCH]},
            timeout=600,
        )
        resp.raise_for_status()
        out += [np.array(v, dtype=np.float32) for v in resp.json()["embeddings"]]
    return out


def embed_documents(
    texts: list[str], batch_size: int = 64, name: str = MODEL_NAME
) -> list[np.ndarray]:
    if name in OLLAMA_MODELS:
        return embed_ollama(texts, name)
    # The model truncates at 512 tokens, so long `details` only partly shape the vector.
    return list(model().embed(texts, batch_size=batch_size))


@lru_cache(maxsize=64)
def embed_query_ollama(text: str, name: str) -> np.ndarray:
    # Cached: one retrieval embeds its question up to three times, each a LAN round trip.
    return embed_ollama([text], name)[0]


def embed_query(text: str, name: str = MODEL_NAME) -> np.ndarray:
    if name in OLLAMA_MODELS:
        return embed_query_ollama(text, name)
    return next(iter(model().embed([QUERY_PREFIX + text])))
