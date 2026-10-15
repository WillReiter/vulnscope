"""The one embedding model shared by indexing and querying."""

from functools import cache

import numpy as np
from fastembed import TextEmbedding

MODEL_NAME = "BAAI/bge-small-en-v1.5"
DIM = 384
# BGE's recommended instruction for short queries against passages; documents get no prefix.
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "


@cache
def model() -> TextEmbedding:
    return TextEmbedding(MODEL_NAME)


def embed_documents(texts: list[str], batch_size: int = 64) -> list[np.ndarray]:
    # The model truncates at 512 tokens, so long `details` only partly shape the vector.
    return list(model().embed(texts, batch_size=batch_size))


def embed_query(text: str) -> np.ndarray:
    return next(iter(model().embed([QUERY_PREFIX + text])))
