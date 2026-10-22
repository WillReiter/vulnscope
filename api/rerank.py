"""Cross-encoder reranking (Phase 3, experiment 3): score each candidate's chunk against the
question and reorder by that score."""

from dataclasses import replace
from functools import cache
from typing import TYPE_CHECKING

from fastembed.rerank.cross_encoder import TextCrossEncoder

if TYPE_CHECKING:
    from api.rag import Source

DEPTH = 20  # candidates reranked, as the outline specifies ("a cross-encoder over the top 20")


@cache
def model(name: str) -> TextCrossEncoder:
    return TextCrossEncoder(name)


def rerank(question: str, sources: list["Source"], name: str) -> list["Source"]:
    """The sources reordered by cross-encoder score, best first; scores become the encoder's.
    Ties keep their retrieval order."""
    if len(sources) < 2:
        return sources
    scores = list(model(name).rerank(question, [s.content for s in sources]))
    order = sorted(range(len(sources)), key=lambda i: -scores[i])
    return [replace(sources[i], score=float(scores[i])) for i in order]
