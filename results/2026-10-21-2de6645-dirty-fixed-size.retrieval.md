# Retrieval only · 2026-10-21-2de6645-dirty-fixed-size

- config: `{'name': 'fixed-size', 'retrieval': 'hybrid-package', 'chunking': 'fixed-size', 'reranker': 'none', 'embedding_model': 'BAAI/bge-small-en-v1.5', 'llm_provider': 'ollama', 'llm_model': 'qwen3:8b', 'top_k': 5, 'retrieve_k': 20}`

| slice | n | R@5 | R@20 | MRR | p50 ms | p95 ms |
|---|---|---|---|---|---|---|
| cwe | 500 | 1.0 | 1.0 | 1.0 | 26 | 41 |
| version-in | 500 | 1.0 | 1.0 | 1.0 | 32 | 98 |
| version-out | 500 | 1.0 | 1.0 | 1.0 | 30 | 100 |
| package-below | 500 | 0.904 | 0.998 | 0.986 | 13 | 22 |
| explain | 100 | 1.0 | 1.0 | 1.0 | 60 | 118 |
| recent | 99 | 1.0 | 1.0 | 1.0 | 49 | 63 |
| unanswerable | 50 | - | - | - | 31 | 52 |
| ALL | 2249 | 0.978 | 1.0 | 0.997 | 27 | 93 |
