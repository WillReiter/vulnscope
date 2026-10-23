# Retrieval only · 2026-10-23-b0d8061-dirty-version-checks

- config: `{'name': 'version-checks', 'retrieval': 'hybrid-package', 'chunking': 'fixed-size', 'reranker': 'none', 'embedding_model': 'BAAI/bge-small-en-v1.5', 'llm_provider': 'ollama', 'llm_model': 'qwen3:8b', 'top_k': 5, 'retrieve_k': 20, 'version_checks': 'computed'}`

| slice | n | R@5 | R@20 | MRR | p50 ms | p95 ms |
|---|---|---|---|---|---|---|
| cwe | 500 | 1.0 | 1.0 | 1.0 | 29 | 48 |
| version-in | 500 | 1.0 | 1.0 | 1.0 | 35 | 100 |
| version-out | 500 | 1.0 | 1.0 | 1.0 | 31 | 101 |
| package-below | 500 | 0.904 | 0.998 | 0.986 | 15 | 24 |
| explain | 100 | 1.0 | 1.0 | 1.0 | 74 | 143 |
| recent | 99 | 1.0 | 1.0 | 1.0 | 52 | 69 |
| unanswerable | 50 | - | - | - | 35 | 54 |
| ALL | 2249 | 0.978 | 1.0 | 0.997 | 30 | 96 |
