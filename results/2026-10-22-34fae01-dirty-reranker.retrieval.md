# Retrieval only · 2026-10-22-34fae01-dirty-reranker

- config: `{'name': 'reranker', 'retrieval': 'hybrid-package', 'chunking': 'fixed-size', 'reranker': 'BAAI/bge-reranker-base', 'embedding_model': 'BAAI/bge-small-en-v1.5', 'llm_provider': 'ollama', 'llm_model': 'qwen3:8b', 'top_k': 5, 'retrieve_k': 20, 'version_checks': 'computed'}`

| slice | n | R@5 | R@20 | MRR | p50 ms | p95 ms |
|---|---|---|---|---|---|---|
| cwe | 500 | 1.0 | 1.0 | 1.0 | 4652 | 4736 |
| version-in | 500 | 1.0 | 1.0 | 1.0 | 3433 | 4784 |
| version-out | 500 | 1.0 | 1.0 | 1.0 | 3417 | 4782 |
| package-below | 500 | 0.908 | 0.998 | 0.995 | 632 | 2918 |
| explain | 100 | 1.0 | 1.0 | 1.0 | 4656 | 4759 |
| recent | 99 | 1.0 | 1.0 | 1.0 | 4615 | 4761 |
| unanswerable | 50 | - | - | - | 4880 | 4970 |
| ALL | 2249 | 0.979 | 1.0 | 0.999 | 3961 | 4783 |
