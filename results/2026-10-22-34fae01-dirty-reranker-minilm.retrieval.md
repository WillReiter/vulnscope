# Retrieval only · 2026-10-22-34fae01-dirty-reranker-minilm

- config: `{'name': 'reranker-minilm', 'retrieval': 'hybrid-package', 'chunking': 'fixed-size', 'reranker': 'Xenova/ms-marco-MiniLM-L-6-v2', 'embedding_model': 'BAAI/bge-small-en-v1.5', 'llm_provider': 'ollama', 'llm_model': 'qwen3:8b', 'top_k': 5, 'retrieve_k': 20, 'version_checks': 'computed'}`

| slice | n | R@5 | R@20 | MRR | p50 ms | p95 ms |
|---|---|---|---|---|---|---|
| cwe | 500 | 1.0 | 1.0 | 1.0 | 772 | 881 |
| version-in | 500 | 1.0 | 1.0 | 1.0 | 577 | 771 |
| version-out | 500 | 1.0 | 1.0 | 1.0 | 576 | 773 |
| package-below | 500 | 0.911 | 0.998 | 0.996 | 112 | 483 |
| explain | 100 | 1.0 | 1.0 | 1.0 | 803 | 884 |
| recent | 99 | 1.0 | 1.0 | 1.0 | 777 | 825 |
| unanswerable | 50 | - | - | - | 813 | 863 |
| ALL | 2249 | 0.98 | 1.0 | 0.999 | 708 | 854 |
