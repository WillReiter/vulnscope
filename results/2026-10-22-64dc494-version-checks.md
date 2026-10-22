# Eval run 2026-10-22-64dc494-version-checks

- run_id: `2026-10-22-64dc494-version-checks`
- name: `version-checks`
- retrieval: `hybrid-package`
- chunking: `fixed-size`
- reranker: `none`
- embedding_model: `BAAI/bge-small-en-v1.5`
- llm_provider: `ollama`
- llm_model: `qwen3:8b`
- top_k: `5`
- retrieve_k: `20`
- version_checks: `computed`
- judge_model: `qwen3:8b`
- ollama_url: `http://192.168.1.144:11434`
- sets: `judge,auto`
- limit_per_slice: `None`

| slice | n | R@5 | R@20 | MRR | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite | p50 ms | p95 ms | out tok |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| explain | 100 | 1.0 | 1.0 | 1.0 | - | - | 0.01 | 0.0 | 5.0 | 5.0 | 4.92 | 3841 | 5235 | 192.83 |
| recent | 99 | 1.0 | 1.0 | 1.0 | - | - | 0.0 | 0.0 | 4.879 | 4.939 | 5.0 | 2820 | 5570 | 141.061 |
| unanswerable | 50 | - | - | - | - | - | 0.02 | 0.84 | 4.84 | 4.84 | 4.84 | 1715 | 3155 | 44.88 |
| cwe | 500 | 1.0 | 1.0 | 1.0 | 0.942 | 0.976 | 0.0 | - | - | - | - | 1744 | 2284 | 38.412 |
| version-in | 500 | 1.0 | 1.0 | 1.0 | 1.0 | - | 0.0 | - | - | - | - | 1727 | 2703 | 51.76 |
| version-out | 500 | 1.0 | 1.0 | 1.0 | 1.0 | - | 0.0 | - | - | - | - | 1143 | 1725 | 53.452 |
| package-below | 500 | 0.904 | 0.998 | 0.986 | 0.762 | 0.923 | 0.002 | - | - | - | - | 1916 | 5476 | 113.938 |
| ALL | 2249 | 0.978 | 1.0 | 0.997 | 0.926 | 0.949 | 0.001 | 0.169 | 4.92 | 4.944 | 4.936 | 1682 | 4180 | 73.043 |
