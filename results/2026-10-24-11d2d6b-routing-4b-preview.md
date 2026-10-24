# Eval run 2026-10-24-11d2d6b-routing-4b

- run_id: `2026-10-24-11d2d6b-routing-4b`
- name: `routing-4b`
- retrieval: `hybrid-package`
- chunking: `fixed-size`
- reranker: `none`
- embedding_model: `BAAI/bge-small-en-v1.5`
- llm_provider: `ollama`
- llm_model: `qwen3:8b`
- top_k: `5`
- retrieve_k: `20`
- version_checks: `computed`
- lookup_model: `qwen3:4b-instruct`
- judge_model: `qwen3:8b`
- ollama_url: `http://192.168.1.144:11434`
- sets: `auto`
- limit_per_slice: `50`

| slice | n | R@5 | R@20 | MRR | exact | F1 | halluc. | declined | J-correct | J-faithful | J-cite | p50 ms | p95 ms | out tok |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cwe | 50 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | - | - | - | - | 1155 | 1574 | 34.48 |
| version-in | 50 | 1.0 | 1.0 | 1.0 | 1.0 | - | 0.0 | - | - | - | - | 1512 | 2344 | 89.54 |
| version-out | 50 | 1.0 | 1.0 | 1.0 | 1.0 | - | 0.0 | - | - | - | - | 1319 | 2394 | 117.42 |
| package-below | 50 | 0.9 | 1.0 | 0.99 | 0.76 | 0.92 | 0.0 | - | - | - | - | 1853 | 6980 | 209.96 |
| ALL | 200 | 0.975 | 1.0 | 0.998 | 0.94 | 0.96 | 0.0 | - | - | - | - | 1371 | 3420 | 112.85 |
