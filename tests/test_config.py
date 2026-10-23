import pytest

from api import config


def test_the_baseline_config_is_the_phase_1_pipeline():
    cfg = config.load()
    assert cfg.name == "baseline"
    assert (cfg.retrieval, cfg.chunking, cfg.reranker) == ("dense", "per-advisory", "none")
    assert (cfg.llm_provider, cfg.llm_model, cfg.top_k, cfg.retrieve_k) == (
        "ollama",
        "qwen3:8b",
        5,
        20,
    )


def write(tmp_path, **changes):
    text = config.BASELINE.read_text()
    for key, value in changes.items():
        text = "\n".join(
            f"{key}: {value}" if line.startswith(f"{key}:") else line for line in text.splitlines()
        )
    path = tmp_path / "variant.yaml"
    path.write_text(text)
    return path


def test_the_config_name_is_the_file_name(tmp_path):
    assert config.load(write(tmp_path)).name == "variant"


def test_options_that_are_not_built_yet_are_rejected_at_load(tmp_path):
    with pytest.raises(ValueError, match="isn't built yet"):
        config.load(write(tmp_path, reranker="cross-encoder"))


def test_unknown_and_missing_keys_are_rejected(tmp_path):
    path = write(tmp_path)
    path.write_text(path.read_text() + "\ntop_kk: 5\n")
    with pytest.raises(ValueError, match="unknown keys \\['top_kk'\\]"):
        config.load(path)
    path.write_text("retrieval: dense\n")
    with pytest.raises(ValueError, match="missing keys"):
        config.load(path)


def test_top_k_cannot_exceed_retrieve_k(tmp_path):
    with pytest.raises(ValueError, match="top_k"):
        config.load(write(tmp_path, top_k=30))


def test_the_api_override_switches_provider_with_its_own_model(monkeypatch):
    from api.main import api_config

    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    assert (api_config().llm_provider, api_config().llm_model) == ("anthropic", "claude-opus-5-5")
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3:4b")
    assert api_config().llm_model == "qwen3:4b"


def test_version_checks_is_optional_and_off_by_default(tmp_path):
    assert config.load().version_checks == "none"
    path = write(tmp_path)
    path.write_text(path.read_text() + "\nversion_checks: computed\n")
    assert config.load(path).version_checks == "computed"
    path.write_text(path.read_text().replace("computed", "llm"))
    with pytest.raises(ValueError, match="isn't built yet"):
        config.load(path)


def test_another_embedding_model_needs_its_own_chunks(tmp_path):
    with pytest.raises(ValueError, match="no BAAI/bge-m3 chunks for per-advisory"):
        config.load(write(tmp_path, embedding_model="BAAI/bge-m3"))
    cfg = config.load(write(tmp_path, embedding_model="BAAI/bge-m3", chunking="fixed-size"))
    assert config.chunk_tables(cfg.chunking, cfg.embedding_model)[0] == "chunks_fixed_m3"
    assert config.chunk_tables("fixed-size", config.DEFAULT_EMBEDDING_MODEL)[0] == "chunks_fixed"
