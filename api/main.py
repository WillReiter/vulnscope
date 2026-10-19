"""HTTP API.

    uv run uvicorn api.main:app --port 8000

Serves the pipeline in VULNSCOPE_CONFIG (default configs/baseline.yaml). LLM_PROVIDER and
OLLAMA_MODEL override its model for quick tries; eval runs ignore them and use only the config
file. Also reads ANTHROPIC_API_KEY and DATABASE_URL, from the environment or a .env file; see
.env.example.
"""

import os
from contextlib import asynccontextmanager
from dataclasses import replace

import anthropic
import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from api import config, rag
from api.embeddings import embed_query

DSN = os.environ.get("DATABASE_URL", "postgresql://vulnscope:vulnscope@localhost:5432/vulnscope")


def api_config() -> config.Config:
    cfg = config.load(os.environ.get("VULNSCOPE_CONFIG", config.BASELINE))
    provider = os.environ.get("LLM_PROVIDER", cfg.llm_provider)
    if provider != cfg.llm_provider:
        cfg = replace(cfg, llm_provider=provider, llm_model=config.DEFAULT_MODELS[provider])
    if "OLLAMA_MODEL" in os.environ and cfg.llm_provider == "ollama":
        cfg = replace(cfg, llm_model=os.environ["OLLAMA_MODEL"])
    return cfg


CONFIG = api_config()


@asynccontextmanager
async def lifespan(app: FastAPI):
    embed_query("warm up")  # load the embedding model before the first request
    yield


app = FastAPI(title="VulnScope", lifespan=lifespan)


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    k: int = Field(default=CONFIG.top_k, ge=1, le=50)


@app.post("/ask")
def ask(req: AskRequest) -> dict:
    try:
        with psycopg.connect(DSN) as conn:
            return rag.ask(conn, req.question, CONFIG, req.k).to_dict()
    except rag.LLMUnavailableError as e:
        raise HTTPException(502, str(e)) from e
    except rag.MissingCredentialsError as e:
        raise HTTPException(
            500, "Anthropic credentials not configured: set ANTHROPIC_API_KEY"
        ) from e
    except anthropic.AuthenticationError as e:
        raise HTTPException(500, "Anthropic credentials missing or invalid") from e
    except anthropic.RateLimitError as e:
        raise HTTPException(429, "Rate limited by the Anthropic API") from e
    except anthropic.APIConnectionError as e:
        raise HTTPException(502, "Could not reach the Anthropic API") from e
    except anthropic.APIStatusError as e:
        raise HTTPException(502, f"Anthropic API error {e.status_code}: {e.message}") from e


@app.get("/health")
def health() -> dict:
    with psycopg.connect(DSN) as conn:
        chunks = conn.execute("SELECT count(*) FROM chunks").fetchone()[0]
    return {"ok": True, "chunks": chunks}
