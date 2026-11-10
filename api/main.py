"""HTTP API.

    uv run uvicorn api.main:app --port 8000

Serves the pipeline in VULNSCOPE_CONFIG (default configs/baseline.yaml). LLM_PROVIDER and
OLLAMA_MODEL override its model for quick tries; eval runs ignore them and use only the config
file. Also reads ANTHROPIC_API_KEY and DATABASE_URL, from the environment or a .env file; see
.env.example. GET / is a one-page UI for the demo; the demo's limits (api/limits.py) and tracing
(api/tracing.py) are off unless their variables are set, as docker compose --profile demo does.
"""

import os
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

import anthropic
import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from api import config, limits, rag, tracing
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
UI = Path(__file__).parent / "static" / "index.html"
MAX_K = limits.env_int("MAX_K") or 50
RATE = limits.RateLimit(limits.env_int("RATE_PER_MINUTE"), limits.env_int("RATE_PER_DAY"))
TURNS = limits.Concurrency(limits.env_int("MAX_CONCURRENT"), limits.env_int("MAX_WAITING"))
# The spend cap: only a paid provider's tokens cost anything.
BUDGET = limits.TokenBudget(
    limits.env_int("DAILY_TOKEN_CAP") if CONFIG.llm_provider == "anthropic" else 0
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    embed_query("warm up")  # load the embedding model before the first request
    tracing.setup()
    yield


app = FastAPI(title="VulnScope", lifespan=lifespan)


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    k: int = Field(default=CONFIG.top_k, ge=1, le=50)


@app.exception_handler(limits.LimitError)
def limit_error(request: Request, e: limits.LimitError) -> JSONResponse:
    headers = {"Retry-After": str(e.retry_after)} if e.retry_after else None
    return JSONResponse({"detail": e.detail}, e.status, headers)


@app.get("/", include_in_schema=False)
def ui() -> FileResponse:
    return FileResponse(UI)


@app.post("/ask")
def ask(req: AskRequest, request: Request) -> dict:
    if req.k > MAX_K:
        raise HTTPException(422, f"k may be at most {MAX_K}")
    host = request.client.host if request.client else None
    RATE.check(limits.client_key(request.headers.get("x-forwarded-for"), host))
    BUDGET.check()
    try:
        with TURNS.turn(), psycopg.connect(DSN) as conn:
            result = rag.ask(conn, req.question, CONFIG, req.k)
        BUDGET.add(result.usage["input_tokens"] + result.usage["output_tokens"])
        return result.to_dict()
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
