import asyncio
from contextlib import asynccontextmanager
from functools import lru_cache

from fastapi import FastAPI
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)


class ScanResponse(BaseModel):
    is_valid: bool
    risk_score: int = Field(ge=0, le=100)
    engine: str = "llm_guard_prompt_injection_v2_onnx"


@lru_cache
def get_scanner():
    from llm_guard.input_scanners import PromptInjection

    return PromptInjection(threshold=0.7, match_type="full", use_onnx=True)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await asyncio.to_thread(get_scanner)
    yield


app = FastAPI(
    title="Campus LLM Guard Service",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "model": "ready"}


@app.post("/scan", response_model=ScanResponse)
async def scan(payload: ScanRequest) -> ScanResponse:
    scanner = await asyncio.to_thread(get_scanner)
    _, is_valid, risk = await asyncio.to_thread(scanner.scan, payload.text)
    return ScanResponse(is_valid=is_valid, risk_score=max(0, min(100, round(risk * 100))))


@app.post("/warmup")
async def warmup() -> dict[str, str]:
    await asyncio.to_thread(get_scanner)
    return {"status": "ready"}
