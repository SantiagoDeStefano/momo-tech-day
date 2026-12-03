"""FastAPI app (SPEC §8)."""
from __future__ import annotations

import json
import logging
import time
from collections import defaultdict, deque
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import orchestrator
from .clients.llm import get_llm
from .modules.url_intel import reputation_sources
from .registry import get_registry
from .schemas import CheckRequest, Verdict
from .settings import settings

logging.basicConfig(level=logging.INFO)
# httpx logs every request URL at INFO, which would put checked domains (and any key in a URL) in the logs
logging.getLogger("httpx").setLevel(logging.WARNING)
app = FastAPI(title="Pay Crosscheck", version="0.1.0",
              description="In-chat scam checker demo: claim-vs-destination cross-check. Not affiliated with MoMo.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])

_hits: dict[str, deque] = defaultdict(deque)


def _client_ip(req: Request) -> str:
    fwd = req.headers.get("x-forwarded-for")
    return fwd.split(",")[0].strip() if fwd else (req.client.host if req.client else "?")


def guard(req: Request, x_api_key: str | None = Header(default=None)) -> None:
    if settings.demo_api_key and x_api_key != settings.demo_api_key:
        raise HTTPException(401, "missing or wrong X-API-Key")
    q, now = _hits[_client_ip(req)], time.time()
    while q and q[0] < now - 60:
        q.popleft()
    if len(q) >= settings.rate_limit_per_min:
        raise HTTPException(429, "rate limit: thử lại sau 1 phút")
    q.append(now)


async def _sandbox_status() -> dict:
    if not settings.sandbox_url:
        return {"enabled": False}
    try:
        async with httpx.AsyncClient(timeout=1.5) as c:
            h = (await c.get(f"{settings.sandbox_url}/health")).json()
        return {"enabled": True, "reachable": True, "render": h.get("render", False),
                "render_error": h.get("render_error"), "allow_private": h.get("allow_private", False)}
    except (httpx.HTTPError, ValueError):
        return {"enabled": True, "reachable": False}


@app.get("/v1/health")
async def health():
    llm = get_llm()
    return {
        "ok": True,
        "llm": f"{llm.provider}:{llm.model}" if llm else "off (heuristic fallback)",
        "llm_last_error": llm.last_error if llm else None,
        "reputation_sources": [s.name for s in reputation_sources()],
        "registry_orgs": len(get_registry().orgs),
        "sandbox": await _sandbox_status(),
        "auth_required": bool(settings.demo_api_key),
    }


@app.post("/v1/check", response_model=Verdict, dependencies=[Depends(guard)])
async def check(req: CheckRequest, stream: bool = False):
    inputs = [i.model_dump() for i in req.inputs]
    if not stream:
        return await orchestrator.run(inputs)

    async def sse():
        async for stage, payload in orchestrator.run_stream(inputs):
            data = payload.model_dump() if hasattr(payload, "model_dump") else payload
            yield f"event: {stage}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"

    return StreamingResponse(sse(), media_type="text/event-stream")


@app.post("/v1/eval/run", dependencies=[Depends(guard)])
async def eval_run(limit: int = 60, split: str = "test"):
    """Internal, gated: run a small slice of the dataset through all arms (full runs: eval/run.py)."""
    if not settings.eval_api_enabled:
        raise HTTPException(403, "eval endpoint disabled (EVAL_API_ENABLED=1 to enable)")
    from eval.run import run_eval  # lazy: eval deps only when used
    return await run_eval(split=split, limit=min(limit, 300), live=False, use_llm=get_llm() is not None, write=False)


# ---------------------------------------------------------------- static web UI
_WEB = Path(__file__).resolve().parent.parent / "web" / "dist"
if _WEB.exists():
    app.mount("/assets", StaticFiles(directory=_WEB / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        f = _WEB / path
        return FileResponse(f if path and f.is_file() else _WEB / "index.html")
