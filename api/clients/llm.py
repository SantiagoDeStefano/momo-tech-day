"""LLMClient (SPEC §14): one provider behind a small interface.

Providers:
  bedrock-converse -> Any Bedrock model through the Converse API (boto3): gpt-oss, Nova, Llama, Mistral... Text-only
                     unless the model takes images. Needs no Anthropic use-case form. Same AWS auth as below.
  bedrock-runtime -> Claude on Amazon Bedrock via the classic bedrock-runtime endpoint (AsyncAnthropicBedrock).
                     Auth: AWS_BEARER_TOKEN_BEDROCK (short-term Bedrock API key) or the AWS credential chain.
                     This is the one that works when an organisation policy blocks bedrock-mantle.
  bedrock         -> Claude in Amazon Bedrock via bedrock-mantle (AsyncAnthropicBedrockMantle). Same auth.
  anthropic       -> Claude API (AsyncAnthropic). Auth: ANTHROPIC_API_KEY.
  off             -> no LLM; callers fall back to deterministic heuristics.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
from functools import lru_cache

import anthropic
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .. import cache
from ..settings import settings

log = logging.getLogger("llm")

_DEFAULT_MODEL = {
    "bedrock-converse": "openai.gpt-oss-120b-1:0",
    "bedrock-runtime": "global.anthropic.claude-haiku-4-5-20251001-v1:0",
    "bedrock": "anthropic.claude-opus-5-5",
    "anthropic": "claude-opus-5-5",
}
# Models that reject output_config.effort (a 400). Everything else gets the effort we ask for.
_NO_EFFORT = ("haiku-4-5", "sonnet-4-5", "claude-3")


def supports_effort(model: str) -> bool:
    return not any(s in model for s in _NO_EFFORT)


def _resolve_provider() -> str:
    p = settings.llm_provider
    if p != "auto":
        return p
    if os.getenv("AWS_BEARER_TOKEN_BEDROCK") or os.getenv("AWS_ACCESS_KEY_ID"):
        # A non-Anthropic model id (openai.*, amazon.*, meta.*...) can only go through the Converse API.
        if settings.llm_model and "anthropic" not in settings.llm_model:
            return "bedrock-converse"
        return "bedrock-runtime"
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    return "off"


def extract_json(text: str) -> dict | None:
    """Parse a JSON object from model text, tolerating ```json fences and surrounding prose."""
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t, flags=re.I)
    try:
        v = json.loads(t)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", t, re.S)
        if not m:
            return None
        try:
            v = json.loads(m.group(0))
        except json.JSONDecodeError:
            return None
    return v if isinstance(v, dict) else None


class LLMClient:
    supports_vision = True

    def __init__(self, provider: str):
        self.provider = provider
        self.model = settings.llm_model or _DEFAULT_MODEL[provider]
        self.last_error: str | None = None  # shown by /v1/health so a blocked account is visible, not silent
        if provider == "bedrock":
            self._c = anthropic.AsyncAnthropicBedrockMantle(aws_region=settings.aws_region, timeout=30.0, max_retries=2)
        elif provider == "bedrock-runtime":
            self._c = anthropic.AsyncAnthropicBedrock(aws_region=settings.aws_region, timeout=30.0, max_retries=2)
        else:
            self._c = anthropic.AsyncAnthropic(timeout=30.0, max_retries=2)

    def _fail(self, what: str) -> None:
        self.last_error = what[:300]
        log.warning("LLM call failed: %s", self.last_error)

    async def _create(self, system: str, content: list[dict], max_tokens: int, output_config: dict | None):
        kw = {"output_config": output_config} if output_config else {}
        return await self._c.messages.create(model=self.model, max_tokens=max_tokens, system=system,
                                             messages=[{"role": "user", "content": content}], **kw)

    async def json(self, system: str, content: list[dict], schema: dict, *, effort: str = "low",
                   max_tokens: int = 2000, use_cache: bool = True) -> dict | None:
        """One structured-output call. Returns parsed JSON, or None on any failure/refusal."""
        key = "llm:" + hashlib.sha256(json.dumps([self.model, system, content, schema, effort], ensure_ascii=False,
                                                 sort_keys=True).encode()).hexdigest()
        if use_cache and (hit := cache.get(key)) is not None:
            return hit

        cfg: dict = {"format": {"type": "json_schema", "schema": schema}}
        if supports_effort(self.model):
            cfg["effort"] = effort
        try:
            try:
                resp = await self._create(system, content, max_tokens, cfg)
            except anthropic.BadRequestError as e:
                # Model/platform rejects structured output or effort: retry once as plain text asking for JSON.
                log.info("structured output rejected (%s); retrying as plain JSON prompt", str(e.message)[:120])
                hint = "\n\nReturn ONLY one JSON object matching this JSON Schema, no prose, no code fences:\n" + json.dumps(schema)
                resp = await self._create(system + hint, content, max_tokens, None)
        except anthropic.RateLimitError as e:
            self._fail(f"rate limited: {e.message}")
            return None
        except anthropic.APIStatusError as e:
            self._fail(f"HTTP {e.status_code}: {e.message}")
            return None
        except anthropic.APIConnectionError as e:
            self._fail(f"connection error: {type(e).__name__}")
            return None
        if resp.stop_reason == "refusal":
            self._fail(f"refused ({getattr(resp, 'stop_details', None)})")
            return None
        text = next((b.text for b in resp.content if b.type == "text"), None)
        data = extract_json(text) if text else None
        if data is None:
            self._fail("model returned no parseable JSON")
            return None
        self.last_error = None
        if use_cache:
            cache.put(key, data, ttl_s=30 * 86400)
        return data


_JSON_HINT = "\n\nReturn ONLY one JSON object matching this JSON Schema. No prose, no code fences:\n"


class ConverseClient:
    """Bedrock Converse API via boto3 (sync, run in a thread). Same interface as LLMClient.

    Structured output is by prompt + lenient parsing (callers validate with pydantic), so it works on any model.
    Reasoning models (gpt-oss) spend max_tokens on thinking too, hence the generous floor.
    """

    supports_vision = False  # gpt-oss is text-only; screenshot OCR is skipped for this provider

    def __init__(self, provider: str = "bedrock-converse"):
        self.provider = provider
        self.model = settings.llm_model or _DEFAULT_MODEL[provider]
        self.last_error: str | None = None
        # boto3 reads AWS_BEARER_TOKEN_BEDROCK itself (Bedrock API key), else the normal credential chain.
        self._c = boto3.client("bedrock-runtime", region_name=settings.aws_region,
                               config=Config(read_timeout=60, connect_timeout=10, retries={"max_attempts": 4, "mode": "standard"}))

    def _fail(self, what: str) -> None:
        self.last_error = what[:300]
        log.warning("LLM call failed: %s", self.last_error)

    def _call(self, system: str, text: str, max_tokens: int, effort: str):
        kw = dict(modelId=self.model, system=[{"text": system}],
                  messages=[{"role": "user", "content": [{"text": text}]}],
                  inferenceConfig={"maxTokens": max(max_tokens, 3000)})
        if effort in ("low", "medium", "high"):
            try:
                return self._c.converse(**kw, additionalModelRequestFields={"reasoning_effort": effort})
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") != "ValidationException":
                    raise
                log.info("reasoning_effort rejected (%s); retrying without it", str(e)[:120])
        return self._c.converse(**kw)

    async def json(self, system: str, content: list[dict], schema: dict, *, effort: str = "low",
                   max_tokens: int = 2000, use_cache: bool = True) -> dict | None:
        if any(b.get("type") == "image" for b in content):
            self._fail(f"model {self.model} does not take images")
            return None
        text = "\n".join(b["text"] for b in content if b.get("type") == "text")
        key = "llm:" + hashlib.sha256(json.dumps([self.model, system, text, schema, effort], ensure_ascii=False,
                                                 sort_keys=True).encode()).hexdigest()
        if use_cache and (hit := cache.get(key)) is not None:
            return hit
        sys_prompt = system + _JSON_HINT + json.dumps(schema)
        # A reasoning model occasionally returns only a reasoningContent block and no text block.
        # It is transient: the same input parses on a second ask, so retry once before giving up.
        # Without this, ~2% of calls returned nothing, and a missing score silently became "safe".
        data = None
        for attempt in (1, 2):
            try:
                resp = await asyncio.to_thread(self._call, sys_prompt, text, max_tokens, effort)
            except ClientError as e:
                err = e.response.get("Error", {})
                self._fail(f"HTTP {e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')} {err.get('Code')}: {err.get('Message')}")
                return None
            except BotoCoreError as e:
                self._fail(f"{type(e).__name__}: {e}")
                return None
            blocks = resp.get("output", {}).get("message", {}).get("content", [])
            out = "".join(b["text"] for b in blocks if "text" in b)  # skip reasoningContent blocks
            data = extract_json(out) if out else None
            if data is not None:
                break
            if attempt == 1:
                log.info("no parseable JSON (stopReason=%s, %d chars); retrying once", resp.get("stopReason"), len(out))
        if data is None:
            self._fail(f"model returned no parseable JSON after 2 attempts (stopReason={resp.get('stopReason')})")
            return None
        self.last_error = None
        if use_cache:
            cache.put(key, data, ttl_s=30 * 86400)
        return data


@lru_cache
def get_llm() -> LLMClient | ConverseClient | None:
    p = _resolve_provider()
    if p == "off":
        return None
    try:
        return ConverseClient(p) if p == "bedrock-converse" else LLMClient(p)
    except Exception as e:  # noqa: BLE001 - missing creds/region etc.
        log.warning("LLM disabled: %s", e)
        return None
