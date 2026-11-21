"""LLMClient (SPEC §14): one provider behind a small interface.

Providers:
  bedrock   -> Claude in Amazon Bedrock (AsyncAnthropicBedrockMantle). Auth: AWS_BEARER_TOKEN_BEDROCK
               (Bedrock API key) or the standard AWS credential chain. Region: AWS_REGION.
  anthropic -> Claude API (AsyncAnthropic). Auth: ANTHROPIC_API_KEY.
  off       -> no LLM; callers fall back to deterministic heuristics.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from functools import lru_cache

import anthropic

from .. import cache
from ..settings import settings

log = logging.getLogger("llm")

_DEFAULT_MODEL = {"bedrock": "anthropic.claude-opus-5-5", "anthropic": "claude-opus-5-5"}


def _resolve_provider() -> str:
    p = settings.llm_provider
    if p != "auto":
        return p
    if os.getenv("AWS_BEARER_TOKEN_BEDROCK") or os.getenv("AWS_ACCESS_KEY_ID"):
        return "bedrock"
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    return "off"


class LLMClient:
    def __init__(self, provider: str):
        self.provider = provider
        self.model = settings.llm_model or _DEFAULT_MODEL[provider]
        if provider == "bedrock":
            self._c = anthropic.AsyncAnthropicBedrockMantle(aws_region=settings.aws_region, timeout=30.0, max_retries=2)
        else:
            self._c = anthropic.AsyncAnthropic(timeout=30.0, max_retries=2)

    async def json(self, system: str, content: list[dict], schema: dict, *, effort: str = "low",
                   max_tokens: int = 2000, use_cache: bool = True) -> dict | None:
        """One structured-output call. Returns parsed JSON, or None on any failure/refusal."""
        key = "llm:" + hashlib.sha256(json.dumps([self.model, system, content, schema, effort], ensure_ascii=False,
                                                 sort_keys=True).encode()).hexdigest()
        if use_cache and (hit := cache.get(key)) is not None:
            return hit
        try:
            resp = await self._c.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": content}],
                output_config={"effort": effort, "format": {"type": "json_schema", "schema": schema}},
            )
        except anthropic.RateLimitError as e:
            log.warning("LLM rate limited: %s", e)
            return None
        except anthropic.APIStatusError as e:
            log.warning("LLM API error %s: %s", e.status_code, e.message)
            return None
        except anthropic.APIConnectionError as e:
            log.warning("LLM connection error: %s", e)
            return None
        if resp.stop_reason == "refusal":
            log.warning("LLM refused (%s)", getattr(resp, "stop_details", None))
            return None
        text = next((b.text for b in resp.content if b.type == "text"), None)
        if not text:
            return None
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        if use_cache:
            cache.put(key, data, ttl_s=30 * 86400)
        return data


@lru_cache
def get_llm() -> LLMClient | None:
    p = _resolve_provider()
    if p == "off":
        return None
    try:
        return LLMClient(p)
    except Exception as e:  # noqa: BLE001 - missing creds/region etc.
        log.warning("LLM disabled: %s", e)
        return None
