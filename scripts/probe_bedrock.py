"""Find out which way (if any) this AWS account can call Claude on Bedrock.

The Messages-API endpoint (bedrock-mantle) is blocked by an organisation policy for the hackathon user, so this
tries the classic bedrock-runtime endpoint instead. Reads AWS_BEARER_TOKEN_BEDROCK and AWS_REGION from the
environment, never prints the key, and spends only a few dozen tokens.

    python scripts/probe_bedrock.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import urllib.error
import urllib.request

import anthropic

REGION = os.environ.get("AWS_REGION", "us-east-1")
KEY = os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
if not KEY:
    sys.exit("Set AWS_BEARER_TOKEN_BEDROCK first (the key is read from the environment, never printed).")


def get(path: str) -> dict | str:
    req = urllib.request.Request(f"https://bedrock.{REGION}.amazonaws.com{path}", headers={"Authorization": f"Bearer {KEY}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {e}"


def haiku_ids() -> list[str]:
    ids: list[str] = []
    print(f"== region {REGION}: foundation models (Anthropic)")
    fm = get("/foundation-models?byProvider=anthropic")
    if isinstance(fm, str):
        print("   list failed ->", fm)
    else:
        for m in fm.get("modelSummaries", []):
            mid = m["modelId"]
            if "haiku" in mid:
                print("   ", mid, m.get("inferenceTypesSupported"))
                ids.append(mid)
    print("== inference profiles")
    ip = get("/inference-profiles?maxResults=200")
    if isinstance(ip, str):
        print("   list failed ->", ip)
    else:
        for p in ip.get("inferenceProfileSummaries", []):
            pid = p["inferenceProfileId"]
            if "haiku" in pid:
                print("   ", pid, p.get("status"))
                ids.append(pid)
    return list(dict.fromkeys(ids + [
        "anthropic.claude-haiku-5-5", "anthropic.claude-haiku-5-5-v1:0",
        "us.anthropic.claude-haiku-5-5", "us.anthropic.claude-haiku-5-5-v1:0",
    ]))


SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False}


async def try_model(client: anthropic.AsyncAnthropicBedrock, model: str) -> bool:
    try:
        r = await client.messages.create(model=model, max_tokens=64,
                                         messages=[{"role": "user", "content": "Reply with the single word: pong"}])
        txt = next((b.text for b in r.content if b.type == "text"), "")
        print(f"   OK   plain call    {model!r} -> {txt[:40]!r}")
    except anthropic.APIStatusError as e:
        print(f"   FAIL plain call    {model!r} -> {e.status_code} {str(e.message)[:220]}")
        return False
    except Exception as e:  # noqa: BLE001
        print(f"   FAIL plain call    {model!r} -> {type(e).__name__}: {str(e)[:220]}")
        return False
    try:
        r = await client.messages.create(
            model=model, max_tokens=200, messages=[{"role": "user", "content": 'Return {"ok": true}'}],
            output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}})
        txt = next((b.text for b in r.content if b.type == "text"), "")
        print(f"   OK   json_schema   {model!r} -> {txt[:60]!r}")
    except Exception as e:  # noqa: BLE001
        print(f"   FAIL json_schema   {model!r} -> {type(e).__name__}: {str(e)[:220]}")
    return True


async def main() -> None:
    ids = haiku_ids()
    print("== calling through bedrock-runtime")
    client = anthropic.AsyncAnthropicBedrock(aws_region=REGION, timeout=30.0, max_retries=0)
    good = [m for m in ids if await try_model(client, m)]
    print()
    print("Working model ids:", good if good else "NONE")


asyncio.run(main())
