"""Run the app's own LLM client on one Vietnamese scam message and print what came back.

Never prints credentials. Typical use (gpt-oss-120b on Bedrock):

    export AWS_BEARER_TOKEN_BEDROCK=...      # short-term Bedrock API key
    export AWS_REGION=us-east-1
    export LLM_MODEL=openai.gpt-oss-120b-1:0  # copy the exact model id from the Bedrock model catalog
    python scripts/probe_llm.py
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api.clients.llm import get_llm  # noqa: E402
from api.modules.claim_extract import llm_claims  # noqa: E402

MSG = "[Giao Hàng Nhanh] Don hang bi giu do sai dia chi, nop phi 15k tai ghn-vn.top/pay trong 24h"


async def main() -> None:
    llm = get_llm()
    if llm is None:
        sys.exit("No LLM configured. Set AWS_BEARER_TOKEN_BEDROCK (+ LLM_MODEL) or ANTHROPIC_API_KEY.")
    print(f"provider={llm.provider} model={llm.model} vision={llm.supports_vision}")
    claims = await llm_claims(MSG, has_url=True)
    if claims is None:
        sys.exit(f"FAILED: {llm.last_error}")
    print("OK ->", claims.model_dump())
    ok = claims.claimed_org_id == "ghn" and claims.requested_action == "pay_fee" and claims.urgency == "high"
    print("matches expected (GHN / pay_fee / high):", ok)


asyncio.run(main())
