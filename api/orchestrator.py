"""Pipeline runner over CheckContext (SPEC §4). Arms make the eval ablation a config switch."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import AsyncIterator

from .modules import claim_extract, ingest, url_intel, verdict
from .modules.crosscheck import judge, rules
from .schemas import CheckContext, Verdict
from .settings import load_yaml


@dataclass(frozen=True)
class Arm:
    name: str
    families: frozenset[str]                    # rule families: url / claim / cross
    use_url_intel: bool = True
    use_claims: bool = True
    use_judge: bool = True
    message_classifier: bool = False            # message_only arm: LLM scores text directly
    disabled_rules: frozenset[str] = field(default_factory=frozenset)


ARMS = {
    "crosscheck": Arm("crosscheck", frozenset({"url", "claim", "cross"})),
    "url_only": Arm("url_only", frozenset({"url"}), use_claims=False, use_judge=False),
    "message_only": Arm("message_only", frozenset({"claim"}), use_url_intel=False, use_judge=False, message_classifier=True),
    # Control: every URL and message signal, but no claim<->destination rules. Isolates the cross-check effect.
    "union_no_cross": Arm("union_no_cross", frozenset({"url", "claim"}), use_judge=False),
}


async def run_stream(inputs: list[dict], arm: Arm = ARMS["crosscheck"], *, live: bool = True, use_llm: bool = True,
                     use_ocr: bool = True, use_campaigns: bool = True,
                     weights: dict | None = None) -> AsyncIterator[tuple[str, object]]:
    """Yields (stage, payload) events; the last one is ("verdict", Verdict)."""
    ctx = CheckContext()
    w = weights or load_yaml("weights.yaml")

    await ingest.run(ctx, inputs, use_ocr=use_ocr, use_llm=use_llm)
    yield "ingest", {"urls": [u.normalized for u in ctx.urls], "qr": len(ctx.qr_payloads), "has_text": bool(ctx.message_text)}

    if arm.use_url_intel:
        await url_intel.run(ctx, use_live=live, use_campaigns=use_campaigns)
        yield "url_intel", [u.model_dump(include={"registrable_domain", "blocklist_verdict", "official_owner", "domain_age_days"}) for u in ctx.urls]

    if arm.use_claims:
        await claim_extract.run(ctx, use_llm=use_llm)
        yield "claims", ctx.claims.model_dump()

    rules.run(ctx, w, set(arm.families), set(arm.disabled_rules))
    score = verdict.aggregate(ctx.mismatch_findings)

    if arm.message_classifier and use_llm:
        s = await judge.message_only_score(ctx)
        if s is not None:
            score = s
    if arm.use_judge and use_llm:
        score = await judge.judge(ctx, score)
    yield "findings", [f.model_dump() for f in ctx.mismatch_findings]

    yield "verdict", verdict.assemble(ctx, score)


async def run(inputs: list[dict], arm: Arm = ARMS["crosscheck"], **kw) -> Verdict:
    v = None
    async for stage, payload in run_stream(inputs, arm, **kw):
        if stage == "verdict":
            v = payload
    return v  # type: ignore[return-value]
