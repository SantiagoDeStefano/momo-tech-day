"""URL intelligence (SPEC §7.2): reputation, official-domain match, domain age, sandbox fetch."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from functools import cached_property, lru_cache
from typing import Protocol

import httpx

from .. import cache
from ..registry import get_registry
from ..schemas import CheckContext, CommunityReport, UrlFacts
from ..settings import settings
from ..textnorm import defang
from .campaigns import CampaignIndex
from .community import PhishTankSnapshot, phishtank_snapshot

log = logging.getLogger("url_intel")


# ---------------------------------------------------------------- reputation
class ReputationSource(Protocol):
    name: str

    async def check(self, u: UrlFacts) -> str: ...  # phishing | clean | unknown


class LocalBlocklist:
    """Snapshot of known phishing domains (built from public feeds, see eval/build_blocklist.py)."""

    name = "blocklist_snapshot"

    def __init__(self, domains: set[str]):
        self.domains = domains

    async def check(self, u: UrlFacts) -> str:
        return "phishing" if (u.host in self.domains or u.registrable_domain in self.domains) else "unknown"

    @cached_property
    def campaigns(self) -> CampaignIndex:
        return CampaignIndex(self.domains)


class GoogleSafeBrowsing:
    name = "google_safe_browsing"
    URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def __init__(self, key: str):
        self.key = key

    async def check(self, u: UrlFacts) -> str:
        ck = f"gsb:{u.normalized}"
        if (hit := cache.get(ck)) is not None:
            return hit
        body = {
            "client": {"clientId": "pay-crosscheck", "clientVersion": "0.1"},
            "threatInfo": {
                "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u.normalized}, {"url": f"http://{u.host}/"}],
            },
        }
        async with httpx.AsyncClient(timeout=4.0) as c:
            # key goes in a header, not the query string, so it never shows up in request logs
            r = await c.post(self.URL, headers={"X-Goog-Api-Key": self.key}, json=body)
            r.raise_for_status()
        verdict = "phishing" if r.json().get("matches") else "clean"
        cache.put(ck, verdict, ttl_s=6 * 3600)
        return verdict


@lru_cache
def reputation_sources() -> tuple:
    srcs: list = []
    p = settings.blocklist_path
    if p.exists():
        doms = {ln.strip().lower() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")}
        srcs.append(LocalBlocklist(doms))
    if settings.gsb_api_key:
        srcs.append(GoogleSafeBrowsing(settings.gsb_api_key))
    return tuple(srcs)


# ---------------------------------------------------------------- domain age
async def domain_age_days(domain: str) -> int | None:
    ck = f"rdap:{domain}"
    hit = cache.get(ck)
    if hit is not None:
        return hit.get("age")
    if not settings.rdap_enabled:
        return None
    age = None
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as c:
            r = await c.get(f"https://rdap.org/domain/{domain}", headers={"accept": "application/rdap+json"})
        if r.status_code == 200:
            for ev in r.json().get("events", []):
                if ev.get("eventAction") == "registration":
                    created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    age = (datetime.now(timezone.utc) - created).days
                    break
    except (httpx.HTTPError, ValueError, KeyError) as e:
        log.info("rdap %s failed: %s", domain, e)
        return None  # don't cache transient failures
    cache.put(ck, {"age": age}, ttl_s=7 * 86400)
    return age


# ---------------------------------------------------------------- sandbox fetch
async def sandbox_fetch(u: UrlFacts) -> dict | None:
    if not settings.sandbox_url:
        return None
    try:
        async with httpx.AsyncClient(timeout=8.0) as c:
            r = await c.post(f"{settings.sandbox_url}/fetch", json={"url": u.normalized})
        return r.json() if r.status_code == 200 else None
    except httpx.HTTPError:
        return None


# ---------------------------------------------------------------- main
async def _enrich(u: UrlFacts, ctx: CheckContext, use_live: bool) -> None:
    reg = get_registry()
    owner = reg.owner_of(u.host, u.registrable_domain)
    u.official_owner = owner.id if owner else None

    verdicts = []
    for src in reputation_sources():
        try:
            v = await src.check(u)
        except Exception as e:  # noqa: BLE001
            log.info("reputation %s failed: %s", src.name, e)
            continue
        u.reputation_checked.append(src.name)
        verdicts.append(v)
        if v == "phishing":
            u.blocklist_sources.append(src.name)
    if "phishing" in verdicts:
        u.blocklist_verdict = "phishing"
    elif owner is not None or "clean" in verdicts:
        u.blocklist_verdict = "clean"

    if use_live and owner is None:
        u.domain_age_days = await domain_age_days(u.registrable_domain)
        fetched = await sandbox_fetch(u) if u.blocklist_verdict != "phishing" else None
        if fetched:
            u.fetch_title = (fetched.get("title") or "")[:200] or None
            u.has_login_form = fetched.get("has_password_field")
            u.has_otp_field = fetched.get("has_otp_field")


async def run(ctx: CheckContext, use_live: bool = True, *, use_campaigns: bool = True) -> None:
    await asyncio.gather(*(_enrich(u, ctx, use_live) for u in ctx.urls))
    if ctx.urls:
        if use_campaigns:
            _check_community(ctx)
        if not settings.gsb_api_key:
            ctx.unverified.append("chưa tra Google Safe Browsing (chưa cấu hình khoá API)")
        for u in ctx.urls:
            if u.official_owner is None and u.domain_age_days is None and use_live:
                ctx.unverified.append(f"chưa xác minh được tuổi tên miền {u.registrable_domain}")


@lru_cache(maxsize=1)
def _combined_campaigns(blocklist: LocalBlocklist | None, phishtank: PhishTankSnapshot) -> CampaignIndex:
    domains = blocklist.domains | phishtank.hosts if blocklist else phishtank.hosts
    return CampaignIndex(domains)


def _check_community(ctx: CheckContext) -> None:
    blocklist = next((source for source in reputation_sources() if isinstance(source, LocalBlocklist)), None)
    phishtank = phishtank_snapshot()
    if blocklist:
        ctx.campaign_sources.append("Danh sách lưu sẵn")
    if phishtank:
        ctx.campaign_sources.append("PhishTank")
        index = _combined_campaigns(blocklist, phishtank)
    elif blocklist:
        index = blocklist.campaigns
    else:
        return
    ctx.campaign_checked = True
    seen = set()
    for url in ctx.urls:
        if phishtank and url.normalized in phishtank.verified_urls:
            ctx.community_reports.append(CommunityReport(
                defanged_url=defang(url.normalized), source="PhishTank",
                verified_at=phishtank.verified_urls[url.normalized],
            ))
        match = index.match(url)
        if match and match.checked_domain not in seen:
            seen.add(match.checked_domain)
            ctx.campaign_matches.append(match)
