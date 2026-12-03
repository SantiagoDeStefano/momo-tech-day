"""URL intelligence (SPEC §7.2): reputation, official-domain match, domain age, sandbox fetch."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from functools import cached_property, lru_cache
from typing import Protocol

import httpx
import tldextract
from urllib.parse import urlsplit

from .. import cache
from ..registry import get_registry
from ..schemas import CheckContext, CommunityReport, PageFacts, UrlFacts
from ..settings import settings
from ..textnorm import defang
from .campaigns import CampaignIndex, reviewed_page_index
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


# ---------------------------------------------------------------- sandbox fetch (page inspection)
_tld = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)  # same parsing as ingest


def _reg(host: str) -> str:
    e = _tld(host or "")
    return f"{e.domain}.{e.suffix}" if e.domain and e.suffix else (host or "")


def _page_facts(d: dict) -> PageFacts:
    final_host = (urlsplit(d.get("final_url") or "").hostname or "").lower()
    return PageFacts(
        mode=d.get("mode", "static"), final_url=d.get("final_url") or "", final_host=final_host,
        final_domain=_reg(final_host), status=d.get("status"), title=(d.get("title") or "")[:200] or None,
        redirect_domains=list(dict.fromkeys(_reg(h) for h in d.get("redirect_hosts", []) if h)),
        brand_text=(d.get("brand_text") or "")[:600],
        content_fingerprint=d.get("content_fingerprint"),
        field_categories=d.get("field_categories", []), text_asks=d.get("text_asks", []),
        text_lures=d.get("text_lures", []), sensitive=d.get("sensitive", []), num_inputs=d.get("num_inputs", 0),
        form_domains=list(dict.fromkeys(_reg(h) for h in d.get("form_actions", []) if h)),
        js_signals=d.get("js_signals", []), dialogs=d.get("dialogs", 0), render_error=d.get("render_error"),
        offers_apk=bool(d.get("offers_apk")), apk_links=d.get("apk_links", 0),
    )


async def sandbox_fetch(u: UrlFacts) -> tuple[dict | None, str | None]:
    """Ask the sandbox service to open the link. Returns (signals, None) or (None, reason).

    The API never fetches the page itself (CLAUDE.md): only the sandbox touches suspect URLs.
    """
    if not settings.sandbox_url:
        return None, "off"
    ck = "page:v2:" + u.normalized
    if (hit := cache.get(ck)) is not None:
        return hit, None
    try:
        async with httpx.AsyncClient(timeout=settings.sandbox_timeout_s) as c:
            r = await c.post(f"{settings.sandbox_url}/fetch", json={"url": u.normalized})
    except httpx.ConnectError:
        return None, "unreachable"
    except httpx.HTTPError as e:
        return None, f"error: {type(e).__name__}"
    if r.status_code == 422:
        # The sandbox says why: a dead domain (very common for phishing) is not a blocked internal address.
        detail = str((r.json() if r.headers.get("content-type", "").startswith("application/json") else {}).get("detail", ""))
        return None, ("dns" if "dns" in detail else "port" if "port" in detail else "refused")
    if r.status_code != 200:
        return None, f"site error ({r.status_code})"
    data = r.json()
    cache.put(ck, data, ttl_s=3600)  # also spares the scammer's server (and our sandbox) repeat visits
    return data, None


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
        # Known-phishing links are not opened: the verdict is already decided and a visit only helps the scammer.
        open_page = u.blocklist_verdict != "phishing"
        age, (fetched, err) = await asyncio.gather(
            domain_age_days(u.registrable_domain),
            sandbox_fetch(u) if open_page else _skip(),
        )
        u.domain_age_days = age
        u.page_error = err if open_page else None
        if fetched:
            u.page = _page_facts(fetched)
            u.fetch_title = u.page.title
            u.has_login_form = "password" in u.page.field_categories
            u.has_otp_field = "otp" in u.page.sensitive


async def _skip():
    return None, None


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
            if not use_live or u.official_owner or u.blocklist_verdict == "phishing":
                continue
            # A page that could not be opened is "unknown", never "looks fine": scam sites often show
            # servers a blank or harmless page. These notes keep that visible.
            if u.page is None:
                why = {"off": "chưa bật môi trường cô lập", "unreachable": "môi trường cô lập không phản hồi",
                       "dns": "tên miền không còn tồn tại hoặc không phân giải được",
                       "port": "cổng kết nối không được phép",
                       "refused": "địa chỉ bị chặn vì trỏ vào mạng nội bộ"}.get(u.page_error or "", "trang không tải được")
                ctx.unverified.append(f"chưa mở thử được trang {u.registrable_domain} ({why})")
            elif u.page.mode == "static":
                ctx.unverified.append(f"trang {u.registrable_domain} chỉ được đọc HTML, chưa chạy JavaScript — "
                                      "form do script vẽ ra có thể bị bỏ sót")
            elif not u.page.num_inputs:
                ctx.unverified.append(f"đã mở thử trang {u.registrable_domain}: không thấy ô nhập liệu nào — "
                                      "chưa đủ để kết luận trang an toàn (trang lừa đảo đôi khi che nội dung với máy quét)")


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
    else:
        index = blocklist.campaigns if blocklist else None
    page_index = reviewed_page_index(settings.campaign_pages_path) if any(url.page for url in ctx.urls) else None
    if page_index:
        ctx.campaign_sources.append("Mẫu trang đã xác minh")
    if not index and not page_index:
        return
    ctx.campaign_checked = True
    seen = set()
    for url in ctx.urls:
        if phishtank and url.normalized in phishtank.verified_urls:
            ctx.community_reports.append(CommunityReport(
                defanged_url=defang(url.normalized), source="PhishTank",
                verified_at=phishtank.verified_urls[url.normalized],
            ))
        for campaign_index in (index, page_index):
            match = campaign_index.match(url) if campaign_index else None
            if match and (key := (match.basis, match.checked_domain)) not in seen:
                seen.add(key)
                ctx.campaign_matches.append(match)
