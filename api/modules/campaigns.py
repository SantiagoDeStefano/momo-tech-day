"""Infer candidate campaigns from repeated domain names or reviewed page signals."""
from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import tldextract

from ..registry import get_registry
from ..schemas import CampaignMatch, PageFacts, UrlFacts
from ..textnorm import defang, fold
from .ingest import normalize_url

_extract = tldextract.TLDExtract(suffix_list_urls=())
log = logging.getLogger(__name__)


def _pattern(domain: str) -> str | None:
    label = domain.partition(".")[0]
    stem = re.sub(r"-?[0-9]+$", "", label)
    if stem.startswith("xn--") or not re.fullmatch(r"[a-z][a-z0-9-]*", stem):
        return None
    parts = stem.split("-")
    if len(parts) == 1 and len(stem) >= 12:
        return stem
    if len(stem.replace("-", "")) >= 9 and sum(len(part) >= 3 for part in parts) >= 2:
        return stem
    return None


class CampaignIndex:
    def __init__(self, known_hosts: set[str]):
        grouped: dict[str, list[str]] = defaultdict(list)
        registry = get_registry()
        for domain in sorted(known_hosts):
            parsed = _extract(domain)
            # Snapshot entries on shared hosting are individual hosts. They do not
            # count as independent registrations supporting a campaign pattern.
            if parsed.subdomain or not parsed.suffix or not parsed.domain:
                continue
            pattern = _pattern(domain)
            if pattern and not registry.owner_of(domain, domain):
                grouped[pattern].append(domain)
        self.groups = {pattern: domains for pattern, domains in grouped.items() if len(domains) >= 2}

    def match(self, url: UrlFacts) -> CampaignMatch | None:
        if url.official_owner or url.homoglyph:
            return None
        domain = url.registrable_domain
        pattern = _pattern(domain)
        if pattern is None:
            return None
        group = self.groups.get(pattern, ())
        related = [known for known in group if known != domain]
        min_related = 1 if domain in group else 2
        if len(related) < min_related:
            return None
        return CampaignMatch(
            checked_domain=defang(domain), pattern=pattern,
            related_domains=[defang(known) for known in related[:3]], related_count=len(related),
        )


def _page_signature(page: PageFacts) -> tuple | None:
    if page.status is None or not 200 <= page.status < 300:
        return None
    title = re.findall(r"[a-z0-9]+", fold(page.title or ""))
    sensitive = sorted(set(page.sensitive) & {"otp", "card_number", "card_cvv", "bank_pin", "password"})
    lures = sorted(set(page.text_lures) & {"account_locked", "verify_account", "reward", "fee", "deadline"})
    if len(title) < 4 or not lures or not (sensitive or page.offers_apk):
        return None
    return tuple(title), tuple(sensitive), tuple(lures), page.offers_apk


def _landing_signature(page: PageFacts) -> tuple | None:
    fingerprint = page.content_fingerprint or ""
    if page.mode != "render" or page.status != 200 or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        return None
    address = urlsplit(page.final_url)
    title = " ".join(fold(page.title or "").split())
    if address.scheme != "https" or not address.hostname or "@" in address.netloc or address.query or not title:
        return None
    return address.netloc.lower(), address.path or "/", address.fragment, title, fingerprint


class ReviewedPage(PageFacts):
    reported_url: str | None = None


class PageCampaignIndex:
    def __init__(self, reviewed_pages: list[ReviewedPage]):
        self.groups: dict[tuple, set[str]] = defaultdict(set)
        self.landings: dict[tuple, set[str]] = defaultdict(set)
        registry = get_registry()
        for page in reviewed_pages:
            url = normalize_url(page.final_url)
            if not url or registry.owner_of(url.host, url.registrable_domain):
                continue
            if signature := _page_signature(page):
                self.groups[signature].add(url.registrable_domain)
            if page.reported_url and (signature := _landing_signature(page)):
                origin = normalize_url(page.reported_url)
                if (origin and origin.registrable_domain != url.registrable_domain
                        and not registry.owner_of(origin.host, origin.registrable_domain)):
                    self.landings[signature].add(origin.registrable_domain)

    def match(self, url: UrlFacts) -> CampaignMatch | None:
        page = url.page
        if url.official_owner or not page or not page.final_domain:
            return None
        if get_registry().owner_of(page.final_host, page.final_domain):
            return None
        checked = {url.registrable_domain, page.final_domain}
        page_peers = sorted(self.groups.get(_page_signature(page), set()) - checked)
        if len(page_peers) >= 2:
            return CampaignMatch(
                checked_domain=defang(page.final_domain), pattern="page_content", basis="page_content",
                related_domains=[defang(domain) for domain in page_peers[:3]], related_count=len(page_peers),
            )
        landing_peers = sorted(self.landings.get(_landing_signature(page), set()) - checked)
        if len(landing_peers) >= 2:
            return CampaignMatch(
                checked_domain=defang(page.final_host), pattern="shared_landing", basis="shared_landing",
                related_domains=[defang(domain) for domain in landing_peers[:3]], related_count=len(landing_peers),
            )
        return None


@lru_cache(maxsize=1)
def _load_page_index(path: Path, modified_ns: int, size: int) -> PageCampaignIndex | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, list):
            raise ValueError("expected a list of reviewed pages")
        index = PageCampaignIndex([ReviewedPage.model_validate(page) for page in data])
    except (OSError, ValueError):
        log.warning("Could not read reviewed campaign page signals")
        return None
    return index if index.groups or index.landings else None


def reviewed_page_index(path: Path) -> PageCampaignIndex | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return _load_page_index(path, stat.st_mtime_ns, stat.st_size)
