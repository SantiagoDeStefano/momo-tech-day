"""Infer candidate campaigns from repeated names in known phishing domains."""
from __future__ import annotations

import re
from collections import defaultdict

import tldextract

from ..registry import get_registry
from ..schemas import CampaignMatch, UrlFacts
from ..textnorm import defang

_extract = tldextract.TLDExtract(suffix_list_urls=())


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
