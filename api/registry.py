"""Official-domain registry (SPEC §7.2): org -> verified domains, plus brand-token lookups."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache

from .settings import CONFIG_DIR
from .textnorm import fold


@dataclass
class Org:
    id: str
    name: str
    category: str
    aliases: list[str]
    domains: list[str]
    suffixes: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)
    partners: list[str] = field(default_factory=list)
    short_link_hosts: list[str] = field(default_factory=list)
    app_download_urls: list[str] = field(default_factory=list)

    def owns(self, host: str, registrable: str) -> bool:
        if registrable in self.domains or host in self.short_link_hosts:
            return True
        return any(host == s or host.endswith("." + s) for s in self.suffixes)


class Registry:
    def __init__(self, orgs: list[Org]):
        self.orgs = orgs
        self.by_id = {o.id: o for o in orgs}
        # alias patterns, longest first so "viettel post" beats "viettel"
        pairs = [(fold(a), o.id) for o in orgs for a in o.aliases]
        pairs.sort(key=lambda p: -len(p[0]))
        self._alias = [(re.compile(r"(?<![a-z0-9])" + re.escape(a.strip()) + r"(?![a-z0-9])"), oid, a) for a, oid in pairs]

    # ---- ownership -------------------------------------------------------
    def owner_of(self, host: str, registrable: str) -> Org | None:
        # Prefer an exact-domain owner over a suffix owner (gov.vn is shared).
        for o in self.orgs:
            if registrable in o.domains:
                return o
        for o in self.orgs:
            if o.owns(host, registrable):
                return o
        return None

    def official_match(self, org_id: str | None, host: str, registrable: str) -> bool | None:
        if not org_id or org_id not in self.by_id:
            return None
        org = self.by_id[org_id]
        if org.owns(host, registrable):
            return True
        # Generic government claim: any gov.vn host is acceptable.
        if org.category in ("gov", "tax") and (host.endswith(".gov.vn") or host == "gov.vn"):
            return True
        return False

    # ---- message side ----------------------------------------------------
    def mentions(self, org_id: str, text: str) -> bool:
        folded = fold(text)
        return any(oid == org_id and pattern.search(folded) for pattern, oid, _ in self._alias)

    def resolve_org(self, text: str | None) -> Org | None:
        """Map a free-text org name (from a message or the LLM) to a registry org."""
        if not text:
            return None
        t = " " + fold(text) + " "
        best = None  # earliest mention wins (the sender is usually named first), then the longest alias
        for pat, oid, alias in self._alias:
            m = pat.search(t)
            if m and (best is None or (m.start(), -len(alias)) < (best[0], -best[1])):
                best = (m.start(), len(alias), oid)
        return self.by_id[best[2]] if best else None

    # ---- url side --------------------------------------------------------
    def brand_tokens_in(self, s: str) -> list[Org]:
        """Orgs whose brand token appears in a host/path string.

        Tokens >=5 chars match as substrings; shorter tokens must be a whole label part
        (split on . - _ / digits) or a prefix/suffix of one, to avoid noise like 'acb' in 'acbd'.
        """
        s = s.lower()
        parts = [p for p in re.split(r"[.\-_/0-9?=&]+", s) if p]
        hits: list[Org] = []
        for o in self.orgs:
            for tok in o.tokens:
                if len(tok) >= 5:
                    ok = tok in s
                else:
                    ok = any(p == tok or (len(p) <= len(tok) + 6 and (p.startswith(tok) or p.endswith(tok))) for p in parts)
                if ok:
                    hits.append(o)
                    break
        return hits


@lru_cache
def get_registry() -> Registry:
    data = json.loads((CONFIG_DIR / "official_domains.json").read_text(encoding="utf-8"))
    return Registry([Org(**{k: v for k, v in o.items()}) for o in data["orgs"]])
