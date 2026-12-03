"""Read a local PhishTank dump without sending checked URLs to the feed."""
from __future__ import annotations

import bz2
import csv
import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from ..settings import settings
from .ingest import normalize_url

log = logging.getLogger(__name__)


@dataclass(eq=False)
class PhishTankSnapshot:
    hosts: set[str]
    verified_urls: dict[str, str | None]


@lru_cache(maxsize=1)
def _read_phishtank(path: Path, modified_ns: int, size: int) -> PhishTankSnapshot | None:
    hosts: set[str] = set()
    verified_urls: dict[str, str | None] = {}
    try:
        with bz2.open(path, "rt", encoding="utf-8-sig", newline="") as feed:
            reader = csv.DictReader(feed)
            if not {"url", "verified", "online"}.issubset(reader.fieldnames or []):
                raise ValueError("missing PhishTank columns")
            for row in reader:
                if row["verified"] != "yes" or row["online"] != "yes" or not row["url"]:
                    continue
                url = normalize_url(row["url"])
                if not url:
                    continue
                hosts.add(url.host)
                verified_urls[url.normalized] = row.get("verification_time") or None
    except (OSError, EOFError, UnicodeError, ValueError, csv.Error):
        log.warning("Could not read the local PhishTank feed")
        return None
    return PhishTankSnapshot(hosts, verified_urls) if verified_urls else None


def phishtank_snapshot() -> PhishTankSnapshot | None:
    path = settings.phishtank_feed_path
    try:
        stat = path.stat()
    except OSError:
        return None
    return _read_phishtank(path, stat.st_mtime_ns, stat.st_size)
