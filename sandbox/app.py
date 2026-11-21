"""Isolated page fetcher (SPEC §7.2 live fetch, §12 safety). Run as its own container: no credentials,
egress-limited, never executes JavaScript, never submits forms, returns derived signals only.

POST /fetch {"url": "..."} -> {"final_url", "status", "title", "has_password_field", "has_otp_field", "num_forms"}
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 2
TIMEOUT = 5.0
UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36"

app = FastAPI(title="pay-crosscheck sandbox fetcher")


class Req(BaseModel):
    url: str


class _Scan(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title, self._in_title = "", False
        self.password = self.otp = False
        self.forms = 0

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "").lower() for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self.forms += 1
        elif tag == "input":
            if a.get("type") == "password":
                self.password = True
            blob = " ".join([a.get("name", ""), a.get("id", ""), a.get("placeholder", ""), a.get("autocomplete", "")])
            if a.get("autocomplete") == "one-time-code" or re.search(r"otp|ma xac|mã xác|verification|smsCode", blob, re.I):
                self.otp = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self.title) < 200:
            self.title += data.strip()


async def _assert_public(host: str) -> None:
    """SSRF guard: refuse hosts that resolve to private, loopback, link-local or reserved addresses."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None)
    except socket.gaierror:
        raise HTTPException(422, "dns failure")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise HTTPException(422, "non-public address refused")


@app.post("/fetch")
async def fetch(req: Req):
    url = req.url if "://" in req.url else "http://" + req.url
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, headers={"user-agent": UA}) as c:
        for hop in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise HTTPException(422, "unsupported url")
            await _assert_public(parts.hostname)
            try:
                async with c.stream("GET", url) as r:
                    if r.is_redirect and hop < MAX_REDIRECTS:
                        url = urljoin(url, r.headers.get("location", ""))
                        continue
                    body = b""
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > MAX_BYTES:
                            break
                    status = r.status_code
                    ctype = r.headers.get("content-type", "")
            except httpx.HTTPError as e:
                raise HTTPException(502, f"fetch failed: {type(e).__name__}")
            break
    scan = _Scan()
    if "html" in ctype or body[:100].lstrip().lower().startswith((b"<!doctype", b"<html")):
        try:
            scan.feed(body.decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001 - malformed html: keep what we parsed
            pass
    # Only derived signals leave the sandbox; page content is discarded.
    return {"final_url": url, "status": status, "title": scan.title[:200] or None,
            "has_password_field": scan.password, "has_otp_field": scan.otp, "num_forms": scan.forms}


@app.get("/health")
def health():
    return {"ok": True}
