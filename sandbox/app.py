"""Isolated page inspector (SPEC §7.2 live fetch, §12 safety). Runs as its own service: no credentials,
no access to the API's secrets, returns derived signals only.

POST /fetch {"url": "...", "render": true}
  render=true  (default when Playwright is installed): opens the page in headless Chromium, runs its
               JavaScript, waits for it to settle, then reads what a user would see, including forms that
               scripts draw after load and forms inside iframes.
  render=false or Chromium unavailable: plain HTTP fetch of the HTML, no JavaScript.

Safety, in both modes:
  - every connection goes through netguard: resolved once, private/loopback/link-local/metadata refused,
    then connected to that IP (no DNS rebinding); only ports 80/443/8080/8443
  - the browser reaches the network only through the guard proxy; WebRTC, QUIC, service workers,
    downloads, notifications, popups and clipboard writes are blocked or stubbed
  - nothing is ever typed, clicked or submitted; images/media/fonts are not loaded
  - hard caps: 12 s per render, 150 requests per page, 1 MB per static body, 2 renders at a time
  - the response holds only derived signals (see scan.py); page content is discarded
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from netguard import ALLOW_PRIVATE, GuardProxy, Refused, resolve_public
from scan import fold, is_apk_url, summarise

log = logging.getLogger("sandbox")
logging.basicConfig(level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)  # would log every checked URL

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 3
TIMEOUT = 6.0
RENDER_BUDGET_S = 12.0
NAV_TIMEOUT_MS = 9000
MAX_REQUESTS = 150
UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36"

_state: dict = {"browser": None, "pw": None, "proxy": None, "render_error": None}
_render_slots = asyncio.Semaphore(2)


# ---------------------------------------------------------------- browser lifecycle
async def _start_browser() -> None:
    if os.getenv("SANDBOX_RENDER", "1") != "1":
        _state["render_error"] = "disabled by SANDBOX_RENDER=0"
        return
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        _state["render_error"] = "playwright not installed"
        return
    proxy = GuardProxy()
    port = await proxy.start()
    args = [
        f"--proxy-server=http://127.0.0.1:{port}",
        "--proxy-bypass-list=<-loopback>",  # Chromium bypasses proxies for localhost by default; don't
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic", "--disable-background-networking", "--disable-component-update",
        "--disable-sync", "--disable-default-apps", "--no-first-run", "--disable-dev-shm-usage",
        "--disable-features=PrivacySandboxSettings4,OptimizationHints,MediaRouter,DialMediaRouteProvider",
    ]
    if os.getenv("SANDBOX_CHROMIUM_NO_SANDBOX") == "1":
        # In a container with all capabilities dropped Chromium's own namespace sandbox cannot start.
        # The container (read-only, no caps, no secrets, guarded egress) is the sandbox then.
        args.append("--no-sandbox")
    try:
        pw = await async_playwright().start()
        _state["browser"] = await pw.chromium.launch(args=args)
        _state["pw"], _state["proxy"] = pw, proxy
        log.info("render mode on (Chromium %s, guard proxy :%d)", _state["browser"].version, port)
    except Exception as e:  # noqa: BLE001 - no browser binary etc.: fall back to static
        _state["render_error"] = f"chromium failed to start: {type(e).__name__}"
        log.warning("render mode off: %s", e)
        await proxy.stop()


@asynccontextmanager
async def lifespan(_app):
    if ALLOW_PRIVATE:
        log.warning("SANDBOX_ALLOW_PRIVATE=1: private addresses are reachable. Local demo/tests only.")
    await _start_browser()
    yield
    if _state["browser"]:
        await _state["browser"].close()
        await _state["pw"].stop()
        await _state["proxy"].stop()


app = FastAPI(title="pay-crosscheck sandbox", lifespan=lifespan)


class Req(BaseModel):
    url: str
    render: bool = True


def _norm(url: str) -> str:
    url = url.strip()
    return url if "://" in url else "http://" + url


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


# ---------------------------------------------------------------- static mode
class _Static(HTMLParser):
    _SKIP = {"script", "style", "noscript", "template", "svg"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.heads, self.alts, self.meta = "", [], [], {}
        self.fields, self.forms, self.labels, self.links = [], [], {}, []
        self.text: list[str] = []
        self._stack: list[str] = []
        self._label_for: str | None = None
        self._recent = ""

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        self._stack.append(tag)
        if tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "a" and a.get("href") and len(self.links) < 400:
            self.links.append(a["href"])
        elif tag in ("input", "textarea", "select"):
            if tag == "input" and a.get("type", "").lower() == "hidden":
                return
            if "display:none" in a.get("style", "").replace(" ", "").lower():
                return
            self.fields.append({"type": a.get("type", "text") if tag == "input" else tag, "name": a.get("name"),
                                "id": a.get("id"), "placeholder": a.get("placeholder"),
                                "autocomplete": a.get("autocomplete"), "aria": a.get("aria-label"),
                                "near": self._recent[-100:]})
        elif tag == "label":
            self._label_for = a.get("for") or None
        elif tag == "meta" and a.get("property", a.get("name", "")) in ("og:site_name", "og:title"):
            self.meta[a.get("property", a.get("name"))] = a.get("content", "")[:120]
        elif tag == "img" and a.get("alt"):
            self.alts.append(a["alt"][:80])

    def handle_endtag(self, tag):
        if tag == "label":
            self._label_for = None
        while self._stack:
            if self._stack.pop() == tag:
                break

    def handle_data(self, data):
        if any(t in self._SKIP for t in self._stack):
            return
        d = " ".join(data.split())
        if not d:
            return
        cur = self._stack[-1] if self._stack else ""
        if cur == "title":
            self.title = (self.title + " " + d).strip()[:200]
            return
        if cur in ("h1", "h2", "h3") and len(self.heads) < 8:
            self.heads.append(d[:120])
        if self._label_for:
            self.labels[self._label_for] = (self.labels.get(self._label_for, "") + " " + d)[:120]
        self._recent = (self._recent + " " + d)[-200:]
        if sum(map(len, self.text)) < 20000:
            self.text.append(d)


async def _static_fetch(url: str) -> dict:
    """GET with redirects handled by hand: every hop is resolved, checked and pinned to its IP."""
    hops: list[str] = []
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False,
                                 # verify=False: we only observe and never send secrets, and phishing pages
                                 # with broken certificates are exactly the ones worth looking at.
                                 verify=False, headers={"user-agent": UA, "accept-language": "vi-VN,vi;q=0.9"}) as c:
        for hop in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise Refused("unsupported url")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            ip = await resolve_public(parts.hostname, port)
            pinned = urlunsplit((parts.scheme, f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}",
                                 parts.path or "/", parts.query, ""))
            hops.append(url)
            try:
                async with c.stream("GET", pinned, headers={"host": parts.netloc},
                                    extensions={"sni_hostname": parts.hostname}) as r:
                    if r.is_redirect and hop < MAX_REDIRECTS:
                        url = urljoin(url, r.headers.get("location", ""))
                        continue
                    body = b""
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > MAX_BYTES:
                            break
                    status, ctype = r.status_code, r.headers.get("content-type", "")
            except httpx.HTTPError as e:
                raise HTTPException(502, f"fetch failed: {type(e).__name__}")
            break
    p = _Static()
    if "html" in ctype or body[:200].lstrip().lower().startswith((b"<!doctype", b"<html")):
        try:
            p.feed(body.decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001 - malformed html: keep what we parsed
            pass
    for f in p.fields:
        if f.get("id") and f["id"] in p.labels:
            f["label"] = p.labels[f["id"]]
    brand = " | ".join(x for x in [p.title, p.meta.get("og:site_name", ""), p.meta.get("og:title", ""), *p.heads, *p.alts] if x)
    return {"mode": "static", "final_url": url, "status": status, "title": p.title or None, "hops": hops,
            "fields": p.fields, "text": " ".join(p.text), "brand": brand[:600],
            "forms": [urljoin(url, a) if a else url for a in p.forms], "js": {}, "dialogs": [],
            "links": [urljoin(url, h) for h in p.links], "apk_requests": 0,
            "requests": len(hops), "blocked_requests": 0}


# ---------------------------------------------------------------- render mode
_INIT_JS = """
(() => {
  const pc = window.__pc = {clipboard: 0, notify: 0, popup: 0, contextmenu: 0, beforeunload: 0};
  try { const c = navigator.clipboard; if (c) c.writeText = () => { pc.clipboard++; return Promise.resolve(); }; } catch (e) {}
  try { const ex = document.execCommand.bind(document);
        document.execCommand = (cmd, ...a) => String(cmd).toLowerCase() === 'copy' ? (pc.clipboard++, true) : ex(cmd, ...a); } catch (e) {}
  try { if (window.Notification) Notification.requestPermission = () => { pc.notify++; return Promise.resolve('denied'); }; } catch (e) {}
  window.open = () => { pc.popup++; return null; };
  const ael = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (t, ...a) {
    if (t === 'contextmenu') pc.contextmenu++;
    if (t === 'beforeunload') pc.beforeunload++;
    return ael.call(this, t, ...a);
  };
  try { delete window.RTCPeerConnection; delete window.webkitRTCPeerConnection; } catch (e) {}
})();
"""

_READ_JS = """
() => {
  const vis = el => { const r = el.getClientRects(); if (!r.length) return false;
                      const s = getComputedStyle(el); return s.visibility !== 'hidden' && s.display !== 'none' && parseFloat(s.opacity || '1') > 0.05; };
  const t = s => (s || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
  const fields = [...document.querySelectorAll('input, textarea, select, [contenteditable="true"], [contenteditable=""]')]
    .filter(el => !(el.tagName === 'INPUT' && (el.type || '').toLowerCase() === 'hidden') && vis(el)).slice(0, 80)
    .map(el => ({
      type: el.tagName === 'INPUT' ? (el.getAttribute('type') || 'text') : (el.isContentEditable ? 'text' : el.tagName.toLowerCase()),
      name: el.getAttribute('name'), id: el.id, placeholder: el.getAttribute('placeholder'),
      autocomplete: el.getAttribute('autocomplete'), aria: el.getAttribute('aria-label'),
      label: t(el.labels && el.labels.length ? [...el.labels].map(l => l.innerText).join(' ') : ''),
      near: t((el.previousElementSibling && el.previousElementSibling.innerText) || (el.parentElement && el.parentElement.innerText) || ''),
    }));
  const meta = n => (document.querySelector(`meta[property="${n}"], meta[name="${n}"]`) || {}).content || '';
  const heads = [...document.querySelectorAll('h1, h2, h3')].slice(0, 8).map(h => t(h.innerText)).filter(Boolean);
  const alts = [...document.querySelectorAll('img[alt]')].slice(0, 10).map(i => t(i.alt)).filter(Boolean);
  const cm = !!(document.oncontextmenu || (document.body && document.body.oncontextmenu));
  return {
    fields, forms: [...document.forms].map(f => f.action || location.href),
    links: [...document.querySelectorAll('a[href]')].slice(0, 400).map(a => a.href),
    title: document.title || '',
    brand: [document.title, meta('og:site_name'), meta('og:title'), ...heads, ...alts].filter(Boolean).join(' | ').slice(0, 600),
    text: (document.body ? document.body.innerText : '').slice(0, 20000),
    js: Object.assign({}, window.__pc || {}, cm ? {contextmenu: ((window.__pc || {}).contextmenu || 0) + 1} : {}),
  };
}
"""


async def _render(url: str) -> dict:
    browser = _state["browser"]
    ctx = await browser.new_context(
        user_agent=UA, viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True,
        locale="vi-VN", timezone_id="Asia/Ho_Chi_Minh", accept_downloads=False, service_workers="block",
        ignore_https_errors=True, permissions=[], java_script_enabled=True,
    )
    counts = {"requests": 0, "blocked": 0, "apk": 0}

    async def gate(route):
        counts["requests"] += 1
        apk = is_apk_url(route.request.url)
        counts["apk"] += apk  # a page that starts an .apk download by itself; never let it through
        if apk or counts["requests"] > MAX_REQUESTS or route.request.resource_type in ("image", "media", "font"):
            counts["blocked"] += 1
            await route.abort()
        else:
            await route.continue_()

    try:
        await ctx.add_init_script(_INIT_JS)
        await ctx.route("**/*", gate)
        await ctx.route_web_socket("**/*", lambda ws: ws.close())  # never connect page websockets
        page = await ctx.new_page()
        dialogs: list[str] = []
        page.on("dialog", lambda d: (dialogs.append(fold(d.message)[:120]), asyncio.ensure_future(d.dismiss())))
        nav: list[str] = []
        page.on("framenavigated", lambda f: nav.append(f.url) if f == page.main_frame else None)

        resp = await page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        try:
            await page.wait_for_load_state("networkidle", timeout=3000)
        except Exception:  # noqa: BLE001 - long-polling pages never go idle; read what is there
            pass
        await page.wait_for_timeout(600)  # kits often draw the form on a timer after load

        hops: list[str] = []
        req = resp.request if resp else None
        while req is not None:
            hops.insert(0, req.url)
            req = req.redirected_from
        hops += [u for u in nav if u not in hops and u.startswith("http")]

        data = await page.evaluate(_READ_JS)
        # Forms in iframes (kits often embed the real form from another host). Their text counts too.
        for fr in page.frames[1:6]:
            try:
                sub = await fr.evaluate(_READ_JS)
            except Exception:  # noqa: BLE001 - detached/blocked frame
                continue
            data["fields"] += sub["fields"]
            data["forms"] += sub["forms"]
            data["links"] += sub["links"]
            data["text"] += "\n" + sub["text"][:5000]
            if sub["brand"]:
                data["brand"] = (data["brand"] + " | " + sub["brand"])[:600]
        return {"mode": "render", "final_url": page.url, "status": resp.status if resp else None,
                "title": data["title"][:200] or None, "hops": hops, "fields": data["fields"], "text": data["text"],
                "brand": data["brand"], "forms": data["forms"], "js": data["js"], "dialogs": dialogs[:5],
                "links": data["links"], "apk_requests": counts["apk"],
                "requests": counts["requests"], "blocked_requests": counts["blocked"]}
    finally:
        await ctx.close()


# ---------------------------------------------------------------- endpoint
@app.post("/fetch")
async def fetch(req: Req):
    url = _norm(req.url)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HTTPException(422, "unsupported url")
    try:  # refuse up front, so a private target never reaches the browser at all
        await resolve_public(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    except Refused as e:
        raise HTTPException(422, str(e))

    t0, render_error, raw = time.monotonic(), None, None
    if req.render and _state["browser"]:
        try:
            async with _render_slots:
                raw = await asyncio.wait_for(_render(url), timeout=RENDER_BUDGET_S)
        except Exception as e:  # noqa: BLE001 - timeout, crash, refused hop: fall back to static
            render_error = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}" if str(e) else type(e).__name__
            log.info("render failed for %s: %s", parts.hostname, render_error)
    elif req.render:
        render_error = _state["render_error"]
    if raw is None:
        try:
            raw = await _static_fetch(url)
        except Refused as e:
            raise HTTPException(422, str(e))

    s = summarise(fields=raw["fields"], text=raw["text"], form_actions=[_host(f) for f in raw["forms"]],
                  links=raw["links"], apk_requests=raw["apk_requests"])
    words = fold(raw["text"]).split()
    fingerprint = hashlib.sha256(" ".join(words[:600]).encode()).hexdigest() if len(words) >= 8 else None
    # Only derived signals leave the sandbox. raw["text"] and the HTML are dropped here.
    return {
        "mode": raw["mode"], "render_error": render_error, "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "final_url": raw["final_url"], "status": raw["status"], "title": raw["title"],
        "redirect_hosts": list(dict.fromkeys(_host(h) for h in raw["hops"] + [raw["final_url"]] if _host(h))),
        "brand_text": raw["brand"][:600],
        "content_fingerprint": fingerprint,
        **s,
        "js_signals": sorted(k for k, v in (raw["js"] or {}).items() if v),
        "dialogs": len(raw["dialogs"]),
        "requests": raw["requests"], "blocked_requests": raw["blocked_requests"],
        # Kept for older API versions.
        "has_password_field": "password" in s["field_categories"], "has_otp_field": "otp" in s["sensitive"],
        "num_forms": len(raw["forms"]),
    }


@app.get("/health")
def health():
    return {"ok": True, "render": bool(_state["browser"]), "render_error": _state["render_error"],
            "allow_private": ALLOW_PRIVATE}
