"""Every outbound connection from the sandbox goes through here.

resolve_public(host) resolves ONCE and refuses anything that is not a public address. Callers then
connect to the returned IP, never to the hostname again. That closes DNS rebinding: a hostname that
answers with a public IP for the check and a private one for the real connection never gets the second
lookup.

The browser cannot be made to connect to a given IP, so it is pointed at GuardProxy, a tiny local HTTP
proxy: Chromium sends it the hostname (CONNECT host:443, or GET http://host/...), the proxy resolves and
checks it here, then opens the TCP connection to the checked IP. TLS stays end-to-end between Chromium
and the site, so certificates are still validated against the real hostname.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
from urllib.parse import urlsplit

log = logging.getLogger("sandbox.net")

# Local demos and tests serve fake pages on 127.0.0.1, which the guard (correctly) refuses.
# Never set this in a deployment: it turns the sandbox into an open door to the internal network.
ALLOW_PRIVATE = os.getenv("SANDBOX_ALLOW_PRIVATE", "0") == "1"
ALLOWED_PORTS = {80, 443, 8080, 8443}


class Refused(Exception):
    """The target is not allowed. The message is safe to return to the caller."""


def _public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


async def resolve_public(host: str, port: int) -> str:
    """Return one public IP for host, or raise Refused."""
    if not host:
        raise Refused("missing host")
    if port not in ALLOWED_PORTS and not ALLOW_PRIVATE:
        raise Refused(f"port {port} not allowed")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise Refused("dns failure")
    ips = [ipaddress.ip_address(i[4][0]) for i in infos]
    if not ips:
        raise Refused("dns failure")
    if not ALLOW_PRIVATE and not all(_public(ip) for ip in ips):
        # All, not any: a name that mixes public and private answers is a rebinding setup.
        raise Refused("non-public address refused")
    return str(ips[0])


class GuardProxy:
    """Local forward proxy for the headless browser. One instance per sandbox process."""

    def __init__(self) -> None:
        self.server: asyncio.base_events.Server | None = None
        self.port = 0
        self.refused = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), timeout=10)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            cw.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            cw.close()
            return
        try:
            if method.upper() == "CONNECT":
                host, _, p = target.rpartition(":")
                host, port = host.strip("[]"), int(p or 443)
                ip = await resolve_public(host, port)
                sr, sw = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=8)
                cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await cw.drain()
            else:
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    raise Refused("unsupported proxy request")
                port = u.port or 80
                ip = await resolve_public(u.hostname, port)
                sr, sw = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=8)
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                # One request per upstream connection: the browser may reuse a proxy connection for a
                # different host, which must be re-checked, so force close after each response.
                hdrs = [h for h in lines[1:] if h and not h.lower().startswith(("proxy-", "connection:"))]
                sw.write((f"{method} {path} {version}\r\n" + "\r\n".join(hdrs + ["Connection: close"]) + "\r\n\r\n").encode("latin-1"))
                await sw.drain()
        except (Refused, OSError, asyncio.TimeoutError, ValueError) as e:
            self.refused += isinstance(e, Refused)
            log.info("proxy refused %s %s: %s", method, target[:120], e)
            try:
                cw.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await cw.drain()
            finally:
                cw.close()
            return
        await asyncio.gather(_pipe(cr, sw), _pipe(sr, cw), return_exceptions=True)


async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            w.close()
        except Exception:  # noqa: BLE001
            pass
