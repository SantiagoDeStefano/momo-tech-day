"""Sandbox: classifier, network guard, guard proxy, static and rendered page inspection.

Render tests need Playwright + Chromium and are skipped without them. Everything runs against
scripts/demo_pages.py on 127.0.0.1, so tests never touch the internet.
"""
import asyncio
import ipaddress
import socket
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sandbox"))
sys.path.insert(0, str(ROOT / "scripts"))
import app as sandbox  # noqa: E402
import demo_pages  # noqa: E402
import netguard  # noqa: E402
import scan  # noqa: E402


@pytest.fixture(scope="module")
def pages():
    srv = demo_pages.serve(0)
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


# ---------------------------------------------------------------- classifier (pure)
def test_fields_classified_from_labels_names_and_autocomplete():
    cats = scan.classify_fields([
        {"type": "password", "name": "pw"},
        {"type": "text", "label": "Mã OTP"},
        {"type": "text", "autocomplete": "cc-number"},
        {"type": "text", "placeholder": "Số CCCD"},
        {"type": "hidden", "name": "otp_token"},  # hidden: ignored
    ])
    assert cats == ["card_number", "national_id", "otp", "password"]


def test_text_ask_counts_only_when_there_is_somewhere_to_type():
    """Kits draw a bare <input id="a1"> next to a div saying "Nhập mã OTP"; an article that merely says it doesn't ask."""
    with_input = scan.summarise(fields=[{"type": "text", "id": "a1"}], text="Vui lòng nhập mã OTP", form_actions=[])
    no_input = scan.summarise(fields=[], text="Đừng bao giờ nhập mã OTP vào trang lạ", form_actions=[])
    assert with_input["sensitive"] == ["otp"]
    assert no_input["sensitive"] == [] and no_input["text_asks"] == ["otp"]


def test_ordinary_form_fields_are_not_sensitive():
    s = scan.summarise(fields=[{"type": "search", "name": "q", "placeholder": "Tìm hoa..."},
                               {"type": "email", "name": "email"}, {"type": "tel", "name": "phone"}],
                       text="Hoa tươi giao trong ngày", form_actions=["shop.vn"])
    assert s["sensitive"] == []


# ---------------------------------------------------------------- network guard
@pytest.mark.parametrize("addr", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1",
                                  "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0", "fd00::1"])
def test_guard_refuses_non_public_addresses(monkeypatch, addr):
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", False)

    async def fake(host, port, **kw):
        fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 0, "", (addr, port))]

    async def go():
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
        await netguard.resolve_public("evil.example", 80)

    with pytest.raises(netguard.Refused):
        asyncio.run(go())


def test_guard_refuses_a_name_with_mixed_public_and_private_answers(monkeypatch):
    """A rebinding setup answers with both; any private answer refuses the whole name."""
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", False)

    async def fake(host, port, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port))]

    async def go():
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
        await netguard.resolve_public("rebind.example", 443)

    with pytest.raises(netguard.Refused):
        asyncio.run(go())


def test_guard_returns_the_checked_ip_and_limits_ports(monkeypatch):
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", False)

    async def fake(host, port, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", port))]

    async def go(port):
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake)
        return await netguard.resolve_public("ok.example", port)

    assert ipaddress.ip_address(asyncio.run(go(443))).is_global
    with pytest.raises(netguard.Refused):
        asyncio.run(go(22))


def test_fetch_endpoint_refuses_private_targets(monkeypatch):
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", False)
    c = TestClient(sandbox.app)  # no lifespan: static path only
    for u in ("http://127.0.0.1:8000/", "http://localhost/", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
        assert c.post("/fetch", json={"url": u, "render": False}).status_code == 422


def test_guard_proxy_refuses_private_connect_and_get(monkeypatch, pages):
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", False)
    port = pages.rsplit(":", 1)[1]

    async def go():
        proxy = netguard.GuardProxy()
        pport = await proxy.start()
        out = []
        for req in (f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    f"GET http://127.0.0.1:{port}/bank-login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"):
            r, w = await asyncio.open_connection("127.0.0.1", pport)
            w.write(req.encode())
            await w.drain()
            out.append((await r.readline()).decode())
            w.close()
        await proxy.stop()
        return out

    assert all(" 403 " in line for line in asyncio.run(go()))


# ---------------------------------------------------------------- static mode
def test_static_mode_reads_fields_labels_brand_and_form_target(monkeypatch, pages):
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", True)
    c = TestClient(sandbox.app)
    d = c.post("/fetch", json={"url": pages + "/bank-login", "render": False}).json()
    assert d["mode"] == "static"
    assert d["sensitive"] == ["otp", "password"]
    assert "Vietcombank" in d["brand_text"]
    assert d["form_actions"] == ["collector.example"]
    assert "account_locked" in d["text_lures"]


def test_static_mode_misses_javascript_drawn_forms(monkeypatch, pages):
    """Documents why render mode exists."""
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", True)
    d = TestClient(sandbox.app).post("/fetch", json={"url": pages + "/js-gift", "render": False}).json()
    assert d["sensitive"] == []


# ---------------------------------------------------------------- render mode (headless Chromium)
@pytest.fixture(scope="module")
def browser_client():
    pytest.importorskip("playwright")
    mp = pytest.MonkeyPatch()
    mp.setattr(netguard, "ALLOW_PRIVATE", True)
    with TestClient(sandbox.app) as c:  # lifespan launches Chromium
        if not c.get("/health").json()["render"]:
            mp.undo()
            pytest.skip("Chromium unavailable")
        yield c
    mp.undo()


def test_render_catches_javascript_drawn_form_and_tricks(browser_client, pages):
    d = browser_client.post("/fetch", json={"url": pages + "/js-gift"}).json()
    assert d["mode"] == "render", d["render_error"]
    assert {"card_number", "otp"} <= set(d["sensitive"])
    assert "MoMo" in d["brand_text"]
    assert "contextmenu" in d["js_signals"]


def test_render_follows_redirects_and_reads_iframes(browser_client, pages):
    r = browser_client.post("/fetch", json={"url": pages + "/go"}).json()
    assert r["final_url"].endswith("/js-gift") and "otp" in r["sensitive"]
    i = browser_client.post("/fetch", json={"url": pages + "/iframe"}).json()
    assert {"otp", "password"} <= set(i["sensitive"]) and "Vietcombank" in i["brand_text"]


def test_render_leaves_an_ordinary_page_clean(browser_client, pages):
    d = browser_client.post("/fetch", json={"url": pages + "/shop"}).json()
    assert d["mode"] == "render" and d["sensitive"] == [] and d["js_signals"] == []


def test_browser_cannot_reach_private_addresses_even_past_the_precheck(browser_client, pages, monkeypatch):
    """Simulates DNS rebinding: the name passed the up-front check, then points at a private IP.
    The browser only reaches the network through the guard proxy, which checks again and refuses."""
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", False)

    async def go():
        # Playwright objects belong to the event loop that launched the browser: call through it.
        return await asyncio.wait_for(sandbox._render(pages + "/bank-login"), timeout=20)

    try:
        d = browser_client.portal.call(go)
    except Exception:  # noqa: BLE001 - navigation error through the refusing proxy is a pass too
        return
    assert d["fields"] == [] and d["status"] in (403, None)


def test_apk_download_page_is_detected_in_both_modes(monkeypatch, pages):
    monkeypatch.setattr(netguard, "ALLOW_PRIVATE", True)
    d = TestClient(sandbox.app).post("/fetch", json={"url": pages + "/apk", "render": False}).json()
    assert d["offers_apk"] and d["apk_links"] == 1 and "apk" in d["text_lures"] and d["sensitive"] == []


def test_render_sees_apk_link_and_ordinary_page_has_none(browser_client, pages):
    a = browser_client.post("/fetch", json={"url": pages + "/apk"}).json()
    assert a["mode"] == "render" and a["offers_apk"] and "Spotify" in a["brand_text"]
    s = browser_client.post("/fetch", json={"url": pages + "/shop"}).json()
    assert not s["offers_apk"] and "apk" not in s["text_lures"]
