import asyncio
import bz2
import json

from fastapi.testclient import TestClient

from api import orchestrator
from api.main import app
from api.modules import url_intel
from api.modules.community import phishtank_snapshot
from api.settings import settings


def test_new_domain_gets_early_warning_and_defanged_related_domains(monkeypatch):
    snapshot = url_intel.LocalBlocklist({"parcel-check1.com", "parcel-check2.net"})
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: (snapshot,))
    inputs = [{"type": "text", "value": "https://parcel-check3.com"}]

    response = TestClient(app).post("/v1/check", json={"inputs": inputs})
    assert response.status_code == 200
    verdict = response.json()
    assert verdict["risk_level"] == "caution"
    assert verdict["campaign_checked"] is True
    assert verdict["score"] == 0.4
    assert verdict["campaign_matches"] == [{
        "checked_domain": "parcel-check3[.]com",
        "pattern": "parcel-check",
        "basis": "domain_name",
        "related_count": 2,
        "related_domains": ["parcel-check1[.]com", "parcel-check2[.]net"],
    }]
    assert all(f["rule"] != "BLOCKLISTED" for f in verdict["findings"])

    baseline = asyncio.run(orchestrator.run(inputs, live=False, use_llm=False, use_campaigns=False))
    assert baseline.risk_level == "insufficient" and not baseline.campaign_checked and not baseline.campaign_matches


def test_matches_do_not_override_the_blocklist_or_include_input_domain(monkeypatch):
    snapshot = url_intel.LocalBlocklist({"parcel-check1.com", "parcel-check2.net"})
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: (snapshot,))
    inputs = [{"type": "url", "value": "https://parcel-check1.com"}]
    verdict = asyncio.run(orchestrator.run(inputs, live=False, use_llm=False))
    assert verdict.risk_level == "danger"
    assert verdict.campaign_matches[0].related_domains == ["parcel-check2[.]net"]


def test_shared_hosts_single_examples_and_official_domains_do_not_trigger_matches(monkeypatch):
    snapshot = url_intel.LocalBlocklist({
        "parcel-check1.com", "parcel-check2.github.io", "parcel-check3.github.io",
        "tinnhiemmang1.xyz", "tinnhiemmang2.net",
    })
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: (snapshot,))
    for url in ("https://parcel-check4.com", "https://tinnhiemmang.vn"):
        inputs = [{"type": "url", "value": url}]
        verdict = asyncio.run(orchestrator.run(inputs, live=False, use_llm=False))
        assert verdict.risk_level == "insufficient" and verdict.campaign_checked and not verdict.campaign_matches


def test_phishtank_feed_adds_peers_and_flags_only_exact_verified_urls(monkeypatch, tmp_path):
    path = tmp_path / "online-valid.csv.bz2"
    rows = (
        "url,verified,online,verification_time\n"
        "https://parcel-check2.net/login,yes,yes,2026-12-03T07:11:36+00:00\n"
        "https://reported-portal.com/login,yes,yes,2026-12-03T07:11:36+00:00\n"
        "https://unreviewed-site.com/login,no,yes,2026-12-03T07:11:36+00:00\n"
    )
    path.write_bytes(bz2.compress(rows.encode("utf-8")))
    monkeypatch.setattr(settings, "phishtank_feed_path", path)
    snapshot = url_intel.LocalBlocklist({"parcel-check1.com"})
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: (snapshot,))
    assert phishtank_snapshot().hosts == {"parcel-check2.net", "reported-portal.com"}

    inputs = [{"type": "url", "value": "https://parcel-check3.com"}]
    verdict = asyncio.run(orchestrator.run(inputs, live=False, use_llm=False))
    assert verdict.risk_level == "caution"
    assert verdict.campaign_sources == ["Danh sách lưu sẵn", "PhishTank"]
    assert verdict.campaign_matches[0].related_count == 2

    client = TestClient(app)
    for page, reported in (("login", True), ("about", False)):
        result = client.post("/v1/check", json={"inputs": [
            {"type": "url", "value": f"https://reported-portal.com/{page}"}
        ]}).json()
        assert bool(result["community_reports"]) is reported
        assert result["risk_level"] == ("caution" if reported else "insufficient")
        if reported:
            assert result["community_reports"][0] == {
                "defanged_url": "hxxps://reported-portal[.]com/login", "source": "PhishTank",
                "verified_at": "2026-12-03T07:11:36+00:00",
            }


def test_reviewed_page_signals_link_unrelated_domains_without_a_url_report(monkeypatch, tmp_path):
    path = tmp_path / "campaign-pages.json"
    monkeypatch.setattr(settings, "campaign_pages_path", path)
    monkeypatch.setattr(settings, "phishtank_feed_path", tmp_path / "missing.csv.bz2")
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: ())
    page = {
        "mode": "render", "status": 200, "title": "Xác thực tài khoản để mở lại dịch vụ",
        "sensitive": ["otp"], "text_lures": ["account_locked"], "num_inputs": 1,
    }
    first = dict(page, final_url="https://example.net/")
    second = dict(page, final_url="https://example.org/")

    async def sandbox_result(url):
        return dict(page, final_url=url.normalized), None

    monkeypatch.setattr(url_intel, "sandbox_fetch", sandbox_result)
    client = TestClient(app)
    inputs = [{"type": "url", "value": "https://example.com/"}]

    # Repeats from one site, and a reference hosted on an official domain, do not form a cluster.
    path.write_text(json.dumps([first, first, dict(page, final_url="https://momo.vn/")]), encoding="utf-8")
    assert not client.post("/v1/check", json={"inputs": inputs}).json()["campaign_matches"]

    path.write_text(json.dumps([first, second]), encoding="utf-8")
    verdict = client.post("/v1/check", json={"inputs": inputs}).json()
    assert not verdict["community_reports"]
    assert verdict["campaign_sources"] == ["Mẫu trang đã xác minh"]
    assert verdict["risk_level"] in ("caution", "danger")
    assert verdict["campaign_matches"] == [{
        "checked_domain": "example[.]com",
        "related_domains": ["example[.]net", "example[.]org"],
        "related_count": 2, "pattern": "page_content", "basis": "page_content",
    }]

    page["sensitive"] = []
    assert not client.post("/v1/check", json={"inputs": inputs}).json()["campaign_matches"]
    page["sensitive"] = ["otp"]
    page["status"] = 404
    assert not client.post("/v1/check", json={"inputs": inputs}).json()["campaign_matches"]

    offline = asyncio.run(orchestrator.run(inputs, live=False, use_llm=False))
    assert not offline.campaign_matches


def test_shared_landing_matches_two_reported_origins_and_the_rendered_content(monkeypatch, tmp_path):
    path = tmp_path / "campaign-pages.json"
    monkeypatch.setattr(settings, "campaign_pages_path", path)
    monkeypatch.setattr(settings, "phishtank_feed_path", tmp_path / "missing.csv.bz2")
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: ())
    page = {
        "mode": "render", "status": 200, "title": "Refund Portal",
        "final_url": "https://example.com/#/loading/", "content_fingerprint": "a" * 64,
    }
    first = dict(page, reported_url="https://first.cloudfront.net/notice")
    second = dict(page, reported_url="https://second.cloudfront.net/notice")

    async def sandbox_result(url):
        return dict(page), None

    monkeypatch.setattr(url_intel, "sandbox_fetch", sandbox_result)
    client = TestClient(app)
    inputs = [{"type": "url", "value": "https://example.com/"}]

    path.write_text(json.dumps([first, dict(first, reported_url="https://first.cloudfront.net/other")]))
    assert not client.post("/v1/check", json={"inputs": inputs}).json()["campaign_matches"]

    path.write_text(json.dumps([first, second]))
    verdict = client.post("/v1/check", json={"inputs": inputs}).json()
    assert verdict["risk_level"] == "caution"
    assert not verdict["community_reports"]
    assert verdict["campaign_matches"] == [{
        "checked_domain": "example[.]com",
        "related_domains": ["first[.]cloudfront[.]net", "second[.]cloudfront[.]net"],
        "related_count": 2, "pattern": "shared_landing", "basis": "shared_landing",
    }]

    for field, alternate in (("mode", "static"), ("content_fingerprint", "b" * 64),
                             ("final_url", "https://example.com/#/different/")):
        original = page[field]
        page[field] = alternate
        assert not client.post("/v1/check", json={"inputs": inputs}).json()["campaign_matches"]
        page[field] = original
