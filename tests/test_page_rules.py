"""Page-inspection rules and their wiring in url_intel. No network: the sandbox call is faked."""
import asyncio

import pytest

from api.modules import url_intel
from api.modules.crosscheck import rules
from api.modules.ingest import normalize_url
from api.schemas import CheckContext, PageFacts
from api.settings import load_yaml

W = load_yaml("weights.yaml")


def _page(**kw) -> PageFacts:
    base = dict(mode="render", final_url="http://thong-bao.example.top/x", final_host="thong-bao.example.top",
                final_domain="example.top", redirect_domains=["example.top"])
    return PageFacts(**{**base, **kw})


def _ctx(url="http://thong-bao.example.top/x", page=None, official_owner=None) -> CheckContext:
    u = normalize_url(url)
    u.page, u.official_owner = page, official_owner
    return CheckContext(message_text="xem thông báo", urls=[u])


def _fired(ctx) -> dict:
    rules.run(ctx, W, {"url"})
    return {f.rule: f for f in ctx.mismatch_findings if f.rule.startswith("PAGE_")}


def test_every_page_rule_has_a_weight_and_a_verification_step():
    steps = load_yaml("verification_steps_vi.yaml")
    for r in rules.PAGE_RULES:
        assert r in W and W[r] > 0, r            # page evidence only ever adds risk
        assert r in steps, r


def test_page_rules_are_in_the_url_family_so_the_eval_arms_see_them():
    assert rules.PAGE_RULES <= set(rules.URL_RULES)
    from eval.run import ARM_RULES
    assert rules.PAGE_RULES <= set(ARM_RULES["crosscheck"]) and rules.PAGE_RULES <= set(ARM_RULES["url_only"])


def test_payment_secrets_on_unregistered_domain_is_danger_by_itself():
    """The brief: a link can look harmless while the page asks for card/OTP; then the risk must be high."""
    f = _fired(_ctx(page=_page(sensitive=["card_number", "otp"], num_inputs=3)))
    assert f["PAGE_ASKS_PAYMENT_SECRETS"].weight >= load_yaml("thresholds.yaml")["danger"]
    assert "số thẻ" in f["PAGE_ASKS_PAYMENT_SECRETS"].detail_vi and "[.]" in f["PAGE_ASKS_PAYMENT_SECRETS"].detail_vi


def test_fake_brand_page_names_the_org_and_its_real_domain():
    f = _fired(_ctx(page=_page(sensitive=["password", "otp"], brand_text="Vietcombank - Đăng nhập", num_inputs=2)))
    assert "Vietcombank" in f["PAGE_BRAND_MISMATCH"].detail_vi
    assert "vietcombank.com.vn" in f["PAGE_BRAND_MISMATCH"].detail_vi


def test_brand_named_without_any_sensitive_request_is_not_a_fake_brand():
    """A news page with "Vietcombank" in its headline and a search box is not impersonation."""
    f = _fired(_ctx(page=_page(sensitive=[], brand_text="Vietcombank tăng lãi suất", num_inputs=1)))
    assert f == {}


def test_page_on_an_official_domain_never_fires():
    """The real bank login has a password box too."""
    ctx = _ctx("https://vcbdigibank.vietcombank.com.vn/login",
               page=_page(sensitive=["password", "otp"], brand_text="Vietcombank"), official_owner="vietcombank")
    assert _fired(ctx) == {}


def test_short_link_landing_on_an_official_domain_says_nothing_about_the_page():
    p = _page(final_url="https://momo.vn/x", final_host="momo.vn", final_domain="momo.vn",
              redirect_domains=["bit.ly", "momo.vn"], sensitive=["password"])
    assert _fired(_ctx("https://bit.ly/abc", page=p)) == {}


def test_offsite_form_and_offsite_redirect():
    p = _page(final_url="http://login.other.xyz/", final_host="login.other.xyz", final_domain="other.xyz",
              redirect_domains=["example.top", "other.xyz"], sensitive=["password"], form_domains=["collector.example"])
    f = _fired(_ctx(page=p))
    assert "collector[.]example" in f["PAGE_FORM_POSTS_OFFSITE"].detail_vi
    assert "PAGE_REDIRECT_OFFSITE" in f


# ---------------------------------------------------------------- url_intel wiring
def _run_intel(monkeypatch, fake):
    monkeypatch.setattr(url_intel.settings, "sandbox_url", "http://sandbox.test")
    monkeypatch.setattr(url_intel, "sandbox_fetch", fake)

    async def no_age(_):
        return None
    monkeypatch.setattr(url_intel, "domain_age_days", no_age)
    ctx = _ctx()
    asyncio.run(url_intel.run(ctx, use_live=True))
    return ctx


@pytest.mark.parametrize("err,phrase", [("unreachable", "không phản hồi"), ("refused", "mạng nội bộ"),
                                        ("dns", "không còn tồn tại"), ("port", "cổng"),
                                        ("site error (500)", "không tải được")])
def test_a_page_that_could_not_be_opened_is_unknown_never_safe(monkeypatch, err, phrase):
    async def fail(u):
        return None, err
    ctx = _run_intel(monkeypatch, fail)
    assert ctx.urls[0].page is None
    assert any("chưa mở thử được trang" in n and phrase in n for n in ctx.unverified)
    assert _fired(ctx) == {}


def test_opened_page_is_attached_and_static_mode_is_disclosed(monkeypatch):
    async def ok(u):
        return {"mode": "static", "final_url": "http://thong-bao.example.top/x", "redirect_hosts": ["thong-bao.example.top"],
                "sensitive": ["otp"], "field_categories": ["otp"], "num_inputs": 1, "form_actions": ["evil.example"],
                "brand_text": "MoMo", "js_signals": [], "dialogs": 0}, None
    ctx = _run_intel(monkeypatch, ok)
    p = ctx.urls[0].page
    assert p.final_domain == "example.top" and p.form_domains == ["evil.example"] and ctx.urls[0].has_otp_field
    assert any("chưa chạy JavaScript" in n for n in ctx.unverified)


def test_known_phishing_links_are_not_opened(monkeypatch):
    """The verdict is already decided; a visit would only tell the scammer the link is live."""
    called = []

    async def spy(u):
        called.append(u)
        return None, None

    async def no_age(_):
        return None
    monkeypatch.setattr(url_intel.settings, "sandbox_url", "http://sandbox.test")
    monkeypatch.setattr(url_intel, "sandbox_fetch", spy)
    monkeypatch.setattr(url_intel, "domain_age_days", no_age)
    monkeypatch.setattr(url_intel, "reputation_sources", lambda: [])  # no source can overwrite the verdict
    ctx = _ctx()
    ctx.urls[0].blocklist_verdict = "phishing"
    asyncio.run(url_intel._enrich(ctx.urls[0], ctx, True))
    assert called == []


def test_a_redirect_alone_is_not_evidence():
    """Regression: openphish.com/feed.txt redirects to githubusercontent.com and was flagged."""
    p = _page(final_url="https://raw.githubusercontent.com/x/feed.txt", final_host="raw.githubusercontent.com",
              final_domain="githubusercontent.com", redirect_domains=["openphish.com", "githubusercontent.com"],
              sensitive=[], num_inputs=0)
    assert _fired(_ctx("https://openphish.com/feed.txt", page=p)) == {}


# ---------------------------------------------------------------- APK installs
def test_real_spotify_mod_apk_page_from_openphish_is_danger_even_as_a_bare_link():
    """Replays the sandbox output for https://spotifypremiumm.com.in/ (OpenPhish, 2026-12) through the API.

    It is not a password/card page, it is a "Spotify Premium MOD APK" download page: only an email box,
    so the sensitive-data rules correctly stay quiet. It was scored 0. Brand + APK push must catch it."""
    seen = {"mode": "render", "final_url": "https://spotifypremiumm.com.in/", "status": 200,
            "title": "Spotify Premium MOD APK Latest Version Download for Android 2026 - Spotify",
            "redirect_hosts": ["spotifypremiumm.com.in"],
            "brand_text": "Spotify Premium MOD APK Latest Version Download for Android 2026 - Spotify | Spotify | "
                          "Features of Spotify Premium Mod APK | Spotify Premium Logo",
            "field_categories": ["email"], "text_asks": [], "text_lures": ["apk"], "sensitive": [],
            "num_inputs": 4, "form_actions": ["spotifypremiumm.com.in"], "js_signals": [], "dialogs": 0,
            "offers_apk": False, "apk_links": 0}
    ctx = CheckContext(urls=[normalize_url("https://spotifypremiumm.com.in/")])
    ctx.urls[0].page = url_intel._page_facts(seen)
    rules.run(ctx, W, {"url"})
    fired = {f.rule: f for f in ctx.mismatch_findings}
    assert "PAGE_BRAND_MISMATCH" in fired and "APK" in fired["PAGE_BRAND_MISMATCH"].detail_vi
    assert sum(f.weight for f in ctx.mismatch_findings) >= load_yaml("thresholds.yaml")["danger"]


def test_a_direct_apk_download_on_an_unregistered_domain_fires():
    f = _fired(_ctx(page=_page(offers_apk=True, apk_links=1)))
    assert ".apk" in f["PAGE_OFFERS_APK"].detail_vi


def test_merely_talking_about_apks_without_a_brand_is_not_evidence():
    """A tech blog article about APKs on an unknown domain: no install link, no brand, no data request."""
    assert _fired(_ctx(page=_page(text_lures=["apk"], brand_text="Cách kiểm tra file APK an toàn", num_inputs=1))) == {}


def test_official_app_download_page_is_not_flagged():
    ctx = _ctx("https://momo.vn/tai-app", page=_page(offers_apk=True, apk_links=1, brand_text="MoMo"),
               official_owner="momo")
    assert _fired(ctx) == {}


def test_sandbox_refusal_reason_is_mapped_from_its_detail(monkeypatch):
    """Regression: a dead domain ("dns failure") was reported as "blocked: points to the internal network"."""
    import httpx

    class R:
        def __init__(self, detail):
            self.status_code, self.headers, self._d = 422, {"content-type": "application/json"}, {"detail": detail}

        def json(self):
            return self._d

    for detail, want in (("dns failure", "dns"), ("non-public address refused", "refused"), ("port 22 not allowed", "port")):
        class C:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, d=detail, **k):
                return R(d)
        monkeypatch.setattr(url_intel.settings, "sandbox_url", "http://sandbox.test")
        monkeypatch.setattr(httpx, "AsyncClient", C)
        monkeypatch.setattr(url_intel.cache, "get", lambda k: None)
        assert asyncio.run(url_intel.sandbox_fetch(normalize_url("http://dead.example.top/"))) == (None, want)


# ---------------------------------------------------------------- bare link to step one of a multi-step kit
def test_title_brand_with_phone_box_and_lure_is_impersonation():
    """Step one of a MoMo gift kit asks only for a phone number; the OTP comes on step two."""
    f = _fired(_ctx(page=_page(title="MoMo - Nhận quà tri ân", brand_text="MoMo - Nhận quà tri ân",
                               field_categories=["phone"], text_lures=["reward"], num_inputs=1)))
    assert "MoMo" in f["PAGE_IMPERSONATES"].detail_vi and "momo.vn" in f["PAGE_IMPERSONATES"].detail_vi


def test_news_page_naming_a_bank_with_a_search_box_is_not_impersonation():
    f = _fired(_ctx(page=_page(title="Vietcombank tăng lãi suất tiết kiệm", brand_text="Vietcombank tăng lãi suất",
                               field_categories=[], num_inputs=1)))
    assert "PAGE_IMPERSONATES" not in f


def test_impersonation_never_fires_on_the_real_domain():
    f = _fired(_ctx(url="https://momo.vn/qua", official_owner="momo",
                    page=_page(title="MoMo - Nhận quà", field_categories=["phone"], text_lures=["reward"], num_inputs=1)))
    assert "PAGE_IMPERSONATES" not in f


def test_bare_link_to_step_one_kit_on_free_host_is_danger():
    from api import orchestrator
    from api.modules import verdict
    u = normalize_url("https://qua-tri-an-2026.pages.dev/")
    u.page = _page(final_url=u.normalized, final_host=u.host, final_domain=u.registrable_domain,
                   title="MoMo - Nhận quà tri ân", field_categories=["phone"], text_lures=["reward"], num_inputs=1)
    ctx = CheckContext(urls=[u])
    rules.run(ctx, W, {"url", "claim", "cross"})
    score = min(1.0, sum(f.weight for f in ctx.mismatch_findings))
    v = verdict.assemble(ctx, score)
    assert v.risk_level == "danger" and "MoMo" in v.verification_step


def test_host_phishing_warning_page_is_danger():
    """Seen live: a random-named pages.dev site answered 403 "Suspected Phishing | Cloudflare"."""
    f = _fired(_ctx(page=_page(status=403, title="Suspected Phishing | Cloudflare",
                               brand_text="Suspected Phishing | Cloudflare | Suspected Phishing")))
    assert f["PAGE_HOST_FLAGGED"].weight >= load_yaml("thresholds.yaml")["danger"]


def test_article_about_phishing_is_not_a_host_warning():
    f = _fired(_ctx(page=_page(status=200, title="Suspected phishing: how to spot a deceptive site")))
    assert "PAGE_HOST_FLAGGED" not in f
