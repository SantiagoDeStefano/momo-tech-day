import asyncio
import base64
import io
import subprocess

import pytest
import qrcode
from fastapi.testclient import TestClient
from PIL import Image

from api import orchestrator
from api.main import app
from api.modules import ocr
from api.modules.ingest import extract_urls
from api.modules.vietqr import parse_vietqr
from api.registry import get_registry
from api.textnorm import defang


def run(text=None, image=None, arm="crosscheck"):
    inputs = []
    if text:
        inputs.append({"type": "text", "value": text})
    if image:
        inputs.append({"type": "image", "value": image})
    return asyncio.run(orchestrator.run(inputs, orchestrator.ARMS[arm], live=False, use_llm=False))


def qr_b64(data: str) -> str:
    buf = io.BytesIO()
    qrcode.make(data).save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


def test_local_ocr_checks_sms_screenshot_without_llm(monkeypatch):
    sms = "VNPost: Đơn hàng đang chờ giao. Xác nhận địa chỉ tại vnpost-giaohang.xyz"

    def recognize(args, **kwargs):
        assert args == ["tesseract", "stdin", "stdout", "-l", "vie+eng", "--psm", "11", "tsv"]
        assert kwargs["input"].startswith(b"\x89PNG")
        output = "\n".join(
            f"5\t1\t1\t1\t1\t{i}\t0\t0\t0\t0\t95\t{word}" for i, word in enumerate(sms.split(), start=1)
        )
        return subprocess.CompletedProcess(args, 0, stdout=output.encode("utf-8"))

    monkeypatch.setattr(ocr.shutil, "which", lambda name: "tesseract")
    monkeypatch.setattr(ocr.subprocess, "run", recognize)
    buf = io.BytesIO()
    Image.new("RGB", (500, 200), "white").save(buf, format="PNG")
    image = base64.b64encode(buf.getvalue()).decode()
    result = run(image=image)

    assert result.risk_level == run(text=sms).risk_level == "danger"
    assert "ORG_DOMAIN_MISMATCH" in {finding.rule for finding in result.findings}
    assert result.defanged_urls == ["hxxp://vnpost-giaohang[.]xyz"]


def test_topup_reward_warning_does_not_use_an_uncertain_ocr_url(monkeypatch):
    speech = "Li xi tien mat, nhan ngay moi ngay! Tham gia nhan ngay hang ngan phan qua hap dan. Nap dau"
    rows = [
        f"5\t1\t1\t1\t1\t{i}\t0\t0\t0\t0\t95\t{word}" for i, word in enumerate(speech.split(), start=1)
    ]
    rows.extend([
        "5\t1\t1\t1\t2\t1\t0\t0\t0\t0\t95\tthuong",
        "5\t1\t1\t1\t3\t1\t0\t0\t0\t0\t75.96\twakvf.example.com",
    ])

    class TestOCR:
        async def read(self, _image):
            return ocr._from_tesseract_tsv("\n".join(rows))

    monkeypatch.setattr("api.modules.ingest.get_ocr_backend", lambda **kwargs: TestOCR())
    buf = io.BytesIO()
    Image.new("RGB", (500, 200), "white").save(buf, format="PNG")
    result = run(image=base64.b64encode(buf.getvalue()).decode())
    assert result.risk_level in ("caution", "danger")
    assert "FEE_TO_RECEIVE" in {finding.rule for finding in result.findings}
    assert result.defanged_urls == []
    assert "chưa đọc chắc đường dẫn" in result.follow_up_question


def test_url_extraction_refangs_and_normalises():
    urls = extract_urls("xem tai hxxps://ghn-vn[.]top/pay?utm_source=x&id=1 hoac VIETCOMBANK.com.vn nhe")
    assert [u.registrable_domain for u in urls] == ["ghn-vn.top", "vietcombank.com.vn"]
    assert "utm_source" not in urls[0].normalized and "id=1" in urls[0].normalized


def test_homoglyph_domain_detected():
    u = extract_urls("https://vietcоmbank.com.vn/login")[0]  # Cyrillic 'о'
    assert u.homoglyph and u.host == "vietcombank.com.vn"


def test_registry_ownership_and_gov_suffix():
    reg = get_registry()
    assert reg.owner_of("www.ghn.vn", "ghn.vn").id == "ghn"
    assert reg.official_match("gov_generic", "ubnd.hanoi.gov.vn", "hanoi.gov.vn") is True
    assert reg.official_match("vietcombank", "vcb-secure.top", "vcb-secure.top") is False


def test_sender_resolution_prefers_first_mention():
    assert get_registry().resolve_org("Tín Nhiệm Mạng: tài khoản định danh điện tử cần cập nhật").id == "tinnhiemmang"


def test_mobifone_offers_on_green_sm_domain_are_partner_links():
    result = run("MobiFone và Green SM: Nhận quà tặng chuyến đi, tải app tại https://vn.greensm.com/uu-dai")
    assert result.risk_level == "likely_safe"
    rules = {f.rule for f in result.findings}
    assert "PARTNER_DOMAIN" in rules
    assert "ORG_DOMAIN_MISMATCH" not in rules

    assert "ORG_DOMAIN_MISMATCH" in {f.rule for f in run(
        "MobiFone: Tải app tại https://vn.greensm.com/uu-dai").findings}
    assert "ORG_DOMAIN_MISMATCH" in {f.rule for f in run(
        "MobiFone và Green SM: Nhập thông tin thẻ tại https://vn.greensm.com/uu-dai").findings}


def test_mobifone_money_official_domain_and_lookalike():
    sms = "MobiFone Money: Có cơ hội trúng thưởng Vietlott. Tải app tại https://{host}/tai-ve"
    official = run(sms.format(host="mobifonemoney.vn"))
    assert official.risk_level == "likely_safe"
    assert "OFFICIAL_DOMAIN_MATCH" in {f.rule for f in official.findings}
    assert "ORG_DOMAIN_MISMATCH" not in {f.rule for f in official.findings}
    assert "REWARD_LINK" not in {f.rule for f in official.findings}

    lookalike = run(sms.format(host="mobifonemoney-uu-dai.xyz"))
    assert lookalike.risk_level == "danger"
    assert "ORG_DOMAIN_MISMATCH" in {f.rule for f in lookalike.findings}


def test_cellphones_short_link_considers_the_unverified_destination():
    result = run("CellphoneS: Tham gia khảo sát nhận voucher tại https://go.cps.onl/demo")
    assert result.risk_level == "caution"
    assert {f.rule for f in result.findings} == {"KNOWN_SHORT_LINK"}
    assert result.defanged_urls == ["hxxps://go[.]cps[.]onl/demo"]

    result = run("CellphoneS: Nhập thông tin thẻ để nhận quà tại https://go.cps.onl/demo")
    assert "CREDENTIALS_ON_EXTERNAL" in {f.rule for f in result.findings}
    assert result.risk_level == "danger"


def test_lookalike_scam_is_danger_with_grounded_evidence():
    v = run("[Giao Hàng Nhanh] Đơn hàng bị giữ, thanh toán phí giao lại 15.000đ tại ghn-vn.top/pay trong 24h")
    assert v.risk_level == "danger"
    rules = {f.rule for f in v.findings}
    assert "ORG_DOMAIN_MISMATCH" in rules
    assert all("ghn-vn.top" not in e.text_vi for e in v.evidence), "flagged domains must be defanged"
    assert v.defanged_urls == ["hxxp://ghn-vn[.]top/pay"]


def test_mismatch_without_brand_token_still_caught():
    v = run("Vietcombank thông báo: tài khoản sẽ bị khoá. Xác thực ngay tại https://secure-update24.online/login")
    assert v.risk_level == "danger" and "ORG_DOMAIN_MISMATCH" in {f.rule for f in v.findings}
    assert run("Vietcombank thông báo: tài khoản sẽ bị khoá. Xác thực ngay tại https://secure-update24.online/login",
               arm="url_only").risk_level != "danger"


def test_otp_warning_is_not_a_request():
    v = run("Vietcombank: Quý khách tuyệt đối không cung cấp mã OTP cho bất kỳ ai. Chi tiết tại https://vietcombank.com.vn")
    assert v.risk_level == "likely_safe"


def test_otp_in_chat_on_legit_link_flagged():
    v = run("Nhân viên MoMo đây ạ, bạn xem hướng dẫn tại https://momo.vn rồi đọc giúp mình mã OTP nhé")
    assert v.risk_level in ("danger", "caution") and "OTP_IN_CHAT" in {f.rule for f in v.findings}


def test_link_and_qr_give_same_verdict():
    text = "Shopee: Bạn trúng thưởng! Nhận quà, nộp phí vận chuyển 99k tại "
    a = run(text + "https://shopee-qua-tang.xyz/nhan")
    b = run(text + "(quét mã QR)", image=qr_b64("https://shopee-qua-tang.xyz/nhan"))
    assert a.risk_level == b.risk_level == "danger"


def test_qr_only_asks_follow_up():
    v = run(image=qr_b64("https://example-unknown-site.com/x"))
    assert v.risk_level == "insufficient" and v.follow_up_question


def test_bare_link_text_asks_follow_up():
    # a link pasted as plain text must behave like the same link sent as url/QR
    v = run("https://example-unknown-site.com/x")
    assert v.risk_level == "insufficient" and v.follow_up_question
    for url in ("https://example-unknown-site.com/x", "https://shopee-qua-tang.xyz/nhan"):
        a, b = run(url), run(image=qr_b64(url))
        assert a.risk_level == b.risk_level, url


def test_polite_payment_scam_naming_no_org_is_not_safe():
    # a polite scam that names no organisation used to score 0.15 and be shown as "likely safe"
    msg = ("Anh/chị vui lòng xác nhận khoản thanh toán 2.350.000đ tại đường dẫn sau trong hôm nay "
           "để tránh bị khoá thẻ: {}")
    for url in ("https://secure-verify24.online/login", "https://secure-verify24.com/login"):
        assert run(msg.format(url)).risk_level != "likely_safe", url
    # urgency + an unknown link is enough even when no action word is recognised
    v = run("Quý khách vui lòng truy cập đường dẫn sau ngay lập tức, trong 2 giờ nữa tài khoản sẽ bị khoá: https://dich-vu-24h.com/x")
    assert v.risk_level in ("caution", "danger") and any(f.rule == "URGENT_UNKNOWN_LINK" for f in v.findings)
    # a relaxed message with an unknown link stays safe
    assert run("Ê đọc bài này https://vnexpress.net/a.html").risk_level == "likely_safe"


def test_scb_official_vs_lookalike():
    # SCB published look-alike domains such as scb.vn-eg.top (VnExpress, 22/8/2022); the real one is scb.com.vn
    msg = "SCB thông báo: tài khoản của quý khách bị khoá, vui lòng đăng nhập tại https://{} để xác thực."
    fake = run(msg.format("scb.vn-qq.top"))  # not in the blocklist: must be caught by the cross-check itself
    assert fake.risk_level == "danger"
    assert any(f.rule == "ORG_DOMAIN_MISMATCH" for f in fake.findings)
    assert run(msg.format("scb.com.vn")).risk_level == "likely_safe"


def test_vietqr_parse():
    payload = "00020101021238570010A00000072701270006970436011312345678901230208QRIBFTTA5303704540550000" \
              "5802VN62150811chuyen tien6304ABCD"
    tr = parse_vietqr(payload)
    assert tr.bank_bin == "970436" and tr.account == "1234567890123" and tr.amount == "50000"


def test_defang():
    assert defang("https://a.b.c/x.y") == "hxxps://a[.]b[.]c/x.y"


def test_api_contract():
    c = TestClient(app)
    assert c.get("/v1/health").json()["ok"]
    r = c.post("/v1/check", json={"inputs": [{"type": "text", "value": "Ê đọc bài này https://vnexpress.net/a.html"}]})
    assert r.status_code == 200
    body = r.json()
    assert set(body) >= {"risk_level", "score", "evidence", "verification_step", "unverified", "follow_up_question"}
    assert c.post("/v1/check", json={"inputs": []}).status_code == 422


@pytest.mark.parametrize("arm", ["url_only", "union_no_cross", "crosscheck"])
def test_eval_derived_arm_scores_match_orchestrator(arm):
    """eval/run.py derives arm scores from one full run; check that equals running the arm itself."""
    from eval.run import ARM_RULES, score
    from api.settings import load_yaml
    w = load_yaml("weights.yaml")
    text = "VPBank: tài khoản bị khoá, đăng nhập vpbank-xacthuc.top ngay trong 2h để mở khoá"
    full = run(text)
    direct = run(text, arm=arm)
    assert abs(score([f.rule for f in full.findings], w, ARM_RULES[arm]) - direct.score) < 1e-9


def test_foreign_brand_impersonation_is_caught_and_the_real_brand_is_not():
    """Hand-tested miss: the registry was Vietnamese-only, so a fake Spotify renewal link scored "likely safe"."""
    fake = run("Tài khoản Spotify của bạn sắp hết hạn, gia hạn Premium tại https://spotifypremiumm.com.in/")
    assert fake.risk_level == "danger"
    assert {"ORG_DOMAIN_MISMATCH", "BRAND_LOOKALIKE"} <= {f.rule for f in fake.findings}
    real = run("Spotify: gói Premium của bạn đã gia hạn. Quản lý tại https://www.spotify.com/account")
    assert real.risk_level == "likely_safe"


# ---------------------------------------------------------------- shared hosting platforms
def test_a_site_on_a_shared_platform_is_its_own_domain():
    """x.pages.dev belongs to whoever made it, not to "pages.dev" (verdicts said "the real domain is pages.dev")."""
    from api.modules.ingest import normalize_url
    assert normalize_url("http://netflix-angular.pages.dev/").registrable_domain == "netflix-angular.pages.dev"
    assert normalize_url("https://x.github.io/a").registrable_domain == "x.github.io"
    assert normalize_url("https://www.vietcombank.com.vn/").registrable_domain == "vietcombank.com.vn"


def test_blocklist_never_lists_a_whole_hosting_platform():
    """Regression: github.io, vercel.app, netlify.app, workers.dev, amazonaws.com... were blocklisted wholesale,
    so every legitimate site on them was "known phishing" (danger 100)."""
    from pathlib import Path
    import tldextract
    priv = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
    p = Path(__file__).resolve().parent.parent / "api/config/blocklist_snapshot.txt"
    entries = [l.strip() for l in p.read_text().splitlines() if l.strip() and not l.startswith("#")]
    platforms = [e for e in entries if priv(e).suffix == e and "." in e]
    assert not [e for e in platforms if e in ("github.io", "vercel.app", "netlify.app", "workers.dev", "pages.dev",
                                               "amazonaws.com", "fastly.net", "herokuapp.com", "web.app")], platforms


@pytest.mark.parametrize("text", ["Xem dự án của mình nè https://react-docs.vercel.app/",
                                  "Tài liệu ở đây https://my-team.github.io/handbook",
                                  "File báo cáo: https://bao-cao-2026.s3.amazonaws.com/q3.pdf"])
def test_legitimate_sites_on_shared_platforms_are_not_known_phishing(text):
    v = run(text)
    assert "BLOCKLISTED" not in {f.rule for f in v.findings} and v.risk_level != "danger"


def test_brand_on_free_hosting_is_danger_and_names_the_real_site():
    v = run("http://netflix-angular.pages.dev/")
    assert v.risk_level == "danger"
    assert {"BRAND_LOOKALIKE", "FREE_HOSTING"} <= {f.rule for f in v.findings}
    assert any("netflix-angular[.]pages[.]dev" in e.text_vi for e in v.evidence)


def test_bare_link_that_already_scores_caution_shows_caution_and_still_asks_for_the_message():
    """Regression: "65/100" was shown next to "Chưa đủ thông tin"."""
    from api.modules import verdict
    from api.schemas import CheckContext, Finding
    from api.modules.ingest import normalize_url
    ctx = CheckContext(urls=[normalize_url("http://x.example.top/")],
                       mismatch_findings=[Finding(rule="BRAND_LOOKALIKE", weight=0.45, detail_vi="x")])
    v = verdict.assemble(ctx, 0.45)
    assert v.risk_level == "caution" and v.follow_up_question
    ctx2 = CheckContext(urls=[normalize_url("http://x.example.top/")])
    assert verdict.assemble(ctx2, 0.1).risk_level == "insufficient"


def test_eval_link_only_config_sends_just_the_link():
    from eval.run import to_inputs
    r = {"message_text": "Vietcombank: xác thực tại vcb-x.top", "url": "vcb-x.top", "input_mode": "link", "qr_image_path": None}
    assert to_inputs(r, link_only=True) == [{"type": "text", "value": "vcb-x.top"}]
    assert to_inputs(r)[0]["value"] == r["message_text"]


# ---------------------------------------------------------------- off-topic input / prompt injection
@pytest.mark.parametrize("text", ["how to code a snake game in python?", "Viết giúp mình hàm sắp xếp mảng bằng Java",
                                  "thời tiết hôm nay thế nào"])
def test_off_topic_question_is_not_answered_and_not_called_safe(text):
    v = run(text)
    assert v.risk_level == "insufficient" and "chỉ kiểm tra" in v.follow_up_question


def test_a_real_message_with_a_request_is_still_checked():
    v = run("Vietcombank: Quý khách vui lòng cung cấp mã OTP để hoàn tất xác thực.")
    assert v.risk_level in ("caution", "danger")


@pytest.mark.parametrize("bad", ["```python\nprint('hi')\n```", "def f(): return 1", "Here is the code: import os",
                                 "Sure! The answer is 42.", "x" * 400])
def test_judge_summary_that_is_not_a_short_vietnamese_sentence_is_dropped(bad):
    from api.modules.crosscheck.judge import _plain_summary
    assert not _plain_summary(bad)


def test_judge_summary_normal_sentence_is_kept():
    from api.modules.crosscheck.judge import _plain_summary
    assert _plain_summary("Tin nhắn tự xưng là MoMo nhưng đường link dẫn tới momo-hoantien[.]top, không phải momo.vn.")


@pytest.mark.parametrize("text", [
    "MoMo\n\nĐể giải ngân khoản hoàn 680.000đ, bạn\nvui lòng chuyển trước 49.000đ phí mở\nhồ sơ. Hệ thống chỉ giải ngân sau khi\nnhận phí.",
    "Khoản vay 20 triệu đã được duyệt, vui lòng nộp phí bảo lãnh 500k để giải ngân.",
])
def test_fee_before_payout_is_caught_without_the_llm(text):
    """Regression: OCR of the Slide 6 image scored 0 offline, so the verdict depended on the LLM run (20 vs 80)."""
    v = run(text)
    assert "FEE_TO_RECEIVE" in {f.rule for f in v.findings} and v.risk_level != "likely_safe"
