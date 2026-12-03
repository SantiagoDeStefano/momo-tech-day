"""Deterministic mismatch rules (SPEC §5). Each rule: (ctx, weights) -> list[Finding].

Rule families (used by the eval arms and ablations):
  URL_RULES    need only destination facts            -> url_only arm
  CLAIM_RULES  need only the message claims           -> message side
  CROSS_RULES  need claims AND destination together   -> the novel part
"""
from __future__ import annotations

import re
from typing import Callable

from ...registry import get_registry
from ...schemas import CheckContext, Finding, UrlFacts
from ...textnorm import defang, fold

SUSPICIOUS_TLDS = {
    "top", "xyz", "online", "site", "icu", "club", "vip", "shop", "live", "info", "cc", "buzz", "store",
    "fun", "monster", "rest", "cyou", "sbs", "cfd", "click", "link", "work", "life", "asia", "pro", "tk",
    "ml", "ga", "cf", "gq", "win", "bid", "loan", "today", "support", "help",
}
SENSITIVE = {"provide_otp", "provide_card", "login", "transfer_money", "pay_fee", "install_app"}


def _d(u: UrlFacts) -> str:
    return defang(u.registrable_domain)


def _official_list(org_id: str) -> str:
    org = get_registry().by_id[org_id]
    return ", ".join(org.domains[:2]) if org.domains else "tên miền .gov.vn"


# ---------------------------------------------------------------- page rules (sandbox opened the link)
# What the page itself does, seen by opening it in the isolated sandbox (headless browser when available).
# They belong to the URL family: destination evidence, no message needed. Two invariants:
#   - never on a domain a registered organisation owns (the real bank login has a password box too)
#   - only ever ADD risk. A blank or failed page is "unknown" (see url_intel notes), never "safe",
#     because scam sites often show scanners a harmless page.
# Weights are hand-set, not tuned: the offline eval cannot open pages (most PhishVN sites are dead).
_CAT_VI = {
    "otp": "mã OTP", "card_number": "số thẻ", "card_cvv": "mã CVV", "bank_pin": "mã PIN",
    "card_expiry": "ngày hết hạn thẻ", "national_id": "số CCCD/CMND", "dob": "ngày sinh",
    "bank_account": "số tài khoản", "password": "mật khẩu",
}
_SECRETS = ("otp", "card_number", "card_cvv", "bank_pin")
_PERSONAL = ("national_id", "dob", "bank_account", "card_expiry")
_JS_VI = {"clipboard": "tự ghi vào bộ nhớ tạm", "notify": "xin quyền gửi thông báo", "contextmenu": "chặn chuột phải"}


def _pages(ctx):
    """(url facts, page facts, defanged page domain) for opened pages on domains nobody in the registry owns."""
    reg = get_registry()
    for u in ctx.urls:
        p = u.page
        if p is None or u.official_owner:
            continue
        if p.final_host and reg.owner_of(p.final_host, p.final_domain):
            continue  # e.g. a short link that lands on the real momo.vn: nothing to say about the page
        yield u, p, defang(p.final_domain or u.registrable_domain)


def _how(p) -> str:
    return "mở thử trong môi trường cô lập" + (" (đã chạy JavaScript)" if p.mode == "render" else "")


def _vi(cats) -> str:
    return ", ".join(_CAT_VI[c] for c in cats)


def r_page_asks_secrets(ctx, w):
    for u, p, d in _pages(ctx):
        cats = [c for c in _SECRETS if c in p.sensitive]
        if cats:
            return [Finding(rule="PAGE_ASKS_PAYMENT_SECRETS", weight=w["PAGE_ASKS_PAYMENT_SECRETS"], evidence_type="page",
                            url=u.normalized,
                            detail_vi=f"Khi {_how(p)}, trang {d} đòi bạn nhập {_vi(cats)}. Trang không thuộc tổ chức "
                                      "chính thức nào mà lại hỏi những thông tin này là dấu hiệu lừa đảo rất rõ.")]
    return []


def r_page_asks_personal(ctx, w):
    for u, p, d in _pages(ctx):
        cats = [c for c in _PERSONAL if c in p.sensitive]
        if cats:
            return [Finding(rule="PAGE_ASKS_PERSONAL_INFO", weight=w["PAGE_ASKS_PERSONAL_INFO"], evidence_type="page",
                            url=u.normalized, detail_vi=f"Trang {d} yêu cầu nhập {_vi(cats)}.")]
    return []


def r_page_asks_password(ctx, w):
    for u, p, d in _pages(ctx):
        if "password" in p.sensitive:
            return [Finding(rule="PAGE_ASKS_PASSWORD", weight=w["PAGE_ASKS_PASSWORD"], evidence_type="page",
                            url=u.normalized, detail_vi=f"Trang {d} có ô nhập mật khẩu.")]
    return []


def r_page_brand_mismatch(ctx, w):
    """The page presents itself as a registered organisation but lives on a domain that organisation doesn't own.

    Only when the page also asks for sensitive data or pushes an app install: a news article that names a bank
    in its headline is not a fake bank.
    """
    reg = get_registry()
    for u, p, d in _pages(ctx):
        apk = p.offers_apk or "apk" in p.text_lures
        if not (p.sensitive or apk):
            continue
        org = reg.resolve_org(p.brand_text)
        if org:
            wants = f"đòi nhập {_vi(p.sensitive)}" if p.sensitive else "mời tải bản ứng dụng Android (APK)"
            return [Finding(rule="PAGE_BRAND_MISMATCH", weight=w["PAGE_BRAND_MISMATCH"], evidence_type="page",
                            url=u.normalized,
                            detail_vi=f"Trang {d} tự giới thiệu là {org.name} và {wants}, "
                                      f"nhưng không nằm trên tên miền chính thức của {org.name} ({_official_list(org.id)}).")]
    return []


def r_page_impersonates(ctx, w):
    """The page's own title names a registered organisation, on a domain that organisation doesn't own, and it
    gives the user somewhere to type. Covers a bare link to the first step of a multi-step kit ("Nhập số điện
    thoại để nhận quà MoMo" -> OTP on the next page), which PAGE_BRAND_MISMATCH misses because step one asks
    for nothing sensitive yet. The title only, not headings: a news article about a bank names it in an h1.
    Needs a lure, a login-ish field or a free host too, so a fan page with a search box stays quiet.
    """
    reg = get_registry()
    for u, p, d in _pages(ctx):
        if p.sensitive or p.offers_apk or not p.num_inputs:
            continue  # PAGE_BRAND_MISMATCH speaks for those; nothing to type = nothing to steal yet
        org = reg.resolve_org(p.title)
        if not org:
            continue
        loginish = {"phone", "email", "full_name"} & set(p.field_categories)
        if not (p.text_lures or loginish or _free_host(p.final_host or u.host)):
            continue
        return [Finding(rule="PAGE_IMPERSONATES", weight=w["PAGE_IMPERSONATES"], evidence_type="page",
                        url=u.normalized,
                        detail_vi=f"Trang {d} tự đặt tên là {org.name} và có ô cho người dùng nhập, nhưng không nằm "
                                  f"trên tên miền chính thức của {org.name} ({_official_list(org.id)}). Trang giả thường "
                                  "hỏi số điện thoại trước, rồi đòi mã OTP ở bước sau.")]
    return []


# The host itself has already taken the page down as phishing and shows its own warning instead:
# Cloudflare "Suspected Phishing", Google/Chrome "Deceptive site ahead", similar takedown notices.
# Only on an error status, so an article or a security blog titled "phishing" never counts.
_HOST_FLAGGED = re.compile(r"suspected phishing|deceptive site|phishing (site|warning|page)|reported (as|for) phishing"
                           r"|flagged (as|for) phishing|trang (web )?lua dao")


def r_page_host_flagged(ctx, w):
    for u, p, d in _pages(ctx):
        if p.status and p.status >= 400 and _HOST_FLAGGED.search(fold(f"{p.title} {p.brand_text}")):
            return [Finding(rule="PAGE_HOST_FLAGGED", weight=w["PAGE_HOST_FLAGGED"], evidence_type="page",
                            url=u.normalized,
                            detail_vi=f"Khi mở thử, nhà cung cấp hạ tầng đã chặn trang {d} và hiện cảnh báo "
                                      f"“{p.title[:80]}”: trang này đã bị báo cáo là trang lừa đảo.")]
    return []


def r_page_offers_apk(ctx, w):
    """Installing an .apk from a web page is how the fake VNeID / tax / EVN / bank apps get on phones."""
    for u, p, d in _pages(ctx):
        if p.offers_apk:
            how = "có đường tải file cài đặt Android (.apk)"
            return [Finding(rule="PAGE_OFFERS_APK", weight=w["PAGE_OFFERS_APK"], evidence_type="page", url=u.normalized,
                            detail_vi=f"Trang {d} {how} ngoài Google Play/App Store. App cài theo cách này có thể "
                                      "chiếm quyền điện thoại, đọc tin nhắn OTP và lấy tài khoản ngân hàng.")]
    return []


def r_page_form_offsite(ctx, w):
    for u, p, d in _pages(ctx):
        if not p.sensitive:
            continue
        here = p.final_domain or u.registrable_domain
        away = [f for f in p.form_domains if f and f != here]
        if away:
            return [Finding(rule="PAGE_FORM_POSTS_OFFSITE", weight=w["PAGE_FORM_POSTS_OFFSITE"], evidence_type="page",
                            url=u.normalized,
                            detail_vi=f"Thông tin bạn nhập trên {d} sẽ bị gửi sang một tên miền khác ({defang(away[0])}).")]
    return []


def r_page_redirect_offsite(ctx, w):
    """Only when the page it lands on asks for sensitive data: redirects alone are everyday traffic
    (CDNs, http->https, file hosts; openphish.com/feed.txt itself redirects to githubusercontent.com)."""
    for u, p, d in _pages(ctx):
        hops = [x for x in p.redirect_domains if x]
        if p.sensitive and len(hops) > 1 and hops[-1] != u.registrable_domain:
            return [Finding(rule="PAGE_REDIRECT_OFFSITE", weight=w["PAGE_REDIRECT_OFFSITE"], evidence_type="page",
                            url=u.normalized,
                            detail_vi=f"Link {_d(u)} tự chuyển hướng sang tên miền khác: {d}.")]
    return []


def r_page_js_tricks(ctx, w):
    for u, p, d in _pages(ctx):
        tricks = [_JS_VI[s] for s in p.js_signals if s in _JS_VI] + (["bật hộp thoại cảnh báo"] if p.dialogs else [])
        if tricks:
            return [Finding(rule="PAGE_JS_TRICKS", weight=w["PAGE_JS_TRICKS"], evidence_type="page", url=u.normalized,
                            detail_vi=f"Mã JavaScript của trang {d} {', '.join(tricks)} — thủ thuật hay gặp ở trang lừa đảo.")]
    return []


# ---------------------------------------------------------------- URL-only rules
def r_blocklisted(ctx, w):
    return [Finding(rule="BLOCKLISTED", weight=w["BLOCKLISTED"], evidence_type="blocklist", url=u.normalized,
                    detail_vi=f"Tên miền {_d(u)} nằm trong danh sách lừa đảo đã biết ({', '.join(u.blocklist_sources)}).")
            for u in ctx.urls if u.blocklist_verdict == "phishing"]


def r_new_domain(ctx, w):
    return [Finding(rule="NEW_DOMAIN", weight=w["NEW_DOMAIN"], evidence_type="domain_age", url=u.normalized,
                    detail_vi=f"Tên miền {_d(u)} mới được đăng ký {u.domain_age_days} ngày trước.")
            for u in ctx.urls if u.domain_age_days is not None and u.domain_age_days < 30]


def r_brand_in_subdomain(ctx, w):
    out = []
    reg = get_registry()
    for u in ctx.urls:
        if u.official_owner:
            continue
        outside = (u.subdomain + "/" + u.normalized.split(u.host, 1)[-1]).lower()
        in_reg = {o.id for o in reg.brand_tokens_in(u.registrable_domain)}
        hits = [o for o in reg.brand_tokens_in(outside) if o.id not in in_reg]
        if hits:
            out.append(Finding(rule="BRAND_IN_SUBDOMAIN", weight=w["BRAND_IN_SUBDOMAIN"], evidence_type="domain_mismatch",
                               url=u.normalized,
                               detail_vi=f"Địa chỉ chứa tên \"{hits[0].name}\" ở phần phụ, nhưng tên miền thật là {_d(u)} — không phải của {hits[0].name}."))
    return out


def r_brand_lookalike(ctx, w):
    out = []
    reg = get_registry()
    for u in ctx.urls:
        if u.official_owner:
            continue
        hits = reg.brand_tokens_in(u.registrable_domain)
        if hits:
            out.append(Finding(rule="BRAND_LOOKALIKE", weight=w["BRAND_LOOKALIKE"], evidence_type="domain_mismatch",
                               url=u.normalized,
                               detail_vi=f"Tên miền {_d(u)} nhái tên \"{hits[0].name}\" nhưng không thuộc danh sách tên miền chính thức ({_official_list(hits[0].id)})."))
    return out


def r_homoglyph(ctx, w):
    return [Finding(rule="HOMOGLYPH_DOMAIN", weight=w["HOMOGLYPH_DOMAIN"], evidence_type="domain_mismatch", url=u.normalized,
                    detail_vi=f"Tên miền {_d(u)} dùng ký tự lạ trông giống chữ Latin (giả mạo mặt chữ).")
            for u in ctx.urls if u.homoglyph]


# Free web hosting / site builders: anyone can publish a page there in minutes, no domain purchase, no
# identity check. Banks, wallets and government bodies don't put their login pages on them; scam kits do.
FREE_HOSTING = (
    "pages.dev", "workers.dev", "r2.dev", "vercel.app", "netlify.app", "github.io", "gitlab.io", "web.app",
    "firebaseapp.com", "appspot.com", "herokuapp.com", "onrender.com", "glitch.me", "replit.app", "repl.co",
    "framer.app", "framer.website", "webflow.io", "wixsite.com", "weebly.com", "blogspot.com", "square.site",
    "yolasite.com", "000webhostapp.com", "ondigitalocean.app", "azurewebsites.net", "azurefd.net",
    "surge.sh", "notion.site", "gitbook.io", "ngrok-free.app", "ngrok.io", "trycloudflare.com", "sites.google.com",
    "duckdns.org", "ddns.net",
)


def _free_host(host: str) -> str | None:
    return next((p for p in FREE_HOSTING if host == p or host.endswith("." + p)), None)


def r_free_hosting(ctx, w):
    for u in ctx.urls:
        p = None if u.official_owner else _free_host(u.host)
        if p:
            return [Finding(rule="FREE_HOSTING", weight=w["FREE_HOSTING"], url=u.normalized,
                            detail_vi=f"Trang {_d(u)} nằm trên {defang(p)}, dịch vụ tạo web miễn phí: ai cũng dựng được trong vài "
                                      "phút, không cần mua tên miền. Ngân hàng, ví điện tử và cơ quan nhà nước không dùng địa chỉ như vậy.")]
    return []


def r_suspicious_tld(ctx, w):
    out = []
    for u in ctx.urls:
        tld = u.registrable_domain.rsplit(".", 1)[-1]
        if not u.official_owner and tld in SUSPICIOUS_TLDS:
            out.append(Finding(rule="SUSPICIOUS_TLD", weight=w["SUSPICIOUS_TLD"], url=u.normalized,
                               detail_vi=f"Đuôi .{tld} của {_d(u)} thường bị dùng cho trang lừa đảo."))
    return out


# ---------------------------------------------------------------- claim-only rules
def r_otp_in_chat(ctx, w):
    c = ctx.claims
    if c.requested_action == "provide_otp" and c.requested_channel in ("reply_in_chat", "phone_call"):
        channel_vi = "qua tin nhắn" if c.requested_channel == "reply_in_chat" else "qua điện thoại"
        who = f" (tự xưng {c.claimed_org})" if c.claimed_org else ""
        return [Finding(rule="OTP_IN_CHAT", weight=w["OTP_IN_CHAT"],
                        detail_vi=f"Tin nhắn{who} yêu cầu cung cấp mã OTP {channel_vi}. Tổ chức thật không bao giờ hỏi OTP như vậy.")]
    return []


def r_fee_to_receive(ctx, w):
    c = ctx.claims
    if not ctx.conversation_evidence and len(ctx.image_texts) >= 2 and not ctx.fee_signal_in_one_input:
        return []
    if ctx.conversation_evidence or (c.reward_language and c.requested_action in ("pay_fee", "transfer_money")):
        return [Finding(rule="FEE_TO_RECEIVE", weight=w["FEE_TO_RECEIVE"],
                        detail_vi="Tin nhắn hứa trao thưởng/hoàn tiền nhưng lại đòi bạn trả phí hoặc chuyển tiền trước.")]
    return []


def r_reward_link(ctx, w):
    c = ctx.claims
    if not c.reward_language or not ctx.urls or any(f.rule == "FEE_TO_RECEIVE" for f in ctx.mismatch_findings):
        return []
    # An ordinary voucher from a listed partner or a matching branded short link
    # does not become a scam signal by itself. Other URLs and sensitive requests still count.
    supported_offers = {f.url for f in ctx.mismatch_findings
                        if f.rule == "PARTNER_DOMAIN" or (f.rule == "KNOWN_SHORT_LINK" and c.requested_action == "none")}
    org = get_registry().by_id.get(c.claimed_org_id)
    app_downloads = org.app_download_urls if org and c.requested_action == "install_app" else ()
    if all(u.normalized in supported_offers or u.normalized.rstrip("/") in app_downloads for u in ctx.urls):
        return []
    return [Finding(rule="REWARD_LINK", weight=w["REWARD_LINK"],
                    detail_vi="Tin nhắn dụ bằng quà/thưởng/khoản vay/việc nhẹ lương cao kèm đường link.")]


_ACTION_VI = {
    "provide_otp": "cung cấp mã OTP", "provide_card": "nhập thông tin thẻ", "login": "đăng nhập/xác minh tài khoản",
    "transfer_money": "chuyển tiền", "pay_fee": "trả phí", "install_app": "cài ứng dụng", "update_address": "cập nhật địa chỉ",
}


def r_sensitive_request(ctx, w):
    c = ctx.claims
    if c.requested_action in SENSITIVE:
        return [Finding(rule="SENSITIVE_REQUEST", weight=w["SENSITIVE_REQUEST"],
                        detail_vi=f"Tin nhắn yêu cầu bạn {_ACTION_VI[c.requested_action]}.")]
    return []


def r_urgent(ctx, w):
    c = ctx.claims
    if c.urgency == "high" and c.requested_action != "none":
        return [Finding(rule="URGENT_PRESSURE", weight=w["URGENT_PRESSURE"],
                        detail_vi="Tin nhắn tạo áp lực thời gian (doạ khoá tài khoản, hạn chót gấp).")]
    return []


# ---------------------------------------------------------------- cross-check rules (claim x destination)
def _claimed_url_pairs(ctx):
    c = ctx.claims
    if not c.claimed_org_id:
        return []
    reg = get_registry()
    pairs = []
    for u in ctx.urls:
        u.official_match = reg.official_match(c.claimed_org_id, u.host, u.registrable_domain)
        pairs.append(u)
    return pairs


def r_org_domain_mismatch(ctx, w):
    c = ctx.claims
    reg = get_registry()
    out = []
    for u in _claimed_url_pairs(ctx):
        if u.official_match is False:
            claimed = reg.by_id[c.claimed_org_id]
            owner = reg.by_id.get(u.official_owner)
            if (owner and owner.id in claimed.partners and c.requested_action in ("none", "install_app")
                    and reg.mentions(owner.id, ctx.message_text or "")):
                out.append(Finding(rule="PARTNER_DOMAIN", weight=0, evidence_type="trust", url=u.normalized,
                                   detail_vi=f"{_d(u)} thuộc {owner.name}, đối tác đã công bố hợp tác với {claimed.name}. "
                                             "Tin nhắn có nhắc cả hai bên."))
                ctx.unverified.append("chưa xác minh chương trình ưu đãi trong tin nhắn")
                continue
            tail = f" (đây là tên miền của {owner.name})" if owner else ""
            out.append(Finding(rule="ORG_DOMAIN_MISMATCH", weight=w["ORG_DOMAIN_MISMATCH"], evidence_type="domain_mismatch",
                               url=u.normalized,
                               detail_vi=f"Tin nhắn tự xưng là {c.claimed_org} nhưng đường link dẫn tới {_d(u)}{tail}, "
                                         f"không phải tên miền chính thức của {claimed.name} ({_official_list(c.claimed_org_id)})."))
    return out


def r_credentials_on_external(ctx, w):
    c = ctx.claims
    if c.requested_action not in ("login", "provide_card", "provide_otp"):
        return []
    out = []
    reg = get_registry()
    for u in ctx.urls:
        owner = reg.by_id.get(u.official_owner)
        short_link = owner is not None and u.host in owner.short_link_hosts
        legit = owner is not None and not short_link and (c.claimed_org_id is None or u.official_match is not False)
        if not legit:
            reason = ("link rút gọn chưa xác minh được trang đích" if short_link
                      else "trang chưa xác minh là nơi phù hợp để cung cấp thông tin")
            out.append(Finding(rule="CREDENTIALS_ON_EXTERNAL", weight=w["CREDENTIALS_ON_EXTERNAL"], url=u.normalized,
                               evidence_type="domain_mismatch",
                               detail_vi=f"Bạn bị yêu cầu {_ACTION_VI[c.requested_action]} qua {_d(u)}, {reason}."))
            break
    return out


def r_urgent_unknown_link(ctx, w):
    """No organisation to compare against, but the message hurries you onto a link nobody in the registry owns.

    Without this a polite, keyword-free scam ("confirm your payment today or your card is blocked") that
    names no organisation scores close to zero and would be shown as "likely safe".
    """
    c = ctx.claims
    if c.claimed_org_id or c.urgency != "high" or c.requested_channel != "external_url":
        return []
    for u in ctx.urls:
        if u.official_owner is None:
            return [Finding(rule="URGENT_UNKNOWN_LINK", weight=w["URGENT_UNKNOWN_LINK"], url=u.normalized,
                            evidence_type="domain_mismatch",
                            detail_vi=f"Tin nhắn giục bạn làm gấp qua đường link {_d(u)}, một tên miền không thuộc tổ chức nào trong danh bạ và tin nhắn cũng không nói rõ ai gửi.")]
    return []


def r_official_match(ctx, w):
    c = ctx.claims
    if not c.claimed_org_id or not ctx.urls:
        return []
    org = get_registry().by_id[c.claimed_org_id]
    if all(u.official_match and u.host not in org.short_link_hosts for u in ctx.urls):
        return [Finding(rule="OFFICIAL_DOMAIN_MATCH", weight=w["OFFICIAL_DOMAIN_MATCH"], evidence_type="trust",
                        detail_vi=f"Mọi đường link đều thuộc tên miền chính thức của {org.name}.")]
    return []


def r_known_short_link(ctx, w):
    org = get_registry().by_id.get(ctx.claims.claimed_org_id)
    if org is None:
        return []
    return [Finding(rule="KNOWN_SHORT_LINK", weight=w["KNOWN_SHORT_LINK"], url=u.normalized,
                    detail_vi=f"{defang(u.host)} là tên miền rút gọn được {org.name} sử dụng. "
                              "Chưa xác minh trang đích sau chuyển hướng.")
            for u in ctx.urls if u.host in org.short_link_hosts]


URL_RULES: dict[str, Callable] = {
    "BLOCKLISTED": r_blocklisted, "NEW_DOMAIN": r_new_domain, "BRAND_IN_SUBDOMAIN": r_brand_in_subdomain,
    "BRAND_LOOKALIKE": r_brand_lookalike, "HOMOGLYPH_DOMAIN": r_homoglyph, "SUSPICIOUS_TLD": r_suspicious_tld,
    "FREE_HOSTING": r_free_hosting,  # hand-set weight: no dev record is on a free host, so it cannot be tuned
    **{  # page inspection; hand-set weights, see the comment above r_page_asks_secrets
        "PAGE_ASKS_PAYMENT_SECRETS": r_page_asks_secrets, "PAGE_ASKS_PERSONAL_INFO": r_page_asks_personal,
        "PAGE_ASKS_PASSWORD": r_page_asks_password, "PAGE_BRAND_MISMATCH": r_page_brand_mismatch,
        "PAGE_FORM_POSTS_OFFSITE": r_page_form_offsite, "PAGE_REDIRECT_OFFSITE": r_page_redirect_offsite,
        "PAGE_JS_TRICKS": r_page_js_tricks, "PAGE_OFFERS_APK": r_page_offers_apk,
        "PAGE_IMPERSONATES": r_page_impersonates, "PAGE_HOST_FLAGGED": r_page_host_flagged,
    },
}
PAGE_RULES = frozenset(k for k in URL_RULES if k.startswith("PAGE_"))
CLAIM_RULES: dict[str, Callable] = {
    "OTP_IN_CHAT": r_otp_in_chat, "FEE_TO_RECEIVE": r_fee_to_receive, "REWARD_LINK": r_reward_link,
    "SENSITIVE_REQUEST": r_sensitive_request, "URGENT_PRESSURE": r_urgent,
}
# Order matters: mismatch sets u.official_match, which the next two read.
CROSS_RULES: dict[str, Callable] = {
    "ORG_DOMAIN_MISMATCH": r_org_domain_mismatch, "CREDENTIALS_ON_EXTERNAL": r_credentials_on_external,
    "URGENT_UNKNOWN_LINK": r_urgent_unknown_link, "OFFICIAL_DOMAIN_MATCH": r_official_match,
    "KNOWN_SHORT_LINK": r_known_short_link,
}
ALL_RULES = {**URL_RULES, **CLAIM_RULES, **CROSS_RULES}


def run(ctx: CheckContext, weights: dict, families: set[str], disabled: set[str] = frozenset()) -> None:
    fam = {"url": URL_RULES, "claim": CLAIM_RULES, "cross": CROSS_RULES}
    for name in ("cross", "url", "claim"):  # cross first so official_match is populated
        if name not in families:
            continue
        for rule, fn in fam[name].items():
            if rule in disabled:
                continue
            ctx.mismatch_findings.extend(fn(ctx, weights))
    # one finding per rule — avoid stacking e.g. 3 lookalike links into a huge score
    seen, uniq = set(), []
    for f in ctx.mismatch_findings:
        k = f.rule
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    ctx.mismatch_findings = uniq
