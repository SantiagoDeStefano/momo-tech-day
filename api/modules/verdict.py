"""Verdict assembler (SPEC §7.5)."""
from __future__ import annotations

from ..registry import get_registry
from ..schemas import CheckContext, EvidenceItem, Verdict
from ..settings import load_yaml
from ..textnorm import defang

FOLLOW_UP_QR = "Bạn dán giúp nội dung tin nhắn đi kèm mã QR/đường link này được không? Có nội dung, mình mới đối chiếu được người gửi với địa chỉ thật."
FOLLOW_UP_EMPTY = "Mình chưa thấy tin nhắn, đường link hay mã QR nào. Bạn gửi lại nội dung cần kiểm tra nhé."
FOLLOW_UP_OFF_TOPIC = ("Mình chỉ kiểm tra tin nhắn, đường link, mã QR hoặc ảnh chụp mà bạn nghi là lừa đảo, "
                       "không trả lời câu hỏi khác. Bạn dán nội dung cần kiểm tra nhé.")
FOLLOW_UP_IMAGE = "Mình đã nhận ảnh nhưng chưa đọc được nội dung. Bạn gửi ảnh rõ hơn hoặc dán trực tiếp tin nhắn nhé."
VERIFY_CAMPAIGN = "Tên miền có mẫu giống các địa chỉ từng được báo cáo. Hãy tự vào app hoặc website chính thức để kiểm tra trước khi nhập thông tin."


def aggregate(findings) -> float:
    return max(0.0, min(1.0, sum(f.weight for f in findings)))


def level_for(score: float) -> str:
    th = load_yaml("thresholds.yaml")
    if score >= th["danger"]:
        return "danger"
    if score >= th["caution"]:
        return "caution"
    return "likely_safe"


def _verification_step(ctx: CheckContext, level: str) -> str:
    steps = load_yaml("verification_steps_vi.yaml")
    reg = get_registry()
    org = reg.by_id.get(ctx.claims.claimed_org_id) if ctx.claims.claimed_org_id else None
    positives = sorted((f for f in ctx.mismatch_findings if f.weight > 0), key=lambda f: -f.weight)
    if level == "likely_safe" and any(f.rule == "OFFICIAL_DOMAIN_MATCH" for f in ctx.mismatch_findings):
        key = "OFFICIAL_DOMAIN_MATCH"
    elif positives and level != "likely_safe":
        key = positives[0].rule
    elif ctx.community_reports:
        return "Đường link đã có báo cáo cộng đồng được xác minh. Hãy kiểm tra qua app hoặc website chính thức trước khi làm theo."
    elif any(match.basis == "shared_landing" for match in ctx.campaign_matches):
        return "Các link đã được báo cáo dẫn tới cùng trang này. Hãy tự mở app hoặc website chính thức để kiểm tra."
    elif any(match.basis == "page_content" for match in ctx.campaign_matches):
        return "Trang có nội dung giống các trang lừa đảo đã xác minh. Hãy tự mở app hoặc website chính thức để kiểm tra trước khi nhập thông tin."
    elif ctx.campaign_matches:
        return VERIFY_CAMPAIGN
    else:
        key = "_default"
    if org is None and key in ("PAGE_BRAND_MISMATCH", "PAGE_IMPERSONATES"):
        # Bare link, no message naming anyone: name the organisation the page itself pretends to be.
        org = next((o for u in ctx.urls if u.page and (o := reg.resolve_org(u.page.title) or reg.resolve_org(u.page.brand_text))), None)
    tpl = steps.get(key, steps["_default"])
    return tpl.format(
        org=org.name if org else (ctx.claims.claimed_org or "tổ chức đó"),
        official=(org.domains[0] if org and org.domains else "website chính thức"),
        org_suffix=f" của {org.name}" if org else "",
    )


def _off_topic(ctx: CheckContext, level: str) -> bool:
    c = ctx.claims
    return (level == "likely_safe" and bool(ctx.message_text) and not ctx.urls and not ctx.qr_transfers
            and not ctx.image_count and not ctx.mismatch_findings
            and not (ctx.campaign_matches or ctx.community_reports or ctx.conversation_evidence)
            and c.requested_action == "none" and not c.claimed_org and not c.reward_language)


def assemble(ctx: CheckContext, score: float) -> Verdict:
    reg = get_registry()
    short_links = {f.url: f.weight for f in ctx.mismatch_findings if f.rule == "KNOWN_SHORT_LINK"}
    score = max(score, max(short_links.values(), default=0.0))
    if ctx.campaign_matches or ctx.community_reports or ctx.conversation_evidence:
        score = max(score, load_yaml("thresholds.yaml")["caution"])
    nothing = not ctx.message_text and not ctx.urls and not ctx.qr_transfers
    level = level_for(score)
    follow = None
    if nothing:
        level, follow = "insufficient", FOLLOW_UP_IMAGE if ctx.image_count else FOLLOW_UP_EMPTY
    elif not ctx.message_text and level == "likely_safe" and not (ctx.campaign_matches or ctx.community_reports):
        # A bare link with nothing found yet: ask for the message. A bare link that already scores caution
        # keeps that level (showing "65/100" next to "not enough information" contradicted itself).
        level, follow = "insufficient", FOLLOW_UP_QR
    elif _off_topic(ctx, level):
        # No link, no QR, no money or account request, no organisation, nothing fired: not something to check.
        # Say so instead of "Có vẻ an toàn", which would read like an answer to whatever was asked.
        level, follow = "insufficient", FOLLOW_UP_OFF_TOPIC
    elif not ctx.message_text and level == "caution":
        follow = FOLLOW_UP_QR  # still worth asking: the message may settle it either way
    if ctx.uncertain_image_url:
        follow = "Mình chưa đọc chắc đường dẫn trong ảnh. Bạn có thể sao chép đường dẫn từ SMS rồi dán vào đây mà không mở link."
        if level == "likely_safe":
            level = "insufficient"

    evidence: list[EvidenceItem] = []
    if ctx.judge_text and not ctx.conversation_evidence:
        evidence.append(EvidenceItem(type="summary", text_vi=ctx.judge_text))
    if any(match.basis == "domain_name" for match in ctx.campaign_matches):
        evidence.append(EvidenceItem(type="rule", text_vi="Có tên miền trùng mẫu với các địa chỉ đã được báo cáo trong danh sách lừa đảo."))
    if any(match.basis == "page_content" for match in ctx.campaign_matches):
        evidence.append(EvidenceItem(type="page", text_vi="Trang đích có tiêu đề và yêu cầu nhạy cảm giống các trang lừa đảo đã xác minh."))
    if any(match.basis == "shared_landing" for match in ctx.campaign_matches):
        evidence.append(EvidenceItem(type="page", text_vi="Địa chỉ và nội dung hiển thị của trang đích trùng với trang mà các link lừa đảo đã xác minh dẫn tới."))
    if ctx.community_reports:
        evidence.append(EvidenceItem(type="rule", text_vi="Có đường link trùng với báo cáo đã được xác minh trên PhishTank."))
    for f in sorted(ctx.mismatch_findings, key=lambda f: -abs(f.weight)):
        if ctx.conversation_evidence and (
            f.rule == "FEE_TO_RECEIVE"
            or (f.rule == "SENSITIVE_REQUEST" and ctx.claims.requested_action in ("pay_fee", "transfer_money"))
        ):
            continue  # the screenshot evidence already shows these two signals
        evidence.append(EvidenceItem(type=f.evidence_type, text_vi=f.detail_vi))
    for t in ctx.qr_transfers:
        if t.account:
            evidence.append(EvidenceItem(type="rule", text_vi=(
                f"Mã QR chứa lệnh chuyển khoản tới tài khoản {t.account} (mã ngân hàng {t.bank_bin or '?'})"
                + (f", số tiền {t.amount}đ" if t.amount else "") + ".")))
        else:
            evidence.append(EvidenceItem(type="rule", text_vi="Mã QR chứa dữ liệu chuyển khoản; phần kiểm tra tài khoản nhận chưa nằm trong phạm vi MVP."))
    unverified = list(dict.fromkeys(ctx.unverified))
    if ctx.qr_transfers:
        unverified.append("chưa đối chiếu số tài khoản nhận tiền với danh sách tài khoản lừa đảo")
    if not evidence and level == "likely_safe" and ctx.urls:
        evidence.append(EvidenceItem(type="rule", text_vi="Không phát hiện dấu hiệu bất thường trong các kiểm tra đã chạy."))

    defanged = []
    for u in ctx.urls:
        if u.official_owner is None or u.normalized in short_links:
            defanged.append(defang(u.normalized))
            # make sure no live link leaks through any text field
            unverified = [s.replace(u.registrable_domain, defang(u.registrable_domain)) if "[.]" not in s else s for s in unverified]

    return Verdict(
        risk_level=level, score=round(score, 3), evidence=evidence[:8],
        verification_step=(_verification_step(ctx, level) if level != "insufficient" or not nothing
                           else load_yaml("verification_steps_vi.yaml")["_insufficient"]),
        unverified=unverified, follow_up_question=follow, defanged_urls=defanged,
        campaign_checked=ctx.campaign_checked, campaign_sources=ctx.campaign_sources,
        campaign_matches=ctx.campaign_matches, community_reports=ctx.community_reports,
        conversation_evidence=ctx.conversation_evidence,
        claims=ctx.claims, findings=ctx.mismatch_findings,
    )
