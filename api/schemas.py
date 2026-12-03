"""Data contracts (SPEC §6)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["danger", "caution", "likely_safe", "insufficient"]
Action = Literal[
    "transfer_money", "provide_otp", "provide_card", "login",
    "install_app", "update_address", "pay_fee", "none",
]
Channel = Literal["external_url", "reply_in_chat", "phone_call", "none"]
Urgency = Literal["low", "medium", "high"]
BlocklistVerdict = Literal["phishing", "clean", "unknown"]


class InputItem(BaseModel):
    type: Literal["text", "url", "image"]
    value: str = Field(max_length=8_000_000)  # base64 image cap ~6MB


class CheckRequest(BaseModel):
    session_id: str = "demo"
    inputs: list[InputItem] = Field(min_length=1, max_length=6)
    locale: str = "vi"


class UrlFacts(BaseModel):
    raw: str
    normalized: str
    host: str
    registrable_domain: str
    subdomain: str = ""
    source: Literal["text", "url", "qr", "ocr"] = "text"
    homoglyph: bool = False
    blocklist_verdict: BlocklistVerdict = "unknown"
    blocklist_sources: list[str] = []
    reputation_checked: list[str] = []
    official_match: bool | None = None       # vs claimed org
    official_owner: str | None = None        # org id that owns this domain, if any
    domain_age_days: int | None = None
    has_login_form: bool | None = None
    has_otp_field: bool | None = None
    fetch_title: str | None = None
    page: "PageFacts | None" = None         # what the sandbox saw when it opened the link (None = not opened)
    page_error: str | None = None


class PageFacts(BaseModel):
    """Derived signals from opening the link in the sandbox. Never the page itself."""
    mode: Literal["render", "static"]        # render = headless browser ran the page's JavaScript
    final_url: str
    final_host: str = ""
    final_domain: str = ""                  # registrable domain after redirects
    status: int | None = None
    title: str | None = None
    redirect_domains: list[str] = []         # registrable domains along the redirect chain, in order
    brand_text: str = ""                     # title, og:site_name, headings, logo alt text
    content_fingerprint: str | None = None
    field_categories: list[str] = []         # what the input fields ask for
    text_asks: list[str] = []                # what the visible text tells you to type
    text_lures: list[str] = []
    sensitive: list[str] = []                # union, restricted to sensitive categories
    num_inputs: int = 0
    form_domains: list[str] = []             # registrable domains the forms submit to
    js_signals: list[str] = []
    dialogs: int = 0
    offers_apk: bool = False                 # links to / pushes an Android .apk install from outside the stores
    apk_links: int = 0
    render_error: str | None = None


class ScreenshotQuote(BaseModel):
    image_index: int = Field(ge=1, le=6)
    quote: str = Field(min_length=8, max_length=240)


class ConversationEvidence(BaseModel):
    promise: ScreenshotQuote
    payment: ScreenshotQuote


class Claims(BaseModel):
    claimed_org: str | None = None           # as written in the message
    claimed_org_id: str | None = None        # registry id, if resolvable
    requested_action: Action = "none"
    requested_channel: Channel = "none"
    urgency: Urgency = "low"
    reward_language: bool = False
    source: Literal["llm", "heuristic", "none"] = "none"
    conversation_evidence: ConversationEvidence | None = Field(default=None, exclude=True)


class Finding(BaseModel):
    rule: str
    weight: float
    detail_vi: str
    evidence_type: Literal["blocklist", "domain_mismatch", "rule", "domain_age", "trust", "page"] = "rule"
    url: str | None = None


class QrTransfer(BaseModel):
    raw: str
    bank_bin: str | None = None
    account: str | None = None
    amount: str | None = None
    note: str | None = None


class CampaignMatch(BaseModel):
    checked_domain: str
    related_domains: list[str]
    related_count: int
    pattern: str
    basis: Literal["domain_name", "page_content", "shared_landing"] = "domain_name"


class CommunityReport(BaseModel):
    defanged_url: str
    source: str
    verified_at: str | None = None


class CheckContext(BaseModel):
    message_text: str | None = None
    typed_text: str | None = None
    image_texts: dict[int, str] = {}
    qr_payloads: list[str] = []
    qr_transfers: list[QrTransfer] = []
    image_count: int = 0
    uncertain_image_url: bool = False
    urls: list[UrlFacts] = []
    campaign_checked: bool = False
    campaign_sources: list[str] = []
    campaign_matches: list[CampaignMatch] = []
    community_reports: list[CommunityReport] = []
    claims: Claims = Claims()
    fee_signal_in_one_input: bool = False
    conversation_evidence: ConversationEvidence | None = None
    mismatch_findings: list[Finding] = []
    unverified: list[str] = []
    judge_text: str | None = None
    message_only_score: float | None = None  # used by the message_only arm
    trace: list[str] = []


class EvidenceItem(BaseModel):
    type: Literal["blocklist", "domain_mismatch", "rule", "domain_age", "trust", "page", "summary"]
    text_vi: str


class Verdict(BaseModel):
    risk_level: RiskLevel
    score: float
    evidence: list[EvidenceItem] = []
    verification_step: str
    unverified: list[str] = []
    follow_up_question: str | None = None
    defanged_urls: list[str] = []
    campaign_checked: bool = False
    campaign_sources: list[str] = []
    campaign_matches: list[CampaignMatch] = []
    community_reports: list[CommunityReport] = []
    conversation_evidence: ConversationEvidence | None = None
    claims: Claims | None = None
    findings: list[Finding] = []


UrlFacts.model_rebuild()
