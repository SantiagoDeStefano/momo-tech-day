"""Turn what a page shows into derived signals. Pure functions: no network, no browser.

Both fetch modes feed this module the same shapes:
  fields  - one dict per visible input: type, name, id, placeholder, autocomplete, aria, label, near
  text    - the page's visible text
  brand   - title, og:site_name/og:title, h1-h3, logo alt text
so a static HTML fetch and a rendered (JavaScript) fetch are classified identically.

Only these derived signals leave the sandbox. The page itself never does.
"""
from __future__ import annotations

import re
import unicodedata


def fold(s: str) -> str:
    """Lowercase + strip Vietnamese diacritics. Same rule as api/textnorm.fold (the sandbox ships alone)."""
    s = (s or "").lower().replace("đ", "d")
    s = unicodedata.normalize("NFKD", s)
    return "".join(c for c in s if not unicodedata.combining(c))


# What a single input asks for. Matched against the folded field descriptor
# (type, name, id, placeholder, autocomplete, aria-label, <label> text, nearby text).
# Order matters only for readability: a field can match several categories.
FIELD_PATTERNS: dict[str, re.Pattern] = {
    "password": re.compile(r"\btype=password\b|mat ?khau|password|passwd|\bpwd\b|\bpass\b"),
    "otp": re.compile(r"one-time-code|\botp\b|ma ?xac ?(thuc|nhan|minh)|verif(y|ication) ?code|sms ?code|smscode"
                      r"|ma ?(bao ?mat|giao ?dich|kich ?hoat)\b(?! ?the)"),
    "card_number": re.compile(r"cc-number|so ?the|card ?(number|no\b)|cardnumber|cardno|\bcc-?num|\bpan\b"),
    "card_cvv": re.compile(r"cc-csc|\bcvv2?\b|\bcvc\b|\bcsc\b|ma ?bao ?mat ?the|security ?code|ma ?cvv"),
    "card_expiry": re.compile(r"cc-exp|het ?han|expir|hieu ?luc|mm ?/ ?yy|valid ?thru"),
    "bank_pin": re.compile(r"\bpin\b|ma ?pin|mat ?khau ?(atm|giao ?dich|the)"),
    "bank_account": re.compile(r"so ?tai ?khoan|\bstk\b|so ?tk\b|account ?(number|no\b)|accountnumber"),
    "national_id": re.compile(r"cccd|cmnd|can ?cuoc|chung ?minh|so ?dinh ?danh|national ?id|id ?card|ho ?chieu|passport"),
    "dob": re.compile(r"\bbday\b|ngay ?sinh|date ?of ?birth|\bdob\b|birth"),
    "phone": re.compile(r"\btype=tel\b|\btel\b|so ?dien ?thoai|\bsdt\b|phone|mobile"),
    "full_name": re.compile(r"\bname\b.*autocomplete=name|autocomplete=name|ho ?(va ?)?ten|full ?name|fullname"),
    "email": re.compile(r"\btype=email\b|e-?mail"),
}

# Tiers used by the API's rules. Phone, name, email and address alone are what any order form asks.
SECRETS = ("otp", "card_number", "card_cvv", "bank_pin")
PERSONAL = ("national_id", "dob", "bank_account", "card_expiry")
LOGIN = ("password",)

# Visible text that asks the user to type a secret. Phishing kits often draw a bare <input id="a1">
# with the instruction in a <div> next to it, so the field descriptor alone misses the ask.
TEXT_ASKS: dict[str, re.Pattern] = {
    "otp": re.compile(r"nhap ?(ma ?)?otp|nhap ?ma ?xac ?(thuc|nhan|minh)|enter ?(the ?)?(otp|code|verification)"),
    "card_number": re.compile(r"nhap ?so ?the|nhap ?thong ?tin ?the|card ?number"),
    "card_cvv": re.compile(r"\bcvv\b|\bcvc\b"),
    "bank_pin": re.compile(r"nhap ?(ma ?)?pin\b"),
    "password": re.compile(r"nhap ?mat ?khau|enter ?(your ?)?password"),
    "national_id": re.compile(r"nhap ?(so ?)?(cccd|cmnd|can ?cuoc)|anh ?(chup ?)?(cccd|cmnd|can ?cuoc)"),
}

# Pressure / lure phrases, reported as context (they do not score on their own).
TEXT_LURES: dict[str, re.Pattern] = {
    "account_locked": re.compile(r"tai ?khoan ?(cua ?ban ?)?(se ?)?(bi ?)?(khoa|tam ?khoa|dong ?bang|vo ?hieu)"),
    "verify_account": re.compile(r"xac ?(thuc|minh) ?(lai ?)?tai ?khoan|cap ?nhat ?thong ?tin ?(tai ?khoan|ca ?nhan|the)"),
    "reward": re.compile(r"nhan ?(thuong|qua|tien ?thuong)|trung ?thuong|qua ?tang ?mien ?phi|hoan ?tien"),
    "fee": re.compile(r"(thanh ?toan|nop|dong) ?phi"),
    "deadline": re.compile(r"trong ?vong ?\d+ ?(gio|phut)|het ?han ?(trong|sau)|truoc ?\d+ ?gio"),
    # Pushing an app install from outside the stores: the fake VNeID / tax / EVN app scams.
    "apk": re.compile(r"\b(mod ?)?apk\b|download ?for ?android|tai ?(file ?)?apk|cai ?dat ?(file ?)?apk"),
}

_APK_URL = re.compile(r"\.apk(?:[?#]|$)", re.I)


def is_apk_url(url: str) -> bool:
    return bool(_APK_URL.search(url or ""))


def describe(f: dict) -> str:
    """Folded one-line descriptor of a field, the text the patterns run on."""
    parts = [f"type={(f.get('type') or 'text').lower()}"]
    for k in ("name", "id", "placeholder", "aria", "label", "near"):
        if f.get(k):
            parts.append(str(f[k])[:120])
    if f.get("autocomplete"):
        parts.append(f"autocomplete={f['autocomplete']}")
    return fold(" ".join(parts))


_TEXTLIKE = {"text", "password", "tel", "email", "number", "search", "url", "textarea", "", None}


def classify_fields(fields: list[dict]) -> list[str]:
    cats: set[str] = set()
    for f in fields:
        if (f.get("type") or "text").lower() in ("hidden", "submit", "button", "checkbox", "radio", "image", "reset", "file"):
            continue
        d = describe(f)
        cats.update(c for c, p in FIELD_PATTERNS.items() if p.search(d))
    return sorted(cats)


def text_signals(text: str) -> tuple[list[str], list[str]]:
    t = fold(text)[:20000]
    asks = sorted(c for c, p in TEXT_ASKS.items() if p.search(t))
    lures = sorted(c for c, p in TEXT_LURES.items() if p.search(t))
    return asks, lures


def summarise(*, fields: list[dict], text: str, form_actions: list[str], links: list[str] = (),
              apk_requests: int = 0) -> dict:
    """Everything the rules need, from what the page showed."""
    field_cats = classify_fields(fields)
    asks, lures = text_signals(text)
    typable = sum(1 for f in fields if (f.get("type") or "text").lower() in _TEXTLIKE)
    # A text ask counts as a request only if the page actually gives the user somewhere to type.
    implied = [c for c in asks if typable] if typable else []
    cats = sorted(set(field_cats) | set(implied))
    return {
        "field_categories": field_cats,
        "text_asks": asks,
        "text_lures": lures,
        "sensitive": [c for c in cats if c in SECRETS + PERSONAL + LOGIN],
        "num_inputs": typable,
        "form_actions": sorted({a for a in form_actions if a})[:10],
        # .apk files linked from the page, plus any the page tried to fetch by itself (blocked, never downloaded)
        "apk_links": sum(1 for u in links if is_apk_url(u)) + apk_requests,
        # A real .apk link or download. Text that merely talks about APKs is only the "apk" lure above.
        "offers_apk": bool(apk_requests or any(is_apk_url(u) for u in links)),
    }
