"""Ingest (SPEC §7.1): OCR + QR decode + URL extraction/normalisation."""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import cv2
import numpy as np
import tldextract

from ..schemas import CheckContext, QrTransfer, UrlFacts
from ..settings import settings
from .ocr import get_ocr_backend
from .vietqr import parse_vietqr

# Offline public-suffix snapshot bundled with tldextract (no network fetch at runtime).
_tld = tldextract.TLDExtract(suffix_list_urls=())

_TRACKING = re.compile(r"^(utm_|fbclid$|gclid$|zarsrc$|mc_|_hs|ref$|igshid$)", re.I)

# Common homoglyphs (Cyrillic/Greek/fullwidth lookalikes) -> ASCII.
_HOMO = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ѕ": "s", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ν": "v", "ο": "o",
    "α": "a", "ρ": "p", "τ": "t", "κ": "k", "ı": "i", "ℓ": "l",
})

_URL_RE = re.compile(
    r"""(?ix)
    (?<![@\w.-])                                  # not part of an email / longer token
    (?:(?:https?|hxxps?)://)?                       # optional (defanged) scheme
    (?:[\w -￿-]+\.)+                      # labels (unicode allowed -> homoglyph check)
    [a-z -￿]{2,24}                        # tld
    (?::\d{2,5})?
    (?:/[^\s<>"'，。]*)?                              # path
    """
)


def refang(text: str) -> str:
    t = re.sub(r"hxxp", "http", text, flags=re.I)
    t = re.sub(r"\s*[\[\(\{]\s*(?:\.|dot|chấm|cham)\s*[\]\)\}]\s*", ".", t, flags=re.I)
    t = re.sub(r"(?<=\w) (?:dot|chấm) (?=\w)", ".", t, flags=re.I)
    t = re.sub(r"(?<=\w)\[:\]//", "://", t)
    return t


def _to_ascii_host(host: str) -> tuple[str, bool]:
    """Return (ascii_host, had_homoglyph_or_idn)."""
    host = host.lower().strip(".")
    suspicious = False
    if "xn--" in host:
        try:
            host = host.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    if any(ord(c) > 127 for c in host):
        mapped = host.translate(_HOMO)
        mapped = unicodedata.normalize("NFKC", mapped)
        if mapped != host:
            suspicious = True
        host = mapped
        if any(ord(c) > 127 for c in host):
            suspicious = True
            try:
                host = host.encode("idna").decode("ascii")
            except UnicodeError:
                pass
    return host, suspicious


def normalize_url(raw: str, source: str = "text") -> UrlFacts | None:
    s = refang(raw.strip()).rstrip(".,;:!?)]}'\"")
    if not re.match(r"^[a-z]+://", s, re.I):
        s = "http://" + s
    try:
        parts = urlsplit(s)
    except ValueError:
        return None
    host, homo = _to_ascii_host(parts.hostname or "")
    if not host:
        return None
    ext = _tld(host)
    if not ext.suffix or not ext.domain:
        return None
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if not _TRACKING.match(k)])
    norm = urlunsplit((parts.scheme.lower(), host + (f":{parts.port}" if parts.port else ""), parts.path or "", query, ""))
    return UrlFacts(
        raw=raw.strip(), normalized=norm, host=host,
        registrable_domain=f"{ext.domain}.{ext.suffix}", subdomain=ext.subdomain,
        source=source, homoglyph=homo,
    )


_FILE_EXT = {"jpg", "jpeg", "png", "gif", "pdf", "doc", "docx", "xls", "xlsx", "txt", "mp4", "zip"}


def extract_urls(text: str, source: str = "text") -> list[UrlFacts]:
    out: list[UrlFacts] = []
    for m in _URL_RE.finditer(refang(text)):
        cand = m.group(0)
        has_scheme = "://" in cand
        if not has_scheme:
            tld = cand.split("/")[0].rsplit(".", 1)[-1].lower()
            if tld in _FILE_EXT:
                continue
        u = normalize_url(cand, source)
        if u:
            out.append(u)
    return out


# ---------------------------------------------------------------- QR
def _decode_image(b64: str) -> np.ndarray | None:
    if "," in b64[:100] and b64.startswith("data:"):
        b64 = b64.split(",", 1)[1]
    try:
        data = base64.b64decode(b64, validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(data) > settings.max_image_bytes:
        raise ValueError("image too large")
    arr = np.frombuffer(data, dtype=np.uint8)
    return cv2.imdecode(arr, cv2.IMREAD_COLOR)


def decode_qr(img: np.ndarray) -> list[str]:
    found: list[str] = []
    det = cv2.QRCodeDetector()
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    variants = [img, gray]
    h, w = gray.shape[:2]
    if max(h, w) < 900:
        variants.append(cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC))
    variants.append(cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1])
    for v in variants:
        try:
            ok, texts, _, _ = det.detectAndDecodeMulti(v)
            if ok:
                found += [t for t in texts if t]
        except cv2.error:
            pass
        if not found:
            try:
                t, _, _ = det.detectAndDecode(v)
                if t:
                    found.append(t)
            except cv2.error:
                pass
        if found:
            break
    return list(dict.fromkeys(found))


# ---------------------------------------------------------------- main
async def run(ctx: CheckContext, inputs: list[dict], use_ocr: bool = True) -> None:
    texts: list[str] = []
    for item in inputs:
        t, v = item["type"], item["value"]
        if t == "text":
            texts.append(v)
        elif t == "url":
            u = normalize_url(v, "url")
            if u:
                ctx.urls.append(u)
            else:
                texts.append(v)
        elif t == "image":
            ctx.image_count += 1
            try:
                img = _decode_image(v)
            except ValueError:
                ctx.unverified.append("ảnh quá lớn (tối đa 6MB), chưa đọc được")
                continue
            if img is None:
                ctx.unverified.append("không mở được ảnh đã gửi")
                continue
            for payload in decode_qr(img):
                ctx.qr_payloads.append(payload)
                if payload.startswith("000201"):
                    tr = parse_vietqr(payload) if settings.vietqr_enabled else None
                    ctx.qr_transfers.append(tr or QrTransfer(raw=payload))
                    continue
                urls = extract_urls(payload, "qr")
                ctx.urls.extend(urls)
            if use_ocr:
                ocr = get_ocr_backend()
                if ocr is None:
                    ctx.unverified.append("chưa đọc được chữ trong ảnh (OCR chưa được bật)")
                else:
                    try:
                        txt = await ocr.read(img)
                    except Exception as e:  # noqa: BLE001
                        ctx.trace.append(f"ocr error: {e}")
                        txt = ""
                    if txt.strip():
                        texts.append(txt)
                        for u in extract_urls(txt, "ocr"):
                            ctx.urls.append(u)
    if texts:
        ctx.message_text = "\n".join(texts).strip() or None
        for t in texts:
            ctx.urls.extend(extract_urls(t, "text"))
        # A text that is only a link (nothing but URLs and punctuation) carries no claim to cross-check.
        # Treat it like a link/QR sent alone, so the verdict asks for the accompanying message.
        if ctx.message_text and not re.search(r"\w", _URL_RE.sub(" ", refang(ctx.message_text))):
            ctx.message_text = None
    # de-duplicate by normalized URL, keep first source (url > qr > text order of discovery)
    seen: dict[str, UrlFacts] = {}
    for u in ctx.urls:
        key = u.normalized.rstrip("/")
        if key not in seen:
            seen[key] = u
    ctx.urls = list(seen.values())[:8]
