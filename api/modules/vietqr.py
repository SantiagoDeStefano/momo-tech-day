"""VietQR / EMVCo TLV parsing (SPEC §13 stretch, behind FEATURE_VIETQR)."""
from __future__ import annotations

from ..schemas import QrTransfer


def _tlv(s: str) -> dict[str, str]:
    out: dict[str, str] = {}
    i = 0
    while i + 4 <= len(s):
        tag, ln = s[i:i + 2], s[i + 2:i + 4]
        if not ln.isdigit():
            break
        n = int(ln)
        out[tag] = s[i + 4:i + 4 + n]
        i += 4 + n
    return out


def parse_vietqr(payload: str) -> QrTransfer | None:
    top = _tlv(payload)
    if top.get("00") != "01":
        return None
    tr = QrTransfer(raw=payload, amount=top.get("54"))
    mai = top.get("38")  # merchant account info (NAPAS VietQR)
    if mai:
        sub = _tlv(mai)
        bene = _tlv(sub.get("01", ""))
        tr.bank_bin = bene.get("00")
        tr.account = bene.get("01")
    add = _tlv(top.get("62", ""))
    tr.note = add.get("08")
    return tr
