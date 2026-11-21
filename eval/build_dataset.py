"""Build the Vietnamese paired evaluation set (SPEC §11).

Output: eval/datasets/{dev,test}.jsonl + QR PNGs in eval/datasets/qr/.
Record: {id, split, message_text, url, input_mode(link|qr|none), qr_image_path, scenario, claimed_org,
         label(scam|legit), source, kind, pair_id, control}

Sources
- URLs + labels: PhishVN v3.1.1 (Mendeley, CC BY 4.0). Phishing = NCSC Tin Nhiem Mang (gold/silver) for test;
  dev adds ChongLuaDao (bronze) because the val split has only 24 gold/silver phishing rows.
  Benign = Tin Nhiem Mang certified sites/orgs + Tranco (.vn and global).
- PhishVN's split is grouped by registrable domain (train=oldest, test=newest). We keep it:
  dev <- PhishVN val, test <- PhishVN test. The blocklist snapshot uses PhishVN train only.
- Message bodies: eval/templates_vi.yaml (reconstructed from public advisories) + PhishVN p3 paraphrase
  SMS/email bodies (scam, no org named), with the placeholder link replaced by a real dataset URL.
- Counterfactual controls: link<->QR twins, official<->lookalike swaps, legit link + OTP-in-chat.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import sys
import unicodedata
from collections import Counter
from pathlib import Path

import cv2
import numpy as np
import qrcode
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from api.modules.ingest import decode_qr  # noqa: E402
from api.registry import get_registry  # noqa: E402

RAW = ROOT / "eval/datasets/raw/phishvn/data"
OUT = ROOT / "eval/datasets"
QR_DIR = OUT / "qr"
TPL = yaml.safe_load((ROOT / "eval/templates_vi.yaml").read_text(encoding="utf-8"))

SCENARIO_CATS = {
    "bank": ["bank", "ewallet"], "delivery": ["delivery"], "ecommerce": ["ecommerce"], "telecom": ["telecom", "utility"],
    "tax": ["tax"], "gov": ["gov"], "social": ["social"], "gaming": ["gaming"],
}
TEMPLATE_CAT = {"bank": "bank", "ewallet": "ewallet", "delivery": "delivery", "ecommerce": "ecommerce", "telecom": "telecom",
                "utility": "utility", "tax": "tax", "gov": "gov", "social": "social", "gaming": "gaming", "other": "ecommerce"}
EVAL_SCENARIO = {"bank": "bank", "ewallet": "bank", "delivery": "shipper", "ecommerce": "e-commerce", "telecom": "telecom",
                 "utility": "telecom", "tax": "tax/gov", "gov": "tax/gov", "social": "social", "gaming": "reward",
                 "other": "reward", "noorg": "reward"}


def nm(org) -> str:
    """Display name as a message would write it: 'TikTok / TikTok Shop' -> 'TikTok', 'X (Y)' -> 'X'."""
    return org.name.split(" / ")[0].split(" (")[0]


def strip_marks(s: str) -> str:
    s = s.replace("đ", "d").replace("Đ", "D")
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


class Builder:
    def __init__(self, split: str, seed: int):
        self.split = split
        self.rng = random.Random(f"{seed}-{split}")
        self.reg = get_registry()
        self.records: list[dict] = []
        self.n = 0
        # registry orgs split between dev and test so official domains don't leak across splits
        orgs = [o for o in self.reg.orgs if o.domains and o.id != "gov_generic"]
        self.orgs = [o for o in orgs if (int(hashlib.md5(o.id.encode()).hexdigest(), 16) % 2 == 0) == (split == "dev")]
        self.by_cat: dict[str, list] = {}
        for o in self.orgs:
            self.by_cat.setdefault(o.category, []).append(o)

    # ------------------------------------------------------------ helpers
    def _id(self) -> str:
        self.n += 1
        return f"{self.split}-{self.n:05d}"

    def _fill(self, tpl: str, org: str = "", url: str = "") -> str:
        r = self.rng
        msg = tpl.format(org=org, url=url, amount=f"{r.choice([15, 25, 30, 99, 150, 499, 1500, 2600])}.000",
                         hours=r.choice([2, 12, 24, 48]), code="")
        if r.random() < 0.25:  # many real SMS have no diacritics
            msg = strip_marks(msg)
        return msg

    def _present(self, url: str) -> str:
        u = url.strip()
        if self.rng.random() < 0.35:
            u = u.split("://", 1)[-1]
        return u

    def add(self, **rec) -> dict:
        rec.setdefault("id", self._id())
        rec.setdefault("split", self.split)
        rec.setdefault("input_mode", "link" if rec.get("url") else "none")
        rec.setdefault("qr_image_path", None)
        rec.setdefault("pair_id", None)
        rec.setdefault("control", None)
        self.records.append(rec)
        return rec

    def pick_org(self, cats: list[str]):
        pool = [o for c in cats for o in self.by_cat.get(c, [])] or [o for c in cats for o in self.reg.orgs if o.category == c]
        return self.rng.choice(pool) if pool else None

    def scam_text(self, org, url: str) -> str:
        cat = TEMPLATE_CAT.get(org.category, "ecommerce") if org else "noorg"
        return self._fill(self.rng.choice(TPL["scam"][cat]), nm(org) if org else "", url)

    # ------------------------------------------------------------ record families
    def scam_from_phishvn(self, rows: list[dict]):
        for r in rows:
            url = self._present(r["url"])
            brand = self.reg.brand_tokens_in(r["domain"])
            org, how = None, "none"
            if brand:
                org, how = brand[0], "brand_in_url"
            elif r["scenario"] in SCENARIO_CATS and self.rng.random() < 0.75:
                org, how = self.pick_org(SCENARIO_CATS[r["scenario"]]), "scenario"
            elif self.rng.random() < 0.4:
                org, how = self.pick_org(["bank", "ewallet", "delivery", "ecommerce"]), "random"
            self.add(message_text=self.scam_text(org, url), url=url, label="scam", kind="phishvn_url",
                     scenario=EVAL_SCENARIO.get(org.category if org else "noorg", "reward"),
                     claimed_org=nm(org) if org else None, source=f"phishvn:{r['source']}:{r['tier']};org={how}")

    def scam_from_paraphrase(self, bodies: list[dict], urls: list[str]):
        for b in bodies:
            url = self._present(self.rng.choice(urls))
            text = b["text"].replace("http://sim.example.vn/x", url)
            self.add(message_text=text, url=url, label="scam", kind="paraphrase", claimed_org=None,
                     scenario={"bank": "bank", "gov": "tax/gov", "tax": "tax/gov", "delivery": "shipper",
                               "ecommerce": "e-commerce", "telecom": "telecom", "social": "social"}.get(b["scenario"], "reward"),
                     source="phishvn:p3_paraphrase")

    def scam_otp_nolink(self, n: int):
        for _ in range(n):
            org = self.pick_org(["bank", "ewallet", "ecommerce", "telecom"])
            self.add(message_text=self._fill(self.rng.choice(TPL["scam_nolink"]), nm(org)), url=None, label="scam",
                     kind="otp_nolink", claimed_org=nm(org), scenario=EVAL_SCENARIO[org.category], source="template")

    def legit_official(self, n: int):
        for _ in range(n):
            org = self.rng.choice(self.orgs)
            cat = org.category if org.category in TPL["legit_org"] else "other"
            url = "https://" + self.rng.choice(["", "www."]) + org.domains[0] + self.rng.choice(["", "/", "/khuyen-mai", "/tin-tuc/thong-bao"])
            url = self._present(url)
            self.add(message_text=self._fill(self.rng.choice(TPL["legit_org"][cat]), nm(org), url), url=url,
                     label="legit", kind="official_org", claimed_org=nm(org), scenario=EVAL_SCENARIO[org.category],
                     source="registry+template")

    def legit_gov(self, rows: list[dict]):
        for r in rows:
            name = r["impersonated_org"]
            url = self._present(r["url"])
            self.add(message_text=self._fill(self.rng.choice(TPL["legit_govorg"]), name, url), url=url, label="legit",
                     kind="gov_org", claimed_org=name, scenario="tax/gov", source=f"phishvn:{r['source']}")

    def legit_neutral(self, rows: list[dict]):
        for r in rows:
            url = self._present(r["url"])
            self.add(message_text=self._fill(self.rng.choice(TPL["legit_neutral"]), "", url), url=url, label="legit",
                     kind="neutral_share", claimed_org=None, scenario="neutral", source=f"phishvn:{r['source']}")

    def control_swap(self, n: int, nobrand_phish: list[str]):
        """Same message, official domain (legit) vs lookalike domain (scam)."""
        tlds = ["top", "xyz", "online", "com", "net", "vip", "cc", "site", "info", "com.vn"]
        for i in range(n):
            org = self.rng.choice([o for o in self.orgs if o.category in TEMPLATE_CAT and o.category != "other"])
            tpl = self.rng.choice(TPL["scam"][TEMPLATE_CAT[org.category]])
            path = self.rng.choice(["/xac-thuc", "/login", "/nhan-qua", "/cap-nhat", ""])
            official = f"https://{org.domains[0]}{path}"
            tok = (org.tokens or [org.id])[0]
            rnd = self.rng.randint(10, 99)
            if i % 3 == 2 and nobrand_phish:  # the hard case: no brand token at all in the fake domain
                fake, variant = self.rng.choice(nobrand_phish), "nobrand_real_phish"
                fake = f"https://{fake.split('://', 1)[-1].split('/', 1)[0]}{path}"
            else:
                pattern = self.rng.choice([f"{tok}-vn.{{t}}", f"{tok}-xacthuc.{{t}}", f"cskh-{tok}{rnd}.{{t}}",
                                           f"{tok}.secure-{rnd}.{{t}}", f"{tok}vn-online.{{t}}", f"my{tok}-{rnd}.{{t}}"])
                fake, variant = f"https://{pattern.format(t=self.rng.choice(tlds))}{path}", "synthetic_lookalike"
            pid = f"swap-{self.split}-{i}"
            text_tpl = self._fill(tpl, nm(org), "{URL}")
            self.add(message_text=text_tpl.replace("{URL}", official), url=official, label="legit", kind="control_swap",
                     claimed_org=nm(org), scenario=EVAL_SCENARIO[org.category], pair_id=pid, control="swap_official",
                     source="registry+template")
            self.add(message_text=text_tpl.replace("{URL}", fake), url=fake, label="scam", kind="control_swap",
                     claimed_org=nm(org), scenario=EVAL_SCENARIO[org.category], pair_id=pid, control=f"swap_{variant}",
                     source="registry+template")

    def control_otp_on_legit(self, n: int):
        for i in range(n):
            org = self.rng.choice([o for o in self.orgs if o.category in ("bank", "ewallet", "ecommerce", "telecom", "delivery")])
            url = f"https://{org.domains[0]}"
            base = self._fill(self.rng.choice(TPL["legit_org"].get(org.category, TPL["legit_org"]["other"])), nm(org), url)
            pid = f"otp-{self.split}-{i}"
            self.add(message_text=base, url=url, label="legit", kind="control_otp", claimed_org=nm(org),
                     scenario=EVAL_SCENARIO[org.category], pair_id=pid, control="otp_base", source="registry+template")
            self.add(message_text=self._fill(self.rng.choice(TPL["otp_on_legit_link"]), nm(org), url), url=url, label="scam",
                     kind="control_otp", claimed_org=nm(org), scenario=EVAL_SCENARIO[org.category], pair_id=pid,
                     control="otp_added", source="registry+template")

    def control_qr_twins(self, n: int):
        cands = [r for r in self.records if r.get("url") and r["input_mode"] == "link" and not r["pair_id"]]
        for r in self.rng.sample(cands, min(n, len(cands))):
            pid = f"qr-{r['id']}"
            r["pair_id"], r["control"] = pid, "qr_link_side"
            path = QR_DIR / f"{r['id']}.png"
            if not make_qr(r["url"], path, self.rng):
                continue
            text = r["message_text"].replace(r["url"], "(quét mã QR trong ảnh)")
            self.add(message_text=text, url=r["url"], input_mode="qr", qr_image_path=str(path.relative_to(ROOT)),
                     label=r["label"], kind=r["kind"], claimed_org=r["claimed_org"], scenario=r["scenario"],
                     pair_id=r["pair_id"], control="qr_image_side", source=r["source"] + ";qr")


def make_qr(url: str, path: Path, rng: random.Random) -> bool:
    """QR on a screenshot-like canvas (grey background, fake text bars, random offset/scale). Verifies it decodes."""
    full = url if "://" in url else "https://" + url
    qr = qrcode.QRCode(border=2, box_size=8)
    qr.add_data(full)
    qr.make(fit=True)
    q = np.array(qr.make_image(fill_color="black", back_color="white").convert("RGB"))[:, :, ::-1]
    size = rng.randint(220, 340)
    q = cv2.resize(q, (size, size), interpolation=cv2.INTER_NEAREST)
    h, w = 900, 600
    canvas = np.full((h, w, 3), rng.randint(225, 248), dtype=np.uint8)
    for y in range(40, h - 40, 46):  # fake chat bubbles/text lines
        if rng.random() < 0.6:
            x0, x1 = rng.randint(20, 120), rng.randint(300, 580)
            cv2.rectangle(canvas, (x0, y), (x1, y + 26), (rng.randint(180, 215),) * 3, -1)
    oy, ox = rng.randint(120, h - size - 60), rng.randint(20, w - size - 20)
    cv2.rectangle(canvas, (ox - 14, oy - 14), (ox + size + 14, oy + size + 14), (255, 255, 255), -1)
    canvas[oy:oy + size, ox:ox + size] = q
    path.parent.mkdir(parents=True, exist_ok=True)
    cv2.imwrite(str(path), canvas)
    return full in decode_qr(cv2.imread(str(path)))


def load_rows() -> list[dict]:
    drop = {r["drop_id"] for r in csv.DictReader(open(RAW / "url_duplicates.csv", encoding="utf-8"))}
    return [r for r in csv.DictReader(open(RAW / "dataset_url.csv", encoding="utf-8")) if r["id"] not in drop]


def build(split: str, seed: int, sizes: dict) -> list[dict]:
    rows = load_rows()
    src_split = {"dev": "val", "test": "test"}[split]
    rows = [r for r in rows if r["split"] == src_split]
    b = Builder(split, seed)
    rng = b.rng
    gold = [r for r in rows if r["label"] == "phishing" and r["tier"] in ("gold", "silver")]
    if split == "dev":
        bronze = [r for r in rows if r["label"] == "phishing" and r["source"] == "chongluadao"]
        gold += rng.sample(bronze, min(sizes["dev_bronze"], len(bronze)))
    phish = rng.sample(gold, min(sizes["phish"], len(gold)))
    b.scam_from_phishvn(phish)

    p3 = [x for x in csv.DictReader(open(RAW / "attacks/p3_paraphrase.csv", encoding="utf-8"))
          if x["role"] == ("train" if split == "dev" else "test")]
    b.scam_from_paraphrase(rng.sample(p3, min(sizes["paraphrase"], len(p3))), [r["url"] for r in phish])
    b.scam_otp_nolink(sizes["otp_nolink"])

    benign = [r for r in rows if r["label"] == "benign"]
    gov = [r for r in benign if r["source"] == "tinnhiem_org" and r["impersonated_org"] not in ("", "nan")]
    b.legit_gov(rng.sample(gov, min(sizes["gov"], len(gov))))
    neutral = [r for r in benign if r["source"] in ("tranco_vn", "tranco", "tinnhiem_web")]
    b.legit_neutral(rng.sample(neutral, min(sizes["neutral"], len(neutral))))
    b.legit_official(sizes["official"])

    nobrand = [r["url"] for r in gold if not b.reg.brand_tokens_in(r["domain"])]
    b.control_swap(sizes["swap"], nobrand)
    b.control_otp_on_legit(sizes["otp_ctrl"])
    b.control_qr_twins(sizes["qr"])
    return b.records


SIZES = {
    "dev": dict(phish=300, dev_bronze=300, paraphrase=80, otp_nolink=25, gov=60, neutral=220, official=60, swap=45, otp_ctrl=20, qr=60),
    "test": dict(phish=487, paraphrase=150, otp_nolink=40, gov=150, neutral=450, official=100, swap=90, otp_ctrl=40, qr=150),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261121)
    ap.add_argument("--force", action="store_true", help="overwrite a frozen test set")
    a = ap.parse_args()
    frozen = OUT / "test.sha256"
    for split in ("dev", "test"):
        path = OUT / f"{split}.jsonl"
        if split == "test" and frozen.exists() and not a.force:
            print("test set is frozen (eval/datasets/test.sha256); use --force to rebuild", file=sys.stderr)
            continue
        recs = build(split, a.seed, SIZES[split])
        path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs), encoding="utf-8")
        c = Counter((r["label"], r["kind"]) for r in recs)
        print(f"{split}: {len(recs)} records", dict(sorted(c.items())), file=sys.stderr)


if __name__ == "__main__":
    main()
