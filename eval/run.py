"""Evaluation harness (SPEC §10).

RQ: does the claim<->destination cross-check raise impersonation detection at an equal false-positive rate,
vs URL-lookup-only and message-only?

Each record runs once through the full pipeline; every arm's score is then derived from the rule families it
is allowed to use (identical to running the arm through api.orchestrator, see tests/test_eval_equivalence.py):
  url_only        URL rules (blocklist snapshot, domain age, lookalike/subdomain brand, homoglyph, TLD)
  message_only    claim rules (OTP-in-chat, fee-to-receive, sensitive request, urgency) — or, with
                  --message-llm, the LLM's direct scam probability from the text alone
  union_no_cross  URL + claim rules, but no claim<->destination rules  (control: isolates the cross-check)
  crosscheck      everything (+ LLM judge when an LLM is configured)

Usage:
  python eval/run.py --split test                 # offline: heuristic claims, no RDAP/GSB
  python eval/run.py --split test --llm           # Claude claim extraction + judge (cached on disk)
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from api import orchestrator  # noqa: E402
from api.clients.llm import get_llm  # noqa: E402
from api.modules.crosscheck import judge  # noqa: E402
from api.modules.crosscheck.rules import CLAIM_RULES, CROSS_RULES, URL_RULES  # noqa: E402
from api.schemas import CheckContext  # noqa: E402
from api.settings import load_yaml  # noqa: E402

DS = ROOT / "eval/datasets"
REPORTS = ROOT / "eval/reports"

ARM_RULES = {
    "url_only": set(URL_RULES),
    "message_only": set(CLAIM_RULES),
    "union_no_cross": set(URL_RULES) | set(CLAIM_RULES),
    "crosscheck": set(URL_RULES) | set(CLAIM_RULES) | set(CROSS_RULES),
}
ARM_ORDER = ["url_only", "message_only", "union_no_cross", "crosscheck"]


def load(split: str) -> list[dict]:
    p = DS / f"{split}.jsonl"
    if split == "test":
        want = (DS / "test.sha256").read_text().strip()
        # Hash the content, not the checkout: git on Windows (core.autocrlf) turns LF into CRLF and would break the freeze check.
        got = hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if want != got:
            raise SystemExit("test.jsonl does not match the frozen hash (eval/datasets/test.sha256). Refusing to run.")
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def to_inputs(r: dict, link_only: bool = False) -> list[dict]:
    """link_only: what a user sends when they paste just the link (or just the QR image), no message."""
    if link_only:
        if r["input_mode"] == "qr":
            return [{"type": "image", "value": base64.b64encode((ROOT / r["qr_image_path"]).read_bytes()).decode()}]
        return [{"type": "text", "value": r["url"]}]
    inputs = [{"type": "text", "value": r["message_text"]}]
    if r["input_mode"] == "qr":
        inputs.append({"type": "image", "value": base64.b64encode((ROOT / r["qr_image_path"]).read_bytes()).decode()})
    return inputs


def score(rules: list[str], weights: dict, allowed: set[str]) -> float:
    return max(0.0, min(1.0, sum(weights[r] for r in rules if r in allowed)))


# ---------------------------------------------------------------- metrics
def at_threshold(y, s, t):
    tp = sum(1 for yi, si in zip(y, s) if yi and si >= t)
    fp = sum(1 for yi, si in zip(y, s) if not yi and si >= t)
    pos, neg = sum(y), len(y) - sum(y)
    tpr, fpr = tp / pos if pos else 0.0, fp / neg if neg else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return {"tpr": tpr, "fpr": fpr, "precision": prec, "f1": f1, "tp": tp, "fp": fp}


def tpr_at_fpr(y, s, max_fpr):
    """Best TPR over thresholds whose FPR <= max_fpr (the 'equal false-alarm rate' comparison)."""
    best = {"tpr": 0.0, "fpr": 0.0, "threshold": None}
    for t in sorted(set(s)) + [1.01]:
        m = at_threshold(y, s, t)
        if m["fpr"] <= max_fpr and m["tpr"] > best["tpr"]:
            best = {"tpr": m["tpr"], "fpr": m["fpr"], "threshold": t}
    return best


def auc(y, s):
    pos = [si for yi, si in zip(y, s) if yi]
    neg = [si for yi, si in zip(y, s) if not yi]
    if not pos or not neg:
        return None
    wins = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def bootstrap_diff(y, s_a, s_b, max_fpr, n=400, seed=7):
    rng = random.Random(seed)
    idx = list(range(len(y)))
    diffs = []
    for _ in range(n):
        b = [rng.choice(idx) for _ in idx]
        yb = [y[i] for i in b]
        diffs.append(tpr_at_fpr(yb, [s_a[i] for i in b], max_fpr)["tpr"] - tpr_at_fpr(yb, [s_b[i] for i in b], max_fpr)["tpr"])
    diffs.sort()
    return {"mean": sum(diffs) / n, "ci95": [diffs[int(0.025 * n)], diffs[int(0.975 * n) - 1]]}


def level(sc: float, th: dict) -> str:
    return "danger" if sc >= th["danger"] else ("caution" if sc >= th["caution"] else "likely_safe")


# ---------------------------------------------------------------- run
async def predict_all(recs, live: bool, use_llm: bool, message_llm: bool, conc: int = 8, link_only: bool = False):
    sem = asyncio.Semaphore(conc)
    out = [None] * len(recs)

    llm = get_llm() if use_llm else None
    # Keep the frozen evaluation's QR inputs comparable to the original runs.
    use_ocr = llm is not None and llm.supports_vision

    async def one(i, r):
        async with sem:
            v = await orchestrator.run(to_inputs(r, link_only), live=live, use_llm=use_llm, use_ocr=use_ocr, use_campaigns=False)
            msg_llm = None
            if message_llm:
                msg_llm = await judge.message_only_score(CheckContext(message_text=r["url"] if link_only else r["message_text"]))
            out[i] = {
                "id": r["id"], "rules": [f.rule for f in v.findings], "final_score": v.score,
                "risk_level": v.risk_level, "claims": v.claims.model_dump() if v.claims else None,
                "message_llm_score": msg_llm,
            }

    await asyncio.gather(*(one(i, r) for i, r in enumerate(recs)))
    return out


def arm_weights(weights: dict) -> dict:
    """Per-arm weights from eval/tune.py (each baseline tuned for itself on dev); falls back to shared weights."""
    p = ROOT / "eval/weights_arms.yaml"
    per = yaml.safe_load(p.read_text()) if p.exists() else {}
    return {arm: {**weights, **per.get(arm, {})} for arm in ARM_ORDER}


def compute(recs, preds, weights, th, use_llm, message_llm, known_frac_rows=None):
    y = [r["label"] == "scam" for r in recs]
    aw = arm_weights(weights)
    scores = {}
    for arm in ARM_ORDER:
        s = [score(p["rules"], aw[arm], ARM_RULES[arm]) for p in preds]
        if arm == "crosscheck" and use_llm:
            s = [p["final_score"] for p in preds]  # includes judge adjustment
        if arm == "message_only" and message_llm:
            # A call the LLM never answered must not count as "safe": that would hand this
            # baseline a free miss on every scam it failed on. 0.5 is neutral, and the count
            # goes in the report so the reader can see how many there were.
            s = [p["message_llm_score"] if p["message_llm_score"] is not None else 0.5 for p in preds]
        scores[arm] = s

    rep = {"n": len(recs), "n_scam": sum(y), "n_legit": len(y) - sum(y), "arms": {}}
    for arm in ARM_ORDER:
        s = scores[arm]
        rep["arms"][arm] = {
            "default": at_threshold(y, s, th["caution"]),
            "danger_only": at_threshold(y, s, th["danger"]),
            "tpr_at_fpr_1": tpr_at_fpr(y, s, 0.01),
            "tpr_at_fpr_5": tpr_at_fpr(y, s, 0.05),
            "auc": auc(y, s),
        }
    rep["crosscheck_vs_url_only_tpr@5%fpr"] = bootstrap_diff(y, scores["crosscheck"], scores["url_only"], 0.05)
    rep["crosscheck_vs_union_tpr@5%fpr"] = bootstrap_diff(y, scores["crosscheck"], scores["union_no_cross"], 0.05)

    # per scenario / per kind (default threshold)
    for key in ("scenario", "kind"):
        groups = defaultdict(list)
        for i, r in enumerate(recs):
            groups[r[key]].append(i)
        rep[f"by_{key}"] = {}
        for g, idx in sorted(groups.items()):
            yy = [y[i] for i in idx]
            rep[f"by_{key}"][g] = {"n": len(idx), "n_scam": sum(yy), **{
                arm: {k: v for k, v in at_threshold(yy, [scores[arm][i] for i in idx], th["caution"]).items() if k in ("tpr", "fpr")}
                for arm in ARM_ORDER}}

    # counterfactual controls
    by_pair = defaultdict(list)
    for i, r in enumerate(recs):
        if r["pair_id"]:
            by_pair[r["pair_id"]].append(i)
    ctrl = {}
    for arm in ARM_ORDER:
        s = scores[arm]
        qr = [(a, b) for a, b in (v for v in by_pair.values() if len(v) == 2) if recs[b]["control"] == "qr_image_side"]
        dis = sum(level(s[a], th) != level(s[b], th) for a, b in qr)
        swap = defaultdict(lambda: [0, 0])
        otp = [0, 0]
        for pid, v in by_pair.items():
            if len(v) != 2:
                continue
            a, b = v
            if recs[a]["control"] == "swap_official":
                ok = s[a] < th["caution"] <= s[b]
                swap[recs[b]["control"]][0] += ok
                swap[recs[b]["control"]][1] += 1
            if recs[a]["control"] == "otp_base":
                otp[0] += s[a] < th["caution"] <= s[b]
                otp[1] += 1
        ctrl[arm] = {
            "link_vs_qr_disagreement": dis / len(qr) if qr else None, "link_vs_qr_pairs": len(qr),
            "swap_pair_accuracy": {k: v[0] / v[1] for k, v in swap.items()},
            "otp_pair_accuracy": otp[0] / otp[1] if otp[1] else None,
        }
    rep["controls"] = ctrl

    # ablation: drop one rule from crosscheck (rule score, no judge)
    full = [score(p["rules"], weights, ARM_RULES["crosscheck"]) for p in preds]
    base5 = tpr_at_fpr(y, full, 0.05)["tpr"]
    base_def = at_threshold(y, full, th["caution"])
    abl = {}
    for rule in sorted(ARM_RULES["crosscheck"]):
        s = [score(p["rules"], weights, ARM_RULES["crosscheck"] - {rule}) for p in preds]
        m = at_threshold(y, s, th["caution"])
        fired = sum(rule in p["rules"] for p in preds)
        abl[rule] = {"fired": fired, "tpr_at_fpr_5": tpr_at_fpr(y, s, 0.05)["tpr"], "delta_tpr_at_fpr_5": tpr_at_fpr(y, s, 0.05)["tpr"] - base5,
                     "tpr": m["tpr"], "fpr": m["fpr"], "delta_tpr": m["tpr"] - base_def["tpr"], "delta_fpr": m["fpr"] - base_def["fpr"]}
    rep["ablation"] = {"base_tpr_at_fpr_5": base5, "base_default": base_def, "rules": abl}

    # sensitivity: what if X% of the test scam domains were already on a blocklist?
    if known_frac_rows:
        sens = {}
        for frac, known in known_frac_rows.items():
            sens[frac] = {}
            for arm in ("url_only", "union_no_cross", "crosscheck"):
                s = [max(scores[arm][i], weights["BLOCKLISTED"]) if recs[i]["id"] in known else scores[arm][i] for i in range(len(recs))]
                sens[frac][arm] = tpr_at_fpr(y, s, 0.05)["tpr"]
        rep["blocklist_coverage_sensitivity_tpr@5%fpr"] = sens
    return rep, scores


async def run_eval(split="test", limit=None, live=False, use_llm=False, message_llm=False, write=True, weights=None, seed=0,
                   link_only=False):
    recs = load(split)
    if link_only:  # records with no link or QR have nothing to paste in this configuration
        recs = [r for r in recs if r.get("url") or r["input_mode"] == "qr"]
    if limit:
        recs = random.Random(seed).sample(recs, min(limit, len(recs)))
    t0 = time.time()
    preds = await predict_all(recs, live, use_llm, message_llm, link_only=link_only)
    weights = weights or load_yaml("weights.yaml")
    th = load_yaml("thresholds.yaml")
    rng = random.Random(1)
    scam_ids = [r["id"] for r in recs if r["label"] == "scam" and r["url"]]
    known = {f: set(rng.sample(scam_ids, int(f * len(scam_ids)))) for f in (0.25, 0.5)}
    rep, scores = compute(recs, preds, weights, th, use_llm, message_llm, known)
    if message_llm:
        rep["message_llm_unanswered"] = sum(1 for p in preds if p["message_llm_score"] is None)
    if link_only:
        # What the user actually sees: how often the answer is "send me the message" instead of a verdict.
        lv = {lab: {} for lab in ("scam", "legit")}
        for r, p in zip(recs, preds):
            d = lv[r["label"]]
            d[p["risk_level"]] = d.get(p["risk_level"], 0) + 1
        rep["levels_by_label"] = lv
    rep["meta"] = {"split": split, "link_only": link_only, "llm": use_llm, "message_llm": message_llm, "live_lookups": live,
                   "seconds": round(time.time() - t0, 1), "weights": weights, "thresholds": th}
    if write:
        tag = f"{split}_{'llm' if use_llm else 'heuristic'}{'_linkonly' if link_only else ''}"
        d = REPORTS / tag
        d.mkdir(parents=True, exist_ok=True)
        (d / "report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        with open(d / "predictions.jsonl", "w", encoding="utf-8") as f:
            for i, (r, p) in enumerate(zip(recs, preds)):
                f.write(json.dumps({**p, "label": r["label"], "kind": r["kind"], **{a: scores[a][i] for a in ARM_ORDER}},
                                   ensure_ascii=False) + "\n")
        from eval.report_html import write_html
        write_html(rep, d / "report.html")
        rep["meta"]["report_dir"] = str(d.relative_to(ROOT))
    return rep


def print_table(rep):
    print(f"\n{rep['meta']['split']}{' LINK ONLY' if rep['meta'].get('link_only') else ''}  n={rep['n']} (scam {rep['n_scam']}, legit {rep['n_legit']})  llm={rep['meta']['llm']}")
    print(f"{'arm':16} {'TPR':>6} {'FPR':>6} {'Prec':>6} {'F1':>6} {'TPR@1%':>7} {'TPR@5%':>7} {'AUC':>6}")
    for arm in ARM_ORDER:
        a = rep["arms"][arm]
        d = a["default"]
        print(f"{arm:16} {d['tpr']:6.3f} {d['fpr']:6.3f} {d['precision']:6.3f} {d['f1']:6.3f} "
              f"{a['tpr_at_fpr_1']['tpr']:7.3f} {a['tpr_at_fpr_5']['tpr']:7.3f} {(a['auc'] or 0):6.3f}")
    b = rep["crosscheck_vs_url_only_tpr@5%fpr"]
    u = rep["crosscheck_vs_union_tpr@5%fpr"]
    print(f"\ncrosscheck - url_only   TPR@5%FPR: {b['mean']:+.3f}  95% CI [{b['ci95'][0]:+.3f}, {b['ci95'][1]:+.3f}]")
    print(f"crosscheck - union      TPR@5%FPR: {u['mean']:+.3f}  95% CI [{u['ci95'][0]:+.3f}, {u['ci95'][1]:+.3f}]")
    print("\ncontrols:", json.dumps(rep["controls"]["crosscheck"], ensure_ascii=False))
    print("\nablation (crosscheck minus rule):")
    for rule, a in sorted(rep["ablation"]["rules"].items(), key=lambda kv: kv[1]["delta_tpr_at_fpr_5"]):
        print(f"  {rule:24} fired={a['fired']:4}  ΔTPR@5%={a['delta_tpr_at_fpr_5']:+.3f}  ΔTPR={a['delta_tpr']:+.3f}  ΔFPR={a['delta_fpr']:+.3f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["dev", "test"])
    ap.add_argument("--llm", action="store_true", help="use the configured LLM for claims/OCR/judge")
    ap.add_argument("--message-llm", action="store_true", help="message_only arm = LLM classifier (extra call per record)")
    ap.add_argument("--live", action="store_true", help="live RDAP / Safe Browsing / sandbox lookups")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--link-only", action="store_true", help="send only the link / QR image, no message text")
    a = ap.parse_args()
    rep = asyncio.run(run_eval(a.split, a.limit, a.live, a.llm, a.message_llm, link_only=a.link_only))
    print_table(rep)
    if "levels_by_label" in rep:
        print("\nverdict shown to the user:", json.dumps(rep["levels_by_label"], ensure_ascii=False))
    print(f"\nreport: {rep['meta'].get('report_dir')}/report.html  ({rep['meta']['seconds']}s)")


if __name__ == "__main__":
    main()
