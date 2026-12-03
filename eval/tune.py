"""Tune rule weights on the DEV split only (SPEC §7.4/§10). Never reads the test set.

Each arm gets its OWN weights (fair baselines): coordinate ascent maximising detection at the product's fixed
"caution" threshold, subject to FPR <= --max-fpr on dev. BLOCKLISTED stays fixed at 1.0 (a hard hit).
Writes api/config/weights.yaml (crosscheck = production) and eval/weights_arms.yaml (all arms).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from eval.run import ARM_ORDER, ARM_RULES, at_threshold, score  # noqa: E402

GRID = [round(x * 0.05, 2) for x in range(0, 21)]
NEG_GRID = [round(-x * 0.05, 2) for x in range(0, 13)]


def objective(y, preds, w, allowed, th, max_fpr):
    s = [score(p["rules"], w, allowed) for p in preds]
    m = at_threshold(y, s, th)
    return m["tpr"] - (10 * (m["fpr"] - max_fpr) if m["fpr"] > max_fpr else 0) - 0.001 * m["fpr"]


def tune_arm(y, preds, base, allowed, th, max_fpr, passes=3):
    w = dict(base)
    best = objective(y, preds, w, allowed, th, max_fpr)
    for _ in range(passes):
        for rule in sorted(allowed):
            # BLOCKLISTED stays 1.0. PAGE_* never fire offline (the eval cannot open pages), so tuning would
            # only ever see them at zero signal; their weights are hand-set in weights.yaml.
            if rule in ("BLOCKLISTED", "FREE_HOSTING") or rule.startswith("PAGE_"):
                continue
            for v in (NEG_GRID if rule == "OFFICIAL_DOMAIN_MATCH" else GRID):
                cand = {**w, rule: v}
                o = objective(y, preds, cand, allowed, th, max_fpr)
                if o > best + 1e-9:
                    best, w = o, cand
    return w, best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--preds", default=str(ROOT / "eval/reports/dev_heuristic/predictions.jsonl"))
    ap.add_argument("--max-fpr", type=float, default=0.02)
    a = ap.parse_args()
    preds = [json.loads(ln) for ln in open(a.preds, encoding="utf-8")]
    y = [p["label"] == "scam" for p in preds]
    base = yaml.safe_load((ROOT / "api/config/weights.yaml").read_text())
    th = yaml.safe_load((ROOT / "api/config/thresholds.yaml").read_text())["caution"]
    out = {}
    for arm in ARM_ORDER:
        w, o = tune_arm(y, preds, base, ARM_RULES[arm], th, a.max_fpr)
        s = [score(p["rules"], w, ARM_RULES[arm]) for p in preds]
        m = at_threshold(y, s, th)
        print(f"{arm:16} dev TPR={m['tpr']:.3f} FPR={m['fpr']:.3f}")
        out[arm] = {k: w[k] for k in sorted(ARM_RULES[arm])}
    (ROOT / "eval/weights_arms.yaml").write_text(
        "# Per-arm weights tuned on DEV by eval/tune.py. Do not edit by hand.\n" + yaml.safe_dump(out, sort_keys=True))
    prod = {**base, **out["crosscheck"]}
    (ROOT / "api/config/weights.yaml").write_text(
        "# Rule weights. Score = clamp(sum(weights of fired findings), 0, 1).\n"
        f"# Tuned on the DEV split by eval/tune.py (max dev FPR {a.max_fpr}). Do not quote as final numbers.\n"
        + yaml.safe_dump(prod, sort_keys=False))
    print("wrote api/config/weights.yaml and eval/weights_arms.yaml")


if __name__ == "__main__":
    main()
