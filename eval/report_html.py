"""Static HTML report for eval/run.py (inline SVG, light + dark, no external assets)."""
from __future__ import annotations

import html
import json

ARMS = ["url_only", "message_only", "union_no_cross", "crosscheck"]
LABEL = {"url_only": "URL lookup only", "message_only": "Message only", "union_no_cross": "URL + message (no cross-check)",
         "crosscheck": "Cross-check (full)"}

CSS = """
:root{--surface:#fcfcfb;--panel:#f4f3f0;--ink:#0b0b0b;--ink2:#52514e;--muted:#8a8984;--grid:#e4e3df;
--accent:#2a78d6;--base:#a9a8a2;--pos:#1baf7a;--neg:#e34948;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--surface:#1a1a19;--panel:#232322;--ink:#f0efec;--ink2:#c3c2b7;
--muted:#8f8e88;--grid:#383835;--accent:#3987e5;--base:#6d6c67;--pos:#199e70;--neg:#e66767;color-scheme:dark}}
:root[data-theme=dark]{--surface:#1a1a19;--panel:#232322;--ink:#f0efec;--ink2:#c3c2b7;--muted:#8f8e88;--grid:#383835;
--accent:#3987e5;--base:#6d6c67;--pos:#199e70;--neg:#e66767;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--surface);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 64px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 8px}
p.sub,.note{color:var(--ink2)}.note{font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
.card{background:var(--panel);border-radius:12px;padding:14px 16px}.card h3{margin:0 0 6px;font-size:14px;color:var(--ink2);font-weight:600}
svg text{fill:var(--ink2);font-size:12px}svg .val{fill:var(--ink);font-weight:600}svg .gl{stroke:var(--grid)}
svg rect.m{transition:opacity .15s}svg rect.m:hover{opacity:.8}
table{border-collapse:collapse;width:100%;font-size:13px;font-variant-numeric:tabular-nums}
th,td{padding:6px 8px;border-bottom:1px solid var(--grid);text-align:right}th:first-child,td:first-child{text-align:left}
th{color:var(--ink2);font-weight:600}.wrap{overflow-x:auto}.pos{color:var(--pos)}.neg{color:var(--neg)}
.kpi{display:flex;gap:24px;flex-wrap:wrap;margin:16px 0}.kpi div{min-width:160px}.kpi b{display:block;font-size:28px}
.kpi span{color:var(--ink2);font-size:13px}
"""


def _bars(values: dict, fmt="{:.1%}", vmax=None) -> str:
    """Horizontal bar chart, one series; cross-check highlighted, baselines neutral; value labels at bar ends."""
    rows = len(values)
    w, bh, gap = 330, 22, 12
    vmax = vmax or max(max(values.values()), 1e-9)
    h = rows * (bh + gap) + 8
    out = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="bar chart">']
    for i, (arm, v) in enumerate(values.items()):
        y = 4 + i * (bh + gap)
        bw = max(2, (w - 160) * v / vmax)
        color = "var(--accent)" if arm == "crosscheck" else "var(--base)"
        out.append(f'<text x="0" y="{y + 15}">{html.escape(LABEL[arm].split(" (")[0])}</text>')
        out.append(f'<rect class="m" x="104" y="{y}" width="{bw:.1f}" height="{bh}" rx="4" fill="{color}">'
                   f'<title>{html.escape(LABEL[arm])}: {fmt.format(v)}</title></rect>')
        out.append(f'<text class="val" x="{104 + bw + 6:.1f}" y="{y + 15}">{fmt.format(v)}</text>')
    out.append("</svg>")
    return "".join(out)


def _pct(x):
    return "–" if x is None else f"{x:.1%}"


def write_html(rep: dict, path) -> None:
    m = rep["meta"]
    a = rep["arms"]
    diff = rep["crosscheck_vs_url_only_tpr@5%fpr"]
    diffu = rep["crosscheck_vs_union_tpr@5%fpr"]
    tpr = {k: a[k]["default"]["tpr"] for k in ARMS}
    fpr = {k: a[k]["default"]["fpr"] for k in ARMS}
    t5 = {k: a[k]["tpr_at_fpr_5"]["tpr"] for k in ARMS}

    main_rows = "".join(
        f"<tr><td>{LABEL[k]}</td><td>{_pct(a[k]['default']['tpr'])}</td><td>{_pct(a[k]['default']['fpr'])}</td>"
        f"<td>{_pct(a[k]['default']['precision'])}</td><td>{a[k]['default']['f1']:.3f}</td>"
        f"<td>{_pct(a[k]['tpr_at_fpr_1']['tpr'])}</td><td>{_pct(a[k]['tpr_at_fpr_5']['tpr'])}</td>"
        f"<td>{(a[k]['auc'] or 0):.3f}</td></tr>" for k in ARMS)

    abl = sorted(rep["ablation"]["rules"].items(), key=lambda kv: (kv[1]["delta_tpr"], kv[1]["delta_tpr_at_fpr_5"]))
    abl_rows = "".join(
        f"<tr><td>{r}</td><td>{v['fired']}</td>"
        f"<td class='{'neg' if v['delta_tpr'] < 0 else ''}'>{v['delta_tpr']:+.1%}</td>"
        f"<td class='{'neg' if v['delta_fpr'] > 0 else ''}'>{v['delta_fpr']:+.1%}</td>"
        f"<td>{v['delta_tpr_at_fpr_5']:+.1%}</td></tr>" for r, v in abl)

    def group_table(key):
        rows = "".join(
            f"<tr><td>{html.escape(g)}</td><td>{v['n']}</td><td>{v['n_scam']}</td>"
            + "".join(f"<td>{_pct(v[k]['tpr']) if v['n_scam'] else '–'}</td>" for k in ARMS)
            + "".join(f"<td>{_pct(v[k]['fpr']) if v['n'] - v['n_scam'] else '–'}</td>" for k in ("url_only", "crosscheck"))
            + "</tr>" for g, v in rep[f"by_{key}"].items())
        head = "".join(f"<th>TPR {LABEL[k].split(' (')[0]}</th>" for k in ARMS)
        return (f"<div class='wrap'><table><tr><th>{key}</th><th>n</th><th>scam</th>{head}"
                f"<th>FPR URL-only</th><th>FPR cross-check</th></tr>{rows}</table></div>")

    c = rep["controls"]
    ctrl_rows = "".join(
        f"<tr><td>{LABEL[k]}</td><td>{_pct(c[k]['link_vs_qr_disagreement'])}</td>"
        f"<td>{_pct(c[k]['swap_pair_accuracy'].get('swap_synthetic_lookalike'))}</td>"
        f"<td>{_pct(c[k]['swap_pair_accuracy'].get('swap_nobrand_real_phish'))}</td>"
        f"<td>{_pct(c[k]['otp_pair_accuracy'])}</td></tr>" for k in ARMS)

    sens = rep.get("blocklist_coverage_sensitivity_tpr@5%fpr", {})
    sens_rows = "".join(f"<tr><td>{float(f):.0%} of scam domains already blocklisted</td>"
                        + "".join(f"<td>{_pct(v[k])}</td>" for k in ("url_only", "union_no_cross", "crosscheck")) + "</tr>"
                        for f, v in sens.items())

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pay Crosscheck Eval</title><style>{CSS}</style></head><body><main>
<h1>Pay Crosscheck — evaluation report</h1>
<p class="sub">Split <b>{m['split']}</b> · n={rep['n']} ({rep['n_scam']} scam / {rep['n_legit']} legit) ·
claims: <b>{'LLM' if m['llm'] else 'heuristic (no LLM)'}</b> · live lookups: {m['live_lookups']} · {m['seconds']}s</p>
<div class="kpi">
<div><b>{diff['mean']:+.1%}</b><span>TPR @ 5% FPR, cross-check − URL-only<br>95% CI [{diff['ci95'][0]:+.1%}, {diff['ci95'][1]:+.1%}]</span></div>
<div><b>{diffu['mean']:+.1%}</b><span>TPR @ 5% FPR, cross-check − (URL + message)<br>95% CI [{diffu['ci95'][0]:+.1%}, {diffu['ci95'][1]:+.1%}]</span></div>
<div><b>{_pct(c['crosscheck']['link_vs_qr_disagreement'])}</b><span>link vs QR verdict disagreement<br>({c['crosscheck']['link_vs_qr_pairs']} pairs)</span></div>
</div>
<h2>Detection vs false alarms (product threshold: caution ≥ {m['thresholds']['caution']})</h2>
<div class="grid">
<div class="card"><h3>Scams flagged (TPR)</h3>{_bars(tpr, vmax=1)}</div>
<div class="card"><h3>Legit messages wrongly flagged (FPR)</h3>{_bars(fpr, vmax=max(0.05, max(fpr.values())))}</div>
<div class="card"><h3>Scams flagged at an equal 5% false-alarm budget</h3>{_bars(t5, vmax=1)}</div>
</div>
<div class="wrap"><table><tr><th>Arm</th><th>TPR</th><th>FPR</th><th>Precision</th><th>F1</th><th>TPR@1%FPR</th><th>TPR@5%FPR</th><th>AUC</th></tr>{main_rows}</table></div>
<p class="note">Each arm is tuned on the dev split for itself (eval/tune.py). "URL + message (no cross-check)" uses every URL and message signal
but none of the claim↔destination rules — the gap between it and the full cross-check is the effect of the cross-check itself.</p>

<h2>Ablation: drop one rule from the cross-check</h2>
<div class="wrap"><table><tr><th>Rule removed</th><th>fired</th><th>ΔTPR</th><th>ΔFPR</th><th>ΔTPR@5%FPR</th></tr>{abl_rows}</table></div>

<h2>Counterfactual controls</h2>
<div class="wrap"><table><tr><th>Arm</th><th>Link↔QR disagreement</th><th>Swap pairs right (lookalike)</th><th>Swap pairs right (no-brand real phish)</th><th>OTP-added pairs right</th></tr>{ctrl_rows}</table></div>
<p class="note">A pair is "right" when the official/base version is not flagged and the altered version is flagged.</p>

<h2>By scenario</h2>{group_table('scenario')}
<h2>By record family</h2>{group_table('kind')}
<p class="note"><b>Read this before quoting numbers.</b> "phishvn_url" and control records use message templates written by the team from
public advisories, and the offline heuristic extractor was written by the same team — results there are optimistic.
"paraphrase" uses third-party scam texts (PhishVN p3) with no organisation named: it is the honest generalisation check.</p>

<h2>Sensitivity: if blocklists already knew some test domains</h2>
<div class="wrap"><table><tr><th>Scenario</th><th>URL-only</th><th>URL + message</th><th>Cross-check</th></tr>{sens_rows}</table></div>
<p class="note">The test split holds out registrable domains and the blocklist snapshot is built from the train split, so on the real test set no
scam domain is blocklisted (the "brand-new domain" case). This table simulates partial blocklist coverage (TPR @ 5% FPR).</p>

<h2>Raw report</h2><details><summary>report.json</summary><pre style="white-space:pre-wrap;font-size:11px">{html.escape(json.dumps(rep, indent=1, ensure_ascii=False))}</pre></details>
<p class="note">Data: PhishVN v3.1.1 (Mendeley Data, DOI 10.17632/b97hxbxtpd, CC BY 4.0) — NCSC Tín Nhiệm Mạng, ChongLuaDao, Tranco. Demo project, not affiliated with MoMo.</p>
</main></body></html>"""
    path.write_text(doc, encoding="utf-8")
