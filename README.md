# Pay Crosscheck

In-chat scam checker for the MoMo TechDay 2026 challenge. A user forwards a **message, a link, or a screenshot with a QR code**
and gets a **risk verdict + grounded Vietnamese evidence + one concrete verification step**.

**The novel part — claim-vs-destination cross-check.** Existing checkers look URLs up in blocklists. We also extract *who the
message claims to be* and *what it asks you to do*, then check that against *where the link actually goes*.
"Giao Hàng Nhanh" linking to `ghn-vn[.]top`, or "Vietcombank" linking to a brand-new domain with no brand name in it, is caught
even when no blocklist has seen the domain yet.

> Demo project. Not affiliated with or endorsed by MoMo. The chat UI is deliberately unbranded.

Full design: [`docs/SPEC.md`](docs/SPEC.md).

## Results (frozen test set, offline mode)

Test set: 1,786 records (873 scam / 913 legit), domains held out from the dev/blocklist data. Each arm's weights were tuned on
dev for that arm alone. Claims came from the **offline heuristic extractor** (no LLM). Full report:
[`eval/reports/test_heuristic/report.html`](eval/reports/test_heuristic/report.html).

| Arm | Scams flagged (TPR) | Legit flagged (FPR) | TPR @ 5% FPR |
|---|---|---|---|
| URL lookup only (blocklist, domain age, lookalike, TLD) | 30.0% | 0.8% | 30.0% |
| Message only | 29.2% | 2.4% | 29.2% |
| URL + message, **no** cross-check rules (control) | 42.7% | 0.5% | 58.1% |
| **Cross-check (full)** | **86.0%** | **0.1%** | **89.7%** |

- Cross-check − URL-only at equal 5% FPR: **+59.8 pts** (bootstrap 95% CI +56.6 to +63.0).
- Link vs QR of the same URL: **0% verdict disagreement** (150 pairs).
- Official↔lookalike swap pairs (same message, only the domain changes): 100% correct, including lookalikes with **no brand
  token** (URL-only gets 20% of those).

**Read before quoting these numbers:**
1. Most scam messages are built from templates the team wrote from public advisories, and the heuristic extractor was written by
   the same team. That is optimistic. The **`paraphrase`** subset (third-party scam texts from PhishVN, no org named) is the honest
   generalisation check: there cross-check gets **33%** vs URL-only 23%.
2. 75% of PhishVN scam URLs were paired with a message claiming an org (by brand token or scenario). The real-world share of scams
   that name an org is unknown. The gain is concentrated in exactly those cases.
3. Two bugs (sender resolution, link text leaking into claims) were found while reading test errors, then fixed. Numbers above are after the fix.
4. No scam domain in test is on the blocklist snapshot (held out by design). The report includes a sensitivity table for 25% / 50% coverage.
5. The LLM run (`--llm`) has not been run yet. It needs Bedrock credentials.

## How it works

```
text / link / image ─▶ ingest (QR decode · vision OCR · URL refang/normalise/homoglyph)
                    ─▶ URL intel (blocklist snapshot · Safe Browsing · official-domain registry · RDAP age · sandbox fetch)
                    ─▶ claim extraction (Claude, structured output; heuristic fallback)
                    ─▶ rules: URL · claim · CROSS (claim × destination)  ─▶ LLM judge (inconclusive band only, never overrides blocklist)
                    ─▶ verdict: danger | caution | likely_safe | insufficient + evidence + verification step
```

| Family | Rules |
|---|---|
| URL | `BLOCKLISTED`, `NEW_DOMAIN`, `BRAND_IN_SUBDOMAIN`, `BRAND_LOOKALIKE`, `HOMOGLYPH_DOMAIN`, `SUSPICIOUS_TLD` |
| Claim | `OTP_IN_CHAT`, `FEE_TO_RECEIVE`, `REWARD_LINK`, `SENSITIVE_REQUEST`, `URGENT_PRESSURE` |
| **Cross** | `ORG_DOMAIN_MISMATCH`, `CREDENTIALS_ON_EXTERNAL`, `OFFICIAL_DOMAIN_MATCH` (negative weight) |

- Every evidence line comes from a concrete finding. Anything not checked goes in `unverified` ("chưa xác minh được …").
- Flagged URLs are always defanged (`hxxps://ghn-vn[.]top`) and never rendered as links.
- Core asset: [`api/config/official_domains.json`](api/config/official_domains.json), a hand-curated registry of 76 Vietnamese
  banks, e-wallets, shippers, shops, telcos and government bodies (plus `*.gov.vn`). **Verify entries before production use.**
- Weights, thresholds and verification steps live in `api/config/*.yaml`. `eval/tune.py` rewrites the weights from dev only.

## Run locally

```bash
python3 -m venv .venv && . .venv/bin/activate
```

```bash
pip install -r requirements-dev.txt
```

```bash
(cd web && npm ci && npm run build)
```

```bash
uvicorn api.main:app --port 8000
```

Open http://localhost:8000 for the chat UI. API docs are at `/docs`.

```bash
curl -s localhost:8000/v1/check -H 'content-type: application/json' \
  -d '{"inputs":[{"type":"text","value":"[GHN] Don hang bi giu, thanh toan phi tai ghn-vn.top/pay"}]}'
```

`POST /v1/check?stream=true` streams stage events (SSE). `GET /v1/health` shows which LLM and reputation sources are active.

### Configuration (env vars)

| Var | Purpose |
|---|---|
| `AWS_BEARER_TOKEN_BEDROCK` + `AWS_REGION` | Claude in Amazon Bedrock (Bedrock API key). Or use the standard AWS credential chain. |
| `ANTHROPIC_API_KEY` | Alternative: Claude API directly |
| `LLM_PROVIDER` | `auto` (default) / `bedrock` / `anthropic` / `off` |
| `LLM_MODEL` | Default `anthropic.claude-opus-5-5` (Bedrock). `anthropic.claude-haiku-5-5` is much cheaper. |
| `GSB_API_KEY` | Google Safe Browsing v4 (optional) |
| `SANDBOX_URL` | Sandboxed page fetcher, e.g. `http://sandbox:8081` (optional) |
| `RDAP_ENABLED` | Domain-age lookups via rdap.org (default `1`) |
| `DEMO_API_KEY` | If set, requests need `X-API-Key`. Build the UI with `VITE_API_KEY` to match. |
| `RATE_LIMIT_PER_MIN` | Per-IP limit (default 30) |
| `FEATURE_VIETQR` | Parse VietQR transfer QR codes (stretch feature, default on) |

Without any LLM key the app still works. Claims then come from the heuristic extractor, and OCR of screenshot text is skipped
(QR decoding still works).

## Evaluation

```bash
bash eval/download_phishvn.sh
```

```bash
python eval/build_blocklist.py
```

```bash
python eval/build_dataset.py
```

```bash
python eval/run.py --split dev && python eval/tune.py
```

```bash
python eval/run.py --split test
```

```bash
python eval/run.py --split test --llm --message-llm
```

- `build_dataset.py` writes `eval/datasets/{dev,test}.jsonl` and QR images. The test set is **frozen**: `eval/run.py` refuses
  to run if `test.jsonl` no longer matches `eval/datasets/test.sha256`.
- Splits follow PhishVN's split, grouped by registrable domain: dev ← PhishVN val, test ← PhishVN test. The blocklist snapshot
  uses PhishVN train only.
- Controls: link↔QR twins, official↔lookalike swaps (synthetic lookalikes and real no-brand phishing domains), and
  "legit link + OTP-in-chat" pairs.
- Output: `eval/reports/<split>_<mode>/report.{json,html}` + `predictions.jsonl`.

## Deploy

One container serves API + UI:

```bash
docker build -t pay-crosscheck . && docker run -p 8000:8000 -e AWS_BEARER_TOKEN_BEDROCK=... pay-crosscheck
```

It runs on Cloud Run, HF Spaces (Docker) or any container host. `docker compose up` also starts the sandbox fetcher as a separate
locked-down container (read-only, no capabilities, not published).

## Safety (SPEC §12)

- Live fetching happens only in `sandbox/`: server-side, no JS, no form submission, max 2 redirects, 5s timeout, 1MB cap,
  SSRF guard against private/loopback/metadata IPs. Only derived signals are returned (title, password/OTP field present).
- Uploads are size-capped (6MB) and treated as untrusted. Per-IP rate limiting.

## Data & licences

- **PhishVN v3.1.1**, Mendeley Data, DOI [10.17632/b97hxbxtpd](https://data.mendeley.com/datasets/b97hxbxtpd), CC BY 4.0.
  Sources: NCSC "Tín Nhiệm Mạng", ChongLuaDao, OpenPhish, Tranco. Changes: sampled, paired with generated messages, QR images rendered.
- CIC-Trap4Phish was **not** used (contents/licence unverified). QR images are generated from PhishVN URLs instead.
- Message templates (`eval/templates_vi.yaml`) are reconstructed from public advisories. No private chats were used.
