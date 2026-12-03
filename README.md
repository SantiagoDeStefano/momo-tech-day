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

## Results with an LLM in the loop (frozen test set)

Same frozen test set, but claims come from **gpt-oss-120b on Amazon Bedrock**, and the `message_only`
arm is now *that model's own verdict from the message text alone* — the "a chat LLM can already do this"
baseline. Report: [`eval/reports/test_llm/report.html`](eval/reports/test_llm/report.html).

| Arm | TPR | FPR | TPR @ 5% FPR | TPR @ 1% FPR | AUC |
|---|---|---|---|---|---|
| URL lookup only | 30.0% | 0.8% | 30.0% | — | 0.647 |
| **gpt-oss-120b on the message alone** | 99.8% | **43.6%** | 52.9% | 9.3% | 0.946 |
| URL + message, no cross-check | 47.5% | 1.3% | 64.6% | — | 0.930 |
| **Cross-check (full)** | 87.4% | **1.0%** | **91.2%** | **87.4%** | 0.953 |

The text-only LLM flags **871 of 873 scams (99.8%)** and **398 of 913 legitimate messages (43.6%)** on
this test set. At the default caution threshold, cross-check flags **763 of 873 scams (87.4%)** and
**9 of 913 legitimate messages (1.0%)**. At a 1% false-alarm rate, the text-only LLM catches **9.3%** of
scams and cross-check catches **87.4%**.

**Where the LLM is structurally blind.** On the 180 official↔lookalike swap pairs — same message text,
only the domain differs — the LLM flags **100% of the scams and 98.9% of the legitimate twins**: it cannot
tell them apart, because the text is identical and it never checks the destination. Cross-check: 100% TPR
at 8.9% FPR. Per-pair accuracy on lookalikes carrying no brand token: **3.3% (LLM) vs 86.7% (cross-check)**.
The LLM also contradicts itself on **44.7%** of link-vs-QR twins of the same URL (cross-check: 6.0%).

**Where the LLM is better.** On the OTP control pairs (a legitimate link plus "send me your OTP") it gets
70% vs cross-check's 35%: that scam lives entirely in the text, and our weights under-score it.

So the defensible claim is not "an LLM cannot do this". It is: *an LLM is a strong claim extractor and a
poor verdict maker, because the evidence it needs is not in the text.* We use it for the first job and get
the decision from the destination check.

**Read before quoting these numbers:**
1. Most scam messages are built from templates the team wrote from public advisories, and the heuristic extractor was written by
   the same team. That is optimistic. The **`paraphrase`** subset (third-party scam texts from PhishVN, no org named) is the honest
   generalisation check: there cross-check gets **33%** vs URL-only 23%.
2. 75% of PhishVN scam URLs were paired with a message claiming an org (by brand token or scenario). The real-world share of scams
   that name an org is unknown. The gain is concentrated in exactly those cases.
3. Two bugs (sender resolution, link text leaking into claims) were found while reading test errors, then fixed. Numbers above are after the fix.
4. No scam domain in test is on the blocklist snapshot (held out by design). The report includes a sensitivity table for 25% / 50% coverage.
5. The LLM run is the section above, on gpt-oss-120b (the hackathon AWS account cannot reach Anthropic
   models on Bedrock). The offline table is unchanged and still the one to cite for the rule engine alone.
   Two caveats on the LLM baseline: (a) the model emits coarse probabilities (41 distinct values, clustered
   at 0.96/0.92/0.10), so `TPR @ fixed FPR` for that arm is sensitive to where a cluster falls — it reads
   52.9% on test but 11.3% on dev, and the AUC (0.946 / 0.866) is the stabler comparison; (b) 12 of 1,786
   classifier calls returned no answer even after a retry and are scored 0.5, neither scam nor safe.
6. **Three changes were made after the numbers above were first produced:** the `URGENT_UNKNOWN_LINK` rule, a heuristic pattern for
   "xác nhận thanh toán/giao dịch", and the SCB registry entry. They were prompted by hand-tested messages, not by reading test errors
   (a polite payment scam naming no organisation was labelled "likely safe"), and checked on dev first (offline: TPR 87.7% → 87.9%, FPR
   0.8% → 1.1%; the extra false positive is a legitimate `scba.gov.ar` link matching SCB's three-letter brand token). The frozen test set
   was then re-run once on 2026-11-27 and **every figure in the table above is unchanged** (the new rule fired on 46 test records without
   changing any verdict at the caution line). The freeze check now hashes the file with CRLF normalised, because git on Windows rewrites
   line endings and made the byte hash differ even though the content is identical to the frozen version.
7. **The frozen test set was re-run twice on 2026-12-03**, once per `--llm` configuration: the offline figures
   were not recomputed and no rule, weight or threshold was changed for either run. The first LLM run was
   discarded: 81 of its baseline classifier calls returned nothing and the harness scored a missing answer as
   0.0 ("safe"), handing the `message_only` arm a free miss on 70 scams and overstating our advantage. The
   client now retries once and an unanswered call scores 0.5; the table above is the corrected run.

## How it works

```
text / link / image ─▶ ingest (QR decode · local Vietnamese OCR or vision LLM · URL refang/normalise/homoglyph)
                    ─▶ URL intel (blocklist snapshot · Safe Browsing · official-domain registry · RDAP age · sandbox fetch)
                    ─▶ claim extraction (Claude, structured output; heuristic fallback)
                    ─▶ rules: URL · claim · CROSS (claim × destination)  ─▶ LLM judge (inconclusive band only, never overrides blocklist)
                    ─▶ verdict: danger | caution | likely_safe | insufficient + evidence + verification step
```

| Family | Rules |
|---|---|
| URL | `BLOCKLISTED`, `NEW_DOMAIN`, `BRAND_IN_SUBDOMAIN`, `BRAND_LOOKALIKE`, `HOMOGLYPH_DOMAIN`, `SUSPICIOUS_TLD` |
| Claim | `OTP_IN_CHAT`, `FEE_TO_RECEIVE`, `REWARD_LINK`, `SENSITIVE_REQUEST`, `URGENT_PRESSURE` |
| **Cross** | `ORG_DOMAIN_MISMATCH`, `CREDENTIALS_ON_EXTERNAL`, `URGENT_UNKNOWN_LINK` (no org named, but urgency + a link nobody in the registry owns), `OFFICIAL_DOMAIN_MATCH` (negative weight) |

- Every evidence line comes from a concrete finding. Anything not checked goes in `unverified` ("chưa xác minh được …").
- Flagged URLs are always defanged (`hxxps://ghn-vn[.]top`) and never rendered as links.
- A text that is only a link (no words) has no claim to cross-check, so it is treated like a bare link or QR: the verdict is
  `insufficient` with a follow-up question, unless the URL alone is clearly malicious (then `danger`).
- Core asset: [`api/config/official_domains.json`](api/config/official_domains.json), a hand-curated registry of 78 Vietnamese
  banks, e-wallets, shippers, shops, telcos and government bodies (plus `*.gov.vn`). **Verify entries before production use.**
  As of 2026-11-23 only MoMo, VIB, Techcombank, VNPost and SCB were cross-checked against pages published by those organisations
  (SCB was added after its own warning, VnExpress 22/8/2022, listed look-alike domains such as `scb.vn-eg.top`; the real one is `scb.com.vn`).
- The registry recognizes Green SM as a MobiFone partner for co-branded offers. It recognizes the CellphoneS short-link domain
  while leaving the redirect destination unverified. [Green SM partnership announcement](https://www.greensm.com/vn-vi/news/mobifone-va-xanh-sm-ky-ket-hop-tac-chien-luoc-thuc-day-he-sinh-thai-so-va-dich-vu-di-chuyen-thong-minh) ·
  [CellphoneS use of cps.onl](https://cellphones.com.vn/uu-dai-sinh-vien-hoc-sinh/laptop)
- MobiFone also publishes `mobifonemoney.vn` as the official website for its MobiFone Money service, including its app download page. [MobiFone Money service page](https://www.mobifone.vn/dich-vu-di-dong/dich-vu/mobifone-money-MobiFone%20Money) · [App download page](https://mobifonemoney.vn/tai-ve)
- Weights, thresholds and verification steps live in `api/config/*.yaml`. `eval/tune.py` rewrites the weights from dev only.

## Kiểm tra nhiều ảnh của một cuộc trò chuyện

Dán hoặc đính kèm tối đa ba ảnh theo thứ tự cuộc trò chuyện rồi gửi trong cùng một lượt. Pay Crosscheck đọc chữ theo từng ảnh
và phân tích chung. Khi ảnh sau yêu cầu trả tiền để nhận khoản hoàn hoặc phần thưởng được hứa ở ảnh trước, phần **Bằng chứng
từ cuộc trò chuyện** trích đoạn liên quan và ghi rõ số thứ tự ảnh.

Khi có Bedrock, model dùng ngữ cảnh chung để liên kết hai đoạn. Kết quả chỉ hiển thị trích dẫn có trong ảnh tương ứng.
Khi tắt Bedrock, app vẫn có thể đối chiếu các lời hứa và điều kiện trả tiền có cách diễn đạt rõ.

## Cảnh báo cụm tên miền

Dán một URL vào chat để xem **Đối chiếu cộng đồng**. Mục này hiện kết quả kể cả khi chưa tìm thấy cụm tương tự.
Khi URL có cùng mẫu tên với ít nhất hai tên miền đã ghi nhận, Pay Crosscheck hiển thị số tên miền đối chiếu và tối đa ba ví dụ đã vô hiệu hóa.
Nếu URL đã có trong blocklist, ứng dụng có thể hiện cả cụm chỉ có một tên miền liên quan.
Mẫu so khớp dựa vào phần tên miền đăng ký. Bộ đối chiếu bỏ số ở cuối tên và yêu cầu phần chữ đủ đặc trưng.
Tên miền trong danh bạ chính thức và các tài khoản trên nền tảng hosting dùng chung không được dùng làm bằng chứng cho cụm.

Tín hiệu này đặt ngưỡng tối thiểu **Cần cẩn trọng** và giúp sàng lọc các URL mới với danh sách hiện có. Quan hệ cùng chiến dịch
vẫn cần xác minh thêm. Dữ liệu mặc định là bản chụp PhishVN dùng cho blocklist, tổng hợp cả nguồn cộng đồng và các nguồn công khai.
Mục này dùng dữ liệu lưu sẵn và có thể chạy khi tắt Bedrock. Các báo cáo đánh giá đã công bố dùng luồng cũ. [PhishVN](https://data.mendeley.com/datasets/b97hxbxtpd/5)

Để bổ sung PhishTank, tải bản `online-valid.csv.bz2` về thư mục dữ liệu của app hoặc trỏ `PHISHTANK_FEED_PATH` tới file đã tải.
App đọc lại file khi file thay đổi, ghi rõ khi URL trùng báo cáo đã xác minh và dùng các hostname từ nguồn này để tìm cụm.
URL người dùng nhập được đối chiếu tại chỗ. Khi triển khai tải định kỳ, dùng API key theo hướng dẫn của PhishTank.
[PhishTank Developer Information](https://phishtank.org/developer_info.php)

## Run locally

```bash
python3 -m venv .venv && . .venv/bin/activate
```

```bash
pip install -r requirements-dev.txt
```

The built UI (`web/dist`) is committed, so this step is only needed after changing the UI —
and only this step needs Node:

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

Copy [`.env.example`](.env.example) to `.env` and fill it in; the app reads that file at startup
(real environment variables win over it, so a container deploy can ignore it). `.env` is gitignored.

| Var | Purpose |
|---|---|
| `AWS_BEARER_TOKEN_BEDROCK` + `AWS_REGION` | Claude in Amazon Bedrock (Bedrock API key). Or use the standard AWS credential chain. |
| `ANTHROPIC_API_KEY` | Alternative: Claude API directly |
| `LLM_PROVIDER` | `auto` (default: with AWS creds, a non-Anthropic `LLM_MODEL` uses `bedrock-converse`, otherwise `bedrock-runtime`) / `bedrock-converse` (any Bedrock model, e.g. gpt-oss) / `bedrock-runtime` (Claude) / `bedrock` (bedrock-mantle) / `anthropic` / `off` |
| `LLM_MODEL` | Default per provider: `openai.gpt-oss-120b-1:0` (bedrock-converse, text-only), `global.anthropic.claude-haiku-4-5-20251001-v1:0` (bedrock-runtime), `anthropic.claude-opus-5-5` (bedrock-mantle), `claude-opus-5-5` (anthropic). |
| `GSB_API_KEY` | Google Safe Browsing v4 (optional) |
| `SANDBOX_URL` | Sandboxed page fetcher, e.g. `http://sandbox:8081` (optional) |
| `RDAP_ENABLED` | Domain-age lookups via rdap.org (default `1`) |
| `DEMO_API_KEY` | If set, requests need `X-API-Key`. Build the UI with `VITE_API_KEY` to match. |
| `RATE_LIMIT_PER_MIN` | Per-IP limit (default 30) |
| `FEATURE_VIETQR` | Parse VietQR transfer QR codes (stretch feature, default on) |

Screenshots use local Tesseract when available, including with GPT OSS and with `LLM_PROVIDER=off`. Paste or attach an SMS
screenshot in chat to check its recognized text and links. The Docker image includes Tesseract and the Vietnamese and English
language data. For a native install, put `tesseract` on `PATH` and check that `tesseract --list-langs` lists `vie` and `eng`.
See the [Tesseract installation guide](https://tesseract-ocr.github.io/tessdoc/Installation.html) for local setup.
With no LLM key, claims use the heuristic extractor.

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

## Known limitations

- **Messages that name no organisation** only get the generic rules. On the `paraphrase` subset cross-check catches 33% vs 23% for URL-only.
- **Genuine payment links.** Scams that talk the victim into paying through a real MoMo link or QR (the Ví Trả Sau / Vay Nhanh "reward"
  scenario, MoMo advisories of [22/11/2023](https://www.momo.vn/tin-tuc/thong-bao/bay-lua-qua-duong-link-nhan-thuong-5198) and
  [18/10/2024](https://www.momo.vn/tin-tuc/thong-bao/canh-bao-mao-danh-momo-lua-dao-nhan-thuong-thong-6795)) point at the real
  domain, so domain cross-checking cannot flag them.
- **Screenshots.** OCR can misread one character of a domain, and a screenshot shows only the visible link text: shortened links or
  links hidden behind other text do not reveal the real address.
- **Registry coverage.** Only organisations in `official_domains.json` can be cross-checked, and most entries are unverified (see above).

## Safety (SPEC §12)

- Live fetching happens only in `sandbox/`: server-side, no JS, no form submission, max 2 redirects, 5s timeout, 1MB cap,
  SSRF guard against private/loopback/metadata IPs. Only derived signals are returned (title, password/OTP field present).
- Uploads are size-capped (6MB) and treated as untrusted. Per-IP rate limiting.

## Data & licences

- **PhishVN v3.1.1**, Mendeley Data, DOI [10.17632/b97hxbxtpd](https://data.mendeley.com/datasets/b97hxbxtpd), CC BY 4.0.
  Sources: NCSC "Tín Nhiệm Mạng", ChongLuaDao, OpenPhish, Tranco. Changes: sampled, paired with generated messages, QR images rendered.
- CIC-Trap4Phish was **not** used. Checked 2026-11-23: its QR subset is about 1M images generated by script from URLs of public
  phishing-email datasets, with no message text and no Vietnamese, and no licence is stated on the dataset page. It could only test QR
  decoding, not the claim-vs-destination check. QR images are generated from PhishVN URLs instead.
- Message templates (`eval/templates_vi.yaml`) are reconstructed from public advisories. No private chats were used.
