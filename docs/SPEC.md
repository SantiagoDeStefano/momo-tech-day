# Pay Crosscheck — Technical Specification

> In-chat scam checker for MoMo. A user forwards a **message, a link, or a screenshot containing a QR code** into chat, and gets back a **structured risk verdict with evidence and one concrete verification step**.
>
> **Core thesis (the novel part):** existing tools (Scamio, nTrust, MultiPhishNet) read messages/links/QR and look URLs up. Pay Crosscheck adds a **claim-vs-destination cross-check**: it extracts *which organization the message claims to be from* and *what it is asking the user to do*, then checks that against *the actual destination domain / requested channel*. The product bet is that this mismatch signal catches impersonation cases that URL-lookup-alone misses, **at the same false-alarm rate**.

This spec is written for an autonomous coding agent (Claude Code) + a small team. It is scoped to be buildable in ~3–4 weeks and to be **usable online by judges** (no local-only demo).

---

## 1. Goals & non-goals

### Goals
- Accept `text | url | image(QR/screenshot)` in a chat-style interface.
- Return a verdict: `risk_level`, human-readable **evidence**, and **one actionable verification step** — all in Vietnamese.
- Implement and **measure** the cross-check engine against two baselines (URL-only, message-only).
- Be deployed and callable online (web UI + REST API).

### Non-goals (MVP)
- **Payment QR (VietQR) → bank-account extraction is OUT of MVP scope.** (Stretch goal in §13.) MVP QR handling = decode QR → if it contains a URL, run the URL pipeline; if it contains transfer info, say "contains transfer data, out of scope for this check".
- No browser extension, no real MoMo integration — we ship a **standalone chat demo + API** that *simulates* the MoMo "Chat with MoMo" surface.
- No model training from scratch required. Use hosted LLM + small classifiers + rules.
- Not a blocklist replacement; we *consume* blocklists, we don't rebuild them.

---

## 2. Users & surfaces
- **Primary user:** a MoMo end-user who received something suspicious and wants to verify before paying.
- **Demo surfaces:**
  1. A chat web app that mimics "Chat with MoMo" (send text/link/image, get a verdict card).
  2. A REST API (`POST /v1/check`) that proves the logic can be embedded into a real app.

---

## 3. High-level architecture

```
┌────────────┐      ┌───────────────────────────────────────────────┐
│  Chat UI   │─────▶│                   API (FastAPI)                 │
│ (React)    │◀─────│  POST /v1/check                                 │
└────────────┘      │                                                 │
                    │   Orchestrator (async pipeline)                 │
                    │   ┌───────────┐  ┌──────────────┐               │
                    │   │  Ingest   │─▶│ URL Intel     │──┐            │
                    │   │ OCR + QR  │  │ blocklist/age │  │            │
                    │   └───────────┘  └──────────────┘  ▼            │
                    │   ┌──────────────┐        ┌───────────────────┐ │
                    │   │ Claim Extract │──────▶│  Cross-check      │ │
                    │   │ (LLM, struct) │       │  reasoner         │ │
                    │   └──────────────┘        │ (rules + LLM judge)│ │
                    │                           └─────────┬─────────┘ │
                    │                     ┌───────────────▼─────────┐ │
                    │                     │  Verdict assembler       │ │
                    │                     └──────────────────────────┘ │
                    └───────────────────────────────────────────────┘
                              │              │                │
                        Official-domain   Blocklist       LLM provider
                        registry (JSON)   APIs/feeds       (via gateway)
```

Everything is a pure function of a shared mutable `CheckContext` object (§7). Modules only read/write fields on it, which makes the evaluation ablation trivial (turn modules on/off).

---

## 4. End-to-end pipeline

1. **Ingest / normalize.**
   - If image: run OCR (Vietnamese) → `message_text`; run QR decode → `qr_payloads[]`.
   - Extract URLs from `message_text` + decoded QR via a URL regex + `tldextract`.
   - Normalize each URL: lowercase host, strip tracking params, resolve to **registrable domain** (eTLD+1).
2. **URL intelligence** (per URL, parallel): blocklist verdicts, allowlist/official-domain match, domain age (WHOIS/RDAP), optional sandboxed live fetch for title/text.
3. **Claim extraction** (LLM): from `message_text`, produce `claimed_org`, `requested_action`, `urgency`, `requested_channel` (see schema §7).
4. **Cross-check** (the core): combine claims + destination facts → `mismatch_findings[]` via deterministic rules, then an LLM judge resolves ambiguity and writes the Vietnamese evidence line.
5. **Verdict assembly:** aggregate signals → `risk_level` + `evidence[]` + `verification_step`. If a required input is missing (e.g. QR only, no message), ask one follow-up question instead of guessing.

---

## 5. Core: the cross-check engine (this is where the grade is won)

Two inputs:

**A. Claims (from the message):**
- `claimed_org`: e.g. "Giao Hàng Nhanh", "Vietcombank", "MoMo", or `null`.
- `requested_action`: enum-ish, e.g. `transfer_money | provide_otp | provide_card | login | install_app | update_address | pay_fee | none`.
- `requested_channel`: where the action happens, e.g. `external_url | reply_in_chat | phone_call`.
- `urgency`: `low | medium | high`.

**B. Destination facts (from URL intel):**
- `registrable_domain`, `official_match` (does the domain belong to `claimed_org`'s verified domain set?), `blocklist_verdict`, `domain_age_days`, `has_login_form` (if fetched).

**Deterministic mismatch rules** (each emits a finding with a weight; tune weights on the dev set, don't hardcode final numbers in the pitch):

| Rule | Condition | Why it's suspicious |
|------|-----------|---------------------|
| `ORG_DOMAIN_MISMATCH` | `claimed_org != null` AND URL present AND `official_match == false` | Claims to be org X but links to a domain not owned by X |
| `OTP_IN_CHAT` | `requested_action == provide_otp` AND `requested_channel == reply_in_chat` | Legit orgs never collect OTP via chat |
| `CREDENTIALS_ON_EXTERNAL` | `requested_action in {login, provide_card}` AND external URL AND not official | Credential harvesting pattern |
| `FEE_TO_RECEIVE` | `requested_action == pay_fee` + reward/prize language | "Pay a fee to receive a prize" pattern |
| `NEW_DOMAIN` | `domain_age_days < 30` | Phishing domains are short-lived |
| `BLOCKLISTED` | `blocklist_verdict == phishing` | Direct hit |
| `BRAND_IN_SUBDOMAIN` | brand token appears in subdomain/path but not in registrable domain (e.g. `vietcombank.secure-xyz.top`) | Classic lookalike |

The **LLM judge** only runs when rules are inconclusive or conflicting; it never overrides a hard `BLOCKLISTED` hit. Its job: (1) decide if the claim/destination pair is coherent, (2) write the one-sentence Vietnamese evidence string grounded ONLY in the findings passed to it (no hallucinated facts).

**Design rule:** every line of evidence shown to the user must trace to a concrete finding (a blocklist hit, a decoded domain, a rule). If nothing is verifiable, say so ("chưa xác minh được phần …") — this honesty is a scored behavior in the team's own eval.

---

## 6. Data contracts (JSON)

### Input (`POST /v1/check`)
```json
{
  "session_id": "string",
  "inputs": [
    {"type": "text", "value": "string"},
    {"type": "url", "value": "https://..."},
    {"type": "image", "value": "<base64 or storage ref>"}
  ],
  "locale": "vi"
}
```

### CheckContext (internal, mutable, passed through pipeline)
```json
{
  "message_text": "string|null",
  "qr_payloads": ["string"],
  "urls": [
    {
      "raw": "string",
      "registrable_domain": "string",
      "blocklist_verdict": "phishing|clean|unknown",
      "official_match": true,
      "domain_age_days": 12,
      "has_login_form": false,
      "fetch_title": "string|null"
    }
  ],
  "claims": {
    "claimed_org": "string|null",
    "requested_action": "transfer_money|provide_otp|provide_card|login|install_app|update_address|pay_fee|none",
    "requested_channel": "external_url|reply_in_chat|phone_call|none",
    "urgency": "low|medium|high"
  },
  "mismatch_findings": [
    {"rule": "ORG_DOMAIN_MISMATCH", "weight": 0.0, "detail_vi": "string"}
  ]
}
```

### Output (Verdict)
```json
{
  "risk_level": "danger|caution|likely_safe|insufficient",
  "score": 0.0,
  "evidence": [
    {"type": "blocklist|domain_mismatch|rule|domain_age", "text_vi": "string"}
  ],
  "verification_step": "string (one concrete action in Vietnamese)",
  "unverified": ["string"],
  "follow_up_question": "string|null"
}
```

`risk_level = insufficient` ⇒ populate `follow_up_question` (e.g. "Bạn dán giúp nội dung tin nhắn đi kèm mã QR này được không?").

---

## 7. Modules (implementation notes)

### 7.1 Ingest
- **QR decode:** `opencv` + `pyzbar` (or `qreader` for robustness on photos). A screenshot may contain multiple QRs.
- **OCR (Vietnamese):** use a hosted vision LLM for OCR+layout in one call (simplest, handles screenshots well), OR `easyocr`/`vietocr` offline. Prefer vision LLM for MVP speed; make it swappable behind an `OCRBackend` interface.
- **URL extraction:** regex + `tldextract`. Handle obfuscations: `hxxp`, `[.]`, spaces, unicode homoglyphs (normalize with `confusable_homoglyphs`).

### 7.2 URL intelligence
- **Blocklist / reputation:** Google Safe Browsing API; plus Vietnamese feeds (Tín Nhiệm Mạng / ChongLuaDao) if accessible. Wrap each source behind a `ReputationSource` interface; aggregate with "any-phishing ⇒ phishing".
- **Official-domain registry:** a curated JSON mapping `org → [verified_domains]` for the top VN banks, e-wallets, shippers, tax/gov. **This file is a core asset — build it by hand, ~50–100 orgs.** `official_match(url, org)` = registrable domain ∈ registry[org].
- **Domain age:** RDAP (preferred) / WHOIS. Cache aggressively.
- **Live fetch (optional, sandboxed — see §11):** headless fetch → title + visible text + "has password/otp input field?". Timeout 5s, no redirects auto-followed beyond 2 hops, never executed client-side.

### 7.3 Claim extraction — LLM, structured output
System prompt (sketch, final in `prompts/extract_vi.txt`):
```
You extract structured claims from a possibly-fraudulent Vietnamese message.
Return JSON only, matching the schema. Do NOT judge if it is a scam here.
Fields: claimed_org, requested_action, requested_channel, urgency.
If a field is not stated, use null / "none". Vietnamese slang, no-diacritics,
and mixed Vietnamese-English are expected — normalize meaning, don't translate.
```
Use the provider's structured-output / JSON mode. Validate against a Pydantic model; on invalid JSON, one retry, then fall back to `claims = nulls`.

### 7.4 Cross-check reasoner
- Pure-python rule functions in `crosscheck/rules.py`, each `(ctx) -> Finding | None`.
- Weights live in `config/weights.yaml` so the eval can tune them without code changes.
- LLM judge only for tie-break + evidence phrasing; prompt in `prompts/judge_vi.txt`; it receives ONLY the findings + claims + domain facts as JSON, and must ground every sentence in them.

### 7.5 Verdict assembler
- `score = aggregate(findings)` (start with weighted sum, clamp 0–1).
- Thresholds in config: `>=0.7 danger`, `0.4–0.7 caution`, `<0.4 likely_safe`.
- Always attach a `verification_step` chosen by the dominant finding (table in `config/verification_steps_vi.yaml`), e.g. mismatch ⇒ "Mở app chính thức để kiểm tra, đừng bấm link trong tin nhắn."

---

## 8. API design
- `POST /v1/check` → Verdict (see §6). Streaming optional (SSE) so the UI can show progressive evidence.
- `GET /v1/health`
- `POST /v1/eval/run` (internal, gated) → runs a dataset through the three arms (§12).
- Auth for MVP: a single demo API key (judges don't need accounts). Rate-limit per IP.

---

## 9. Frontend (chat demo)
- React + a minimal chat layout that *looks like* MoMo's help chat (don't clone MoMo branding 1:1 — label it clearly as a demo so it is not an impersonation).
- User can send: text, a pasted link, or upload/drag an image.
- Response renders as an **evidence card**: risk badge, bullet evidence, a highlighted verification step, and an "unverified" section.
- **Security UX:** any detected phishing URL is shown as **non-clickable, defanged** text (`hxxps://...`). Never render a live link to a flagged page.

---

## 10. Evaluation harness (the research question — build this early, not last)

**RQ:** Does claim↔destination cross-check increase impersonation detection at an equal false-positive rate, vs URL-lookup-only and message-only?

**Three arms**, same test set:
1. `url_only`: verdict from blocklist/age only.
2. `message_only`: LLM reads the text, no URL intel.
3. `crosscheck`: full pipeline.

**Metrics:** detection rate (recall on scam), **false-positive rate on legit**, precision, and **link↔QR consistency** (same URL sent as link vs as QR image must yield the same verdict — report disagreement rate).

**Splits:** stratify by scenario type (bank, shipper, tax/gov, e-commerce, reward) AND hold out **by registrable domain** so a domain never appears in both train/dev and test.

**Ablations:** drop each rule; report which rules carry the cross-check advantage. This table is the single most important slide.

Output a `report.json` + a static HTML chart. Freeze the test set before tuning.

---

## 11. Dataset construction (Vietnamese paired set)
The gap the team identified is real: no public VN set pairs *message + QR image + decoded URL + label across scenarios*. Build a small, honest one:
- **URLs / labels:** PhishVN (phishing + legitimate, with impersonation-scenario labels). Verify license (CC BY 4.0) and cite it.
- **QR-from-image:** CIC-Trap4Phish (QR phishing images) — *verify its actual contents/license before relying on it*; if it doesn't fit, generate QR images from PhishVN URLs with `qrcode` + screenshot-style backgrounds.
- **Messages:** reconstruct Vietnamese scam message templates from **public warnings** (bank/MoMo/police advisories). Do NOT scrape private chats.
- **Counterfactual control pairs (from the team's own design):**
  - same URL as link vs as QR,
  - fixed message, swap official ↔ lookalike domain,
  - fixed legit link, add an "OTP via chat" request.
  These controls are what let you attribute detection to the cross-check, not to the blocklist.
- Store as JSONL: `{message_text, url, qr_image_path, scenario, claimed_org, label, source}`.

---

## 12. Handling live malicious content — safety (non-optional)
- All live fetching runs server-side in a **sandbox** (isolated container, no creds, egress-limited), never in the user's browser.
- Never submit data into forms on a fetched page. Only read DOM text + detect input fields.
- Store only derived signals (title, has_login_form, domain), not full page captures of credential-harvest pages.
- Defang all flagged URLs in any UI/log output.
- Rate-limit + size-cap uploads; treat every uploaded image/URL as untrusted.

---

## 13. Stretch: payment-QR (VietQR) extraction
If time allows, decode VietQR (EMVCo TLV) → bank BIN + account number, and flag accounts seen in known scam reports. Keep behind a feature flag; out of MVP acceptance criteria.

---

## 14. Tech stack
- **Backend:** Python 3.12, FastAPI, Pydantic v2, `httpx` (async), `tldextract`, `opencv-python`, `pyzbar`/`qreader`, `python-whois`/RDAP client.
- **LLM:** one provider behind an `LLMClient` interface (structured output + vision). Keep model name in config.
- **Store:** SQLite for MVP (sessions, cache), Postgres if deployed.
- **Frontend:** React + Vite + Tailwind.
- **Deploy:** containerized; Google Cloud Run or HF Spaces (must be publicly reachable for judges). Sandbox fetcher as a separate restricted container/service.

---

## 15. Repo layout
```
pay-crosscheck/
  api/
    main.py                # FastAPI app, routes
    orchestrator.py        # pipeline runner over CheckContext
    schemas.py             # Pydantic models (§6)
    modules/
      ingest.py            # OCR + QR + URL extraction
      url_intel.py         # reputation, official_match, domain age, sandbox fetch
      claim_extract.py     # LLM structured extraction
      crosscheck/
        rules.py           # deterministic mismatch rules
        judge.py           # LLM tie-break + evidence phrasing
      verdict.py
    clients/llm.py
    config/
      weights.yaml
      thresholds.yaml
      official_domains.json   # CORE ASSET (hand-built)
      verification_steps_vi.yaml
    prompts/
      extract_vi.txt
      judge_vi.txt
  eval/
    run.py                 # three arms + metrics + report
    datasets/              # JSONL test sets
  web/                     # React demo chat
  sandbox/                 # isolated fetcher service
  README.md
```

---

## 16. Milestones
1. **Week 1 — skeleton + data contracts.** FastAPI `/v1/check` returns a stub Verdict. Ingest (QR+OCR+URL) working. `official_domains.json` seeded with ~30 orgs. Eval harness scaffold + 50 labeled pairs.
2. **Week 2 — detection core.** URL intel + claim extraction + rules + verdict. First eval run (3 arms) on ~200 pairs. Chat UI renders evidence cards.
3. **Week 3 — cross-check tuning + controls.** Add counterfactual control pairs; tune weights on dev; freeze test set; produce the ablation table. Sandbox fetcher.
4. **Week 4 — polish + deploy + demo.** Public deploy, demo script (delivery-impersonation + bank-OTP cases), 1-page usage PDF, slides, 3-min video.

**Acceptance (MVP done):** judges can open the URL, paste a scam message with a lookalike link (or upload a QR screenshot), and get a correct `danger` verdict with grounded Vietnamese evidence + a verification step; and `eval/run.py` prints the 3-arm comparison table.

---

## 17. Assumptions / open questions
- Confirm CIC-Trap4Phish contents + license before depending on it (fallback: synthesize QR images from PhishVN).
- Confirm which VN reputation feeds are programmatically accessible; if none, rely on Google Safe Browsing + domain-age + rules.
- LLM provider + whether its vision OCR is good enough on Vietnamese screenshots (benchmark on 20 samples in week 1; fall back to `vietocr` if weak).
- "AI is core" must be defensible: the graded value is the **claim-extraction + cross-check reasoning**, not the OCR or the blocklist lookup. Keep that framing in the pitch.
