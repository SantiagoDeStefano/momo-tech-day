# Pay Crosscheck

## 1. Project Introduction

> **Live demo:** http://34.229.123.133:8000/ — no account needed. Health check: http://34.229.123.133:8000/v1/health

**Pay Crosscheck** is an in-chat scam checker for Vietnamese users, built for MoMo TechDay 2026. The user pastes what
they received (a message, a link, a screenshot or a QR code) and gets back a risk level (`Nguy hiểm`, `Cần cẩn trọng`,
`Có vẻ an toàn` or `Chưa đủ thông tin`), the evidence behind it in Vietnamese, and one concrete step to verify it safely.

Key functionality:

- **Claim-vs-destination cross-check.** It finds who the message claims to be ("Vietcombank", "Giao Hàng Nhanh") and compares
  that with the domain the link actually goes to, using a registry of official domains. This catches new scam domains that no
  blocklist has seen yet.
- **Link checks.** Blocklist snapshot, look-alike and homoglyph domains, risky TLDs, free hosting platforms, domain age (RDAP),
  optional Google Safe Browsing and PhishTank.
- **Page inspection.** An isolated sandbox opens the link in headless Chromium and reports whether the page asks for an OTP,
  card number, password or CCCD, pushes an APK, or impersonates a known brand. Requests to private networks are blocked.
- **Screenshots and QR codes.** QR decoding (OpenCV), Vietnamese OCR (Tesseract), VietQR transfer codes, and checking up to three
  screenshots of one conversation together.
- **Campaign context.** Links to domains that share a naming pattern or lead to the same landing page as reported phishing.
- **Safe output.** Flagged links are always shown defanged (`hxxps://example[.]top`) and never as clickable links.

User guide (Vietnamese): [docs/HUONG_DAN_SU_DUNG.md](docs/HUONG_DAN_SU_DUNG.md).

The product is a demo. It is not affiliated with or endorsed by MoMo. Full design: [docs/SPEC.md](docs/SPEC.md). Evaluation
results, rule tables and limitations: [docs/DETAILS.md](docs/DETAILS.md).

## 2. Technologies Used

| Category | Technology | Purpose in the project |
|---|---|---|
| Languages | Python 3.12+ | API, rule engine, sandbox, evaluation scripts |
| | JavaScript (JSX) | Web chat UI |
| | Bash | Dev launcher (`scripts/dev.sh`), dataset download |
| Frameworks | FastAPI + Uvicorn | HTTP API (`/v1/check`, `/v1/health`), serves the built UI |
| | React 18 + Vite 5 + Tailwind CSS 4 | Chat UI in `web/`, built to `web/dist` |
| | Playwright + Chromium | Headless browser in the page-inspection sandbox |
| Storage | SQLite (Python standard library) | Local cache of LLM, RDAP and page-inspection results in `.data/` |
| | JSON / YAML / text files | Official-domain registry, weights, thresholds, blocklist snapshot |
| External services | Amazon Bedrock (`openai.gpt-oss-120b-1:0`, Converse API) | LLM for claim extraction and the final review (optional) |
| | Anthropic API / Claude on Bedrock | Alternative LLM provider, also used for vision OCR (optional) |
| | rdap.org | Domain registration age (optional, on by default) |
| | Google Safe Browsing v4 | Reputation lookup (optional, needs an API key) |
| OCR | Tesseract (`vie`, `eng`) | Reads text and links from screenshots locally |
| Tools | Docker, Docker Compose | Container build for the API and the sandbox |
| | pytest | Test suite |
| | Git, GitHub | Version control |
| Deployment | Linux VM (e.g. AWS EC2) with systemd, or any Docker host | Hosting the demo |

## 3. Installation and Execution Guide

### 3.1 Prerequisites

| Software | Version | Needed for |
|---|---|---|
| Python | 3.12 or newer | Everything (tested with 3.12 in Docker and 3.13 locally) |
| Git | any | Cloning the repository |
| Tesseract OCR + Vietnamese language data | 5.x | Reading screenshots (optional: text and links work without it) |
| Chromium (installed by Playwright) | bundled with Playwright 1.63.0 | Page inspection (optional: falls back to HTML-only reading) |
| Node.js | 22 | Only if you change the UI (the built UI in `web/dist` is committed) |
| Docker + Docker Compose | recent | Only for the Docker route |

Linux or WSL2 on Windows is recommended. The commands below are for Ubuntu/Debian; on macOS use `brew install tesseract tesseract-lang`.

### 3.2 Get the code and install dependencies

```bash
git clone https://github.com/SantiagoDeStefano/momo-tech-day.git
cd momo-tech-day
```

```bash
sudo apt update && sudo apt install -y python3-venv tesseract-ocr tesseract-ocr-vie
```

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
```

`requirements-dev.txt` installs the API, the sandbox (Playwright) and the test tools. For a server that only runs the app,
`pip install -r requirements.txt -r sandbox/requirements.txt` is enough.

```bash
python -m playwright install --with-deps chromium
```

This downloads Chromium for page inspection. It may ask for `sudo` to install system libraries.

### 3.3 Configure environment variables

```bash
cp .env.example .env
```

Edit `.env`. The app reads it at startup; real environment variables take precedence. **Never commit `.env`** (it is gitignored).

| Variable | Default | Meaning |
|---|---|---|
| `LLM_PROVIDER` | `auto` | `bedrock-converse`, `bedrock-runtime`, `bedrock`, `anthropic`, `off`, or `auto` (pick from available keys) |
| `LLM_MODEL` | provider default | e.g. `openai.gpt-oss-120b-1:0` (Bedrock) or `claude-haiku-4-5` (Anthropic) |
| `AWS_BEARER_TOKEN_BEDROCK` | empty | Bedrock API key. Alternatively the standard AWS credential chain (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, instance role) |
| `AWS_REGION` | `us-east-1` | Bedrock region |
| `ANTHROPIC_API_KEY` | empty | For `LLM_PROVIDER=anthropic` |
| `SANDBOX_URL` | `http://127.0.0.1:8081` | Page-inspection service; set it empty to turn page inspection off |
| `SANDBOX_TIMEOUT_S` | `16` | Time limit for one page inspection |
| `RDAP_ENABLED` | `1` | Domain-age lookups via rdap.org |
| `GSB_API_KEY` | empty | Google Safe Browsing v4 key (optional) |
| `PHISHTANK_FEED_PATH` | `.data/phishtank-online-valid.csv.bz2` | Local PhishTank dump (optional) |
| `CAMPAIGN_PAGES_PATH` | `.data/campaign-pages.json` | Reviewed landing-page signals for campaign matching (optional) |
| `DEMO_API_KEY` | empty | If set, API requests need the `X-API-Key` header |
| `RATE_LIMIT_PER_MIN` | `30` | Requests per minute per client |
| `PC_DATA_DIR` | `.data/` | Cache and optional data files |

**Without any LLM key the app still runs**: claim extraction falls back to built-in heuristics and every other check works.

### 3.4 Run the application (recommended: two local processes)

```bash
bash scripts/dev.sh
```

This starts:

- the page-inspection sandbox on `http://127.0.0.1:8081` (local only);
- the API and the web UI on **http://localhost:8000**.

Open **http://localhost:8000** and paste a message, a link or a screenshot. Other URLs:

- `http://localhost:8000/v1/health`: status of the LLM, the sandbox and the data sources;
- `http://localhost:8000/docs`: interactive API documentation (OpenAPI).

To run the two services by hand instead:

```bash
python -m uvicorn --app-dir sandbox app:app --host 127.0.0.1 --port 8081
```

```bash
python -m uvicorn api.main:app --port 8000
```

**Offline demo pages.** `bash scripts/dev.sh --demo` also serves fake scam pages on `http://127.0.0.1:8099`
(`/bank-login`, `/js-gift`, `/momo-step1`, `/apk`, `/shop`...) and lets the sandbox open them. Use this only on your own
machine: it sets `SANDBOX_ALLOW_PRIVATE=1`, which must never be set on a server.

Sample input to try:

```
[Vietcombank] Tài khoản của Quý khách sẽ bị tạm khoá do chưa cập nhật sinh trắc học. Vui lòng xác thực trước 24h tại vietcombank-xacthuc.top
```

Expected: `Nguy hiểm`, with evidence that the link is not on Vietcombank's official domain.

### 3.5 Run with Docker

```bash
cp .env.example .env
docker compose up -d --build
```

This builds two containers: `api` (API and UI, with Tesseract) on **http://localhost:8000**, and `sandbox` (Chromium,
read-only filesystem, no capabilities, port not published). Docker Compose reads `.env` for the LLM keys. Stop with
`docker compose down`.

A single container without page inspection:

```bash
docker build -t pay-crosscheck . && docker run -p 8000:8000 --env-file .env -e SANDBOX_URL= pay-crosscheck
```

The first build downloads Chromium and system packages and takes several minutes. The compose setup was written for this
project but its full build has not been timed on a clean machine: BDCHAN.

### 3.6 Tests and evaluation

```bash
pytest
```

The tests never touch the network or an LLM (`tests/conftest.py` turns them off). Current state on `main`: 103 pass, 3 fail in
`tests/test_conversation_context.py` (the test's fake OCR returns a string, while the code now expects an `OCRResult`).

```bash
python eval/run.py --split dev
```

Offline evaluation on the development set; writes a report to `eval/reports/dev_heuristic/`. Add `--link-only` to send only
the link or QR without the message. The frozen test set (`--split test`) is reserved; see [docs/DETAILS.md](docs/DETAILS.md).

## 4. Available Assets and Resources

### Included in the repository

| Asset | Location | Purpose |
|---|---|---|
| Official-domain registry | `api/config/official_domains.json` | 86 Vietnamese and international organisations (banks, e-wallets, shippers, shops, telcos, government, platforms) and their official domains. Hand-curated; most entries are not verified with the organisations |
| Blocklist snapshot | `api/config/blocklist_snapshot.txt` | About 13,300 known phishing domains from the PhishVN training split |
| Rule weights | `api/config/weights.yaml`, `eval/weights_arms.yaml` | Score of each rule, tuned on the dev split by `eval/tune.py` (page rules are hand-set) |
| Thresholds | `api/config/thresholds.yaml` | Score limits for `danger` and `caution`, judge band |
| Verification steps | `api/config/verification_steps_vi.yaml` | Vietnamese advice shown to the user, one per rule |
| LLM prompts | `api/prompts/extract_vi.txt`, `api/prompts/judge_vi.txt` | Instructions for claim extraction and the final review |
| Evaluation datasets | `eval/datasets/dev.jsonl` (883 records), `eval/datasets/test.jsonl` (1,786, frozen, hash in `test.sha256`) | Labelled scam and legitimate messages with links |
| QR images | `eval/datasets/qr/` (210 PNG) | QR codes generated from dataset URLs, for the QR input mode |
| Message templates | `eval/templates_vi.yaml` | Scam message templates reconstructed from public advisories |
| Evaluation reports | `eval/reports/` | HTML/JSON reports and per-record predictions |
| Built web UI | `web/dist/` | Static files served by the API (no Node.js needed to run) |
| Demo scam pages | `scripts/demo_pages.py` | Local fake phishing pages for the page-inspection demo and tests |
| Design and documentation | `docs/SPEC.md`, `docs/DETAILS.md`, `docs/pay-crosscheck-flow.png` | Specification, detailed results and limitations, flow diagram |
| Environment template | `.env.example` | All settings with comments |
| Container setup | `Dockerfile`, `sandbox/Dockerfile`, `docker-compose.yml` | Docker build and run |

### Obtained separately (not in the repository)

| Asset | How to obtain | Needed for |
|---|---|---|
| LLM access | Amazon Bedrock API key or AWS credentials with `bedrock:InvokeModel`, or an Anthropic API key | LLM claim extraction and review (optional) |
| PhishVN v3.1.1 raw data | `bash eval/download_phishvn.sh` (Mendeley Data, CC BY 4.0), saved to `eval/datasets/raw/` | Rebuilding the datasets and the blocklist only |
| PhishTank dump | Download `online-valid.csv.bz2` from phishtank.org (free account) to `.data/phishtank-online-valid.csv.bz2` | Community report lookup (optional) |
| Reviewed campaign pages | Team-prepared `campaign-pages.json` in `.data/` (format in [docs/DETAILS.md](docs/DETAILS.md)) | Same-landing-page campaign matching (optional) |
| Google Safe Browsing key | Google Cloud console | Safe Browsing lookup (optional) |
| Chromium | `python -m playwright install --with-deps chromium` | Page inspection |
| Tesseract language data | `tesseract-ocr-vie` package | Vietnamese OCR |

**Pre-trained models and weights:** none are stored in the repository. The project trains no machine-learning model; the
LLM is called as a hosted service, and Tesseract ships its own language models through the system package.

## 5. Open-Source Libraries

From `requirements.txt`, `sandbox/requirements.txt`, `requirements-dev.txt` and `web/package.json`:

| Library | Version | Purpose |
|---|---|---|
| fastapi | 0.165.0 | API framework (app and sandbox) |
| uvicorn[standard] | 0.54.0 | ASGI server |
| pydantic | 2.14.4 | Data models and validation |
| httpx | 0.28.1 | HTTP client (RDAP, Safe Browsing, sandbox calls, pinned-IP static fetch) |
| tldextract | 5.4.0 | Registrable-domain parsing, including private suffixes such as `pages.dev` |
| PyYAML | 6.0.4 | Config files |
| opencv-python-headless | 5.1.0.95 | QR code detection and decoding, image preprocessing |
| numpy | 2.5.5 | Image arrays for OpenCV and OCR |
| boto3 | 1.44.9 | Amazon Bedrock Converse API client |
| anthropic[bedrock] | 2.12.0 | Anthropic API and Claude on Bedrock client |
| playwright | 1.63.0 | Headless Chromium for page inspection |
| qrcode | 8.2 | Generating QR images for the dataset and tests (dev) |
| pillow | 13.0.0 | Image handling for QR generation and tests (dev) |
| pytest | 9.2.0 | Test runner (dev) |
| react, react-dom | 18.3.1 | Chat UI |
| vite | 5.4.10 | UI build tool |
| @vitejs/plugin-react | 4.3.3 | React support in Vite |
| tailwindcss, @tailwindcss/vite | 4.1.11 | UI styling |

System packages: Tesseract OCR 5 with `vie` and `eng` data (OCR), Chromium (via Playwright).

## 6. AI Tools Used

### Integrated into the product

| Tool / model | Where | Purpose |
|---|---|---|
| gpt-oss-120b (`openai.gpt-oss-120b-1:0`) on Amazon Bedrock | `api/clients/llm.py` (`bedrock-converse`) | Default LLM: extracts who the message claims to be and what it asks for, writes the one-sentence Vietnamese summary in the final review, and serves as the message-only baseline in the evaluation. Text only |
| Claude models via the Anthropic API or Bedrock (e.g. `claude-haiku-4-5`) | `api/clients/llm.py` (`anthropic`, `bedrock`, `bedrock-runtime`) | Supported alternative provider; also enables vision OCR of screenshots. Whether it was used in the final demo: BDCHAN |
| Tesseract OCR (LSTM models) | `api/modules/ocr.py` | Local Vietnamese/English OCR of screenshots, no data leaves the server |

The LLM is optional and bounded: it must return fixed JSON fields, it can move the rule score only within a small band, and it can
never override a blocklist hit. Every evidence line shown to the user comes from a rule finding.

### Used during development

| Tool | Purpose |
|---|---|
| Claude Code (Anthropic) | Coding assistant used for parts of the implementation, tests, page-inspection sandbox, evaluation fixes, documentation and deployment steps |
| Other AI assistants used by other team members | BDCHAN |

## Licence

MIT, see [LICENSE](LICENSE). Data sources and their licences are listed in [docs/DETAILS.md](docs/DETAILS.md#data--licences).


## Link

http://34.229.123.133:8000/
