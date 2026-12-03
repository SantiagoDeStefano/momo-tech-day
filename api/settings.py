"""Runtime settings, all from env vars so deploys need no code change."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
CONFIG_DIR = ROOT / "config"
PROMPTS_DIR = ROOT / "prompts"
DATA_DIR = Path(os.getenv("PC_DATA_DIR", ROOT.parent / ".data"))


def _load_dotenv(path: Path) -> None:
    """Minimal .env reader: KEY=value per line, # comments, optional quotes.

    Real environment variables always win, so a deploy that sets them needs no file.
    Deliberately not python-dotenv: one less dependency, and no shell export needed.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip().strip("'\"")
        if k and k not in os.environ:
            os.environ[k] = v


_load_dotenv(Path(os.getenv("PC_ENV_FILE", ROOT.parent / ".env")))


class Settings:
    # LLM: "bedrock" (Claude in Amazon Bedrock), "anthropic" (Claude API), "off" (heuristics only)
    llm_provider = os.getenv("LLM_PROVIDER", "auto")
    llm_model = os.getenv("LLM_MODEL", "")  # empty = provider default
    aws_region = os.getenv("AWS_REGION", "us-east-1")
    gsb_api_key = os.getenv("GSB_API_KEY", "")
    # Page inspection is ON by default: links are opened in the separate sandbox service (sandbox/).
    # Set SANDBOX_URL= (empty) to turn it off. If the sandbox is not running, checks still work and
    # the verdict says the page could not be opened.
    sandbox_url = os.getenv("SANDBOX_URL", "http://127.0.0.1:8081")
    sandbox_timeout_s = float(os.getenv("SANDBOX_TIMEOUT_S", "16"))
    rdap_enabled = os.getenv("RDAP_ENABLED", "1") == "1"
    demo_api_key = os.getenv("DEMO_API_KEY", "")  # empty = no auth
    eval_api_enabled = os.getenv("EVAL_API_ENABLED", "0") == "1"
    rate_limit_per_min = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))
    vietqr_enabled = os.getenv("FEATURE_VIETQR", "1") == "1"
    blocklist_path = Path(os.getenv("BLOCKLIST_PATH", CONFIG_DIR / "blocklist_snapshot.txt"))
    phishtank_feed_path = Path(os.getenv("PHISHTANK_FEED_PATH", DATA_DIR / "phishtank-online-valid.csv.bz2"))
    campaign_pages_path = Path(os.getenv("CAMPAIGN_PAGES_PATH", DATA_DIR / "campaign-pages.json"))
    max_image_bytes = 6 * 1024 * 1024


settings = Settings()


@lru_cache
def load_yaml(name: str) -> dict:
    return yaml.safe_load((CONFIG_DIR / name).read_text(encoding="utf-8"))


def load_prompt(name: str) -> str:
    return (PROMPTS_DIR / name).read_text(encoding="utf-8")
