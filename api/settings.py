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


class Settings:
    # LLM: "bedrock" (Claude in Amazon Bedrock), "anthropic" (Claude API), "off" (heuristics only)
    llm_provider = os.getenv("LLM_PROVIDER", "auto")
    llm_model = os.getenv("LLM_MODEL", "")  # empty = provider default
    aws_region = os.getenv("AWS_REGION", "us-east-1")
    gsb_api_key = os.getenv("GSB_API_KEY", "")
    sandbox_url = os.getenv("SANDBOX_URL", "")  # e.g. http://sandbox:8081
    rdap_enabled = os.getenv("RDAP_ENABLED", "1") == "1"
    demo_api_key = os.getenv("DEMO_API_KEY", "")  # empty = no auth
    eval_api_enabled = os.getenv("EVAL_API_ENABLED", "0") == "1"
    rate_limit_per_min = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))
    vietqr_enabled = os.getenv("FEATURE_VIETQR", "1") == "1"
    blocklist_path = Path(os.getenv("BLOCKLIST_PATH", CONFIG_DIR / "blocklist_snapshot.txt"))
    max_image_bytes = 6 * 1024 * 1024


settings = Settings()


@lru_cache
def load_yaml(name: str) -> dict:
    return yaml.safe_load((CONFIG_DIR / name).read_text(encoding="utf-8"))


def load_prompt(name: str) -> str:
    return (PROMPTS_DIR / name).read_text(encoding="utf-8")
