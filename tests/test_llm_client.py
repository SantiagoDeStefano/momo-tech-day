import pytest

from api.clients import llm
from api.clients.llm import extract_json, supports_effort


def test_extract_json_tolerates_fences_and_prose():
    assert extract_json('{"a": 1}') == {"a": 1}
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('Sure! Here it is: {"a": [1, 2]} hope that helps') == {"a": [1, 2]}
    assert extract_json("no json here") is None
    assert extract_json("[1, 2]") is None


@pytest.mark.parametrize("model,expected", [
    ("global.anthropic.claude-haiku-4-5-20251001-v1:0", False),
    ("anthropic.claude-opus-5-5", True),
    ("claude-sonnet-5-5", True),
])
def test_supports_effort(model, expected):
    assert supports_effort(model) is expected


def test_auto_provider_prefers_bedrock_runtime(monkeypatch):
    monkeypatch.setattr(llm.settings, "llm_provider", "auto")
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "x")
    assert llm._resolve_provider() == "bedrock-runtime"
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK")
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    assert llm._resolve_provider() == "anthropic"
